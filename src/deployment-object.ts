import { DurableObject } from "cloudflare:workers";

import { sendToAPNs } from "./apns";
import type { Env } from "./env";
import { DELIVERY_BUDGET_MS, MIN_RETENTION_SECONDS, numberSetting } from "./env";
import { sendToFCM } from "./fcm";
import { validDispatchIds } from "./validation";
import { deliveryResult, deliveryUnknown, upstreamLabels } from "./delivery-result";
import { beforeDeadline } from "./fetch-with-timeout";
import { errorResult } from "./http";
import { providerRevision, type CachedProviderToken } from "./provider-token-object";
import type {
  DeploymentSendInput,
  RelayResult,
  RotationMetadata,
} from "./types";

interface IdempotencyRow {
  [key: string]: SqlStorageValue;
  payload_hash: string;
  state: "dispatching" | "done" | "retryable" | "unknown";
  nonce: string | null;
  response_status: number | null;
  response_body: string | null;
  response_headers: string | null;
  updated_at: number;
}

interface TableInfoRow {
  [key: string]: SqlStorageValue;
  name: string;
}

interface MetaRow {
  [key: string]: SqlStorageValue;
  value: string;
}

interface RotationRow {
  [key: string]: SqlStorageValue;
  previous_generation: number;
  generation: number;
  issued_at: number;
  expires_at: number;
  jti: string;
  created_at: number;
}

const CLEANUP_INTERVAL_MS = 60 * 60 * 1000;
const CLEANUP_BATCH_SIZE = 250;
const CLEANUP_MAX_BATCHES = 40;

const sharedProviderTokens = new Map<string, CachedProviderToken>();
const sharedProviderTokenPromises = new Map<string, Promise<CachedProviderToken>>();

type BeginResult =
  | { kind: "proceed"; nonce: string }
  | { kind: "response"; response: RelayResult };

export interface AuthorizationResult {
  allowed: boolean;
  reason?: "disabled" | "revoked";
}

export interface RotationResult {
  ok: boolean;
  metadata?: RotationMetadata;
  reason?: "disabled" | "revoked" | "invalid_idempotency_key";
}

export class DeploymentObject extends DurableObject<Env> {
  private cleanupAlarmAt?: number;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      DROP TABLE IF EXISTS daily_quota;
      CREATE TABLE IF NOT EXISTS metadata (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS idempotency (
        key TEXT PRIMARY KEY,
        payload_hash TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('dispatching', 'done', 'retryable', 'unknown')),
        nonce TEXT,
        response_status INTEGER,
        response_body TEXT,
        response_headers TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        cleanup_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS rotations (
        idempotency_key TEXT PRIMARY KEY,
        previous_generation INTEGER NOT NULL,
        generation INTEGER NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        jti TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS rotations_created_at_idx ON rotations(created_at);
      INSERT OR IGNORE INTO metadata (key, value) VALUES ('status', 'active');
      INSERT OR IGNORE INTO metadata (key, value) VALUES ('generation', '1');
    `);
    const hasCleanupAt = this.ctx.storage.sql
      .exec<TableInfoRow>("PRAGMA table_info(idempotency)")
      .toArray()
      .some((column) => column.name === "cleanup_at");
    if (!hasCleanupAt) {
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec("ALTER TABLE idempotency ADD COLUMN cleanup_at INTEGER");
        this.ctx.storage.sql.exec(
          "UPDATE idempotency SET cleanup_at = updated_at + ? WHERE cleanup_at IS NULL",
          this.retentionSeconds(),
        );
      });
    }
    this.ctx.storage.sql.exec(`
      CREATE INDEX IF NOT EXISTS idempotency_cleanup_at_idx ON idempotency(cleanup_at);
      DROP INDEX IF EXISTS idempotency_updated_at_idx;
    `);
    void this.ctx.blockConcurrencyWhile(async () => this.restoreCleanupAlarm());
  }

  authorizeGeneration(generation: number): AuthorizationResult {
    const status = this.metadata("status");
    if (status !== "active") return { allowed: false, reason: "disabled" };
    if (generation !== Number(this.metadata("generation"))) {
      return { allowed: false, reason: "revoked" };
    }
    return { allowed: true };
  }

  async prepareRotation(
    generation: number,
    idempotencyKey: string,
    issuedAt: number,
    expiresAt: number,
  ): Promise<RotationResult> {
    if (!idempotencyKey || idempotencyKey.length > 255) {
      return { ok: false, reason: "invalid_idempotency_key" };
    }
    await this.setCleanupAlarmAt(issuedAt + this.retentionSeconds());
    return this.ctx.storage.transactionSync<RotationResult>(() => {
      if (this.metadata("status") !== "active") return { ok: false, reason: "disabled" };
      const existing = this.ctx.storage.sql
        .exec<RotationRow>(
          `SELECT previous_generation, generation, issued_at, expires_at, jti, created_at
           FROM rotations WHERE idempotency_key = ?`,
          idempotencyKey,
        )
        .toArray()[0];
      if (existing) {
        if (existing.previous_generation !== generation) return { ok: false, reason: "revoked" };
        return {
          ok: true,
          metadata: {
            generation: existing.generation,
            issuedAt: existing.issued_at,
            expiresAt: existing.expires_at,
            jti: existing.jti,
          },
        };
      }

      const authorized = this.authorizeGeneration(generation);
      if (!authorized.allowed) return { ok: false, reason: authorized.reason };
      const metadata: RotationMetadata = {
        generation: generation + 1,
        issuedAt,
        expiresAt,
        jti: crypto.randomUUID(),
      };
      this.ctx.storage.sql.exec(
        `INSERT INTO rotations
         (idempotency_key, previous_generation, generation, issued_at, expires_at, jti, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        idempotencyKey,
        generation,
        metadata.generation,
        metadata.issuedAt,
        metadata.expiresAt,
        metadata.jti,
        issuedAt,
      );
      this.ctx.storage.sql.exec(
        "UPDATE metadata SET value = ? WHERE key = 'generation'",
        String(metadata.generation),
      );
      return { ok: true, metadata };
    });
  }

  disable(generation?: number): AuthorizationResult {
    return this.ctx.storage.transactionSync(() => {
      if (generation !== undefined && generation !== Number(this.metadata("generation"))) {
        return { allowed: false, reason: "revoked" };
      }
      if (this.metadata("status") === "disabled") return { allowed: true };
      this.ctx.storage.sql.exec("UPDATE metadata SET value = 'disabled' WHERE key = 'status'");
      return { allowed: true };
    });
  }

  async send(input: DeploymentSendInput): Promise<RelayResult> {
    const deadline = input.deadline ?? Date.now() + DELIVERY_BUDGET_MS;
    const canDispatch = validDispatchIds(input.request);
    const cleanupAt = Math.floor(Date.now() / 1000) + this.retentionSeconds();
    if (canDispatch && (this.cleanupAlarmAt === undefined ||
        this.cleanupAlarmAt > this.cleanupAlarmTarget(cleanupAt))) {
      await beforeDeadline(deadline, () => this.setCleanupAlarmAt(cleanupAt));
    }
    const begin = this.begin(input, canDispatch);
    if (begin.kind === "response") return begin.response;
    const { nonce } = begin;
    const { tokenName, name } = upstreamLabels(input.provider);
    const unavailable = () => this.finish(input, nonce, "retryable", errorResult(
      503, "upstream_unavailable", `${name} authentication is unavailable`, input.requestId,
    ));

    let expired: string | undefined;
    for (;;) {
      let token: CachedProviderToken;
      try {
        if (expired) {
          const rejected = expired;
          await beforeDeadline(deadline, () =>
            this.env.PROVIDER_TOKENS.getByName(tokenName).invalidate(rejected));
          if (sharedProviderTokens.get(tokenName)?.token === rejected) {
            sharedProviderTokens.delete(tokenName);
          }
        }
        token = await beforeDeadline(deadline, () => this.getProviderToken(tokenName));
      } catch {
        return unavailable();
      }

      // No await between checking ownership and starting either provider POST.
      const owned = this.ctx.storage.sql.exec(
        "SELECT 1 FROM idempotency WHERE key = ? AND state = 'dispatching' AND nonce = ?",
        input.idempotencyKey, nonce,
      ).toArray().length;
      if (!owned) return this.recordedOutcome(input);
      const remaining = deadline - Date.now();
      if (remaining <= 0) return unavailable();
      const delivery = input.provider === "fcm"
        ? await sendToFCM(this.env, input.request, token, remaining)
        : await sendToAPNs(this.env, input.request, token, remaining);
      if (delivery.expiredProviderToken && !expired) {
        expired = delivery.expiredProviderToken;
        continue;
      }
      const result = delivery.result;
      const state = result.kind === "unknown" ? "unknown"
        : result.kind === "accepted" || result.kind === "terminal" ? "done" : "retryable";
      return this.finish(input, nonce, state, deliveryResult(input.provider, input.requestId, result));
    }
  }

  private begin(input: DeploymentSendInput, canDispatch: boolean): BeginResult {
    const now = Math.floor(Date.now() / 1000);
    return this.ctx.storage.transactionSync(() => {
      const authorized = this.authorizeGeneration(input.generation);
      if (!authorized.allowed) {
        return {
          kind: "response",
          response: errorResult(
            401,
            authorized.reason === "disabled" ? "deployment_disabled" : "unauthorized",
            "unauthorized",
            input.requestId,
          ),
        };
      }

      const existing = this.ctx.storage.sql
        .exec<IdempotencyRow>(
          `SELECT payload_hash, state, nonce, response_status, response_body, response_headers, updated_at
           FROM idempotency WHERE key = ?`,
          input.idempotencyKey,
        )
        .toArray()[0];
      if (existing) {
        if (existing.payload_hash !== input.payloadHash) {
          return {
            kind: "response",
            response: errorResult(
              422,
              "idempotency_key_reuse",
              "Idempotency-Key reused with a different payload",
              input.requestId,
            ),
          };
        }
        if (existing.state === "done" || existing.state === "unknown") {
          return { kind: "response", response: this.recordedOutcome(input, existing) };
        }
        if (existing.state === "retryable" && existing.response_headers) {
          const headers = parseStoredHeaders(existing.response_headers);
          const remaining = Number(headers?.["retry-after"]) - (now - existing.updated_at);
          if (remaining > 0 && existing.response_body && existing.response_status) {
            return {
              kind: "response",
              response: {
                status: existing.response_status,
                body: existing.response_body,
                headers: { "retry-after": String(remaining) },
              },
            };
          }
        }
        if (existing.state === "dispatching") {
          const staleAfter = numberSetting(
            this.env.IDEMPOTENCY_DISPATCH_TIMEOUT_SECONDS,
            "IDEMPOTENCY_DISPATCH_TIMEOUT_SECONDS",
            1,
          );
          if (now - existing.updated_at < staleAfter) {
            return {
              kind: "response",
              response: errorResult(
                425,
                "idempotency_in_progress",
                "a request with this Idempotency-Key is still in progress",
                input.requestId,
                { "retry-after": String(Math.max(1, staleAfter - (now - existing.updated_at))) },
              ),
            };
          }
          const { body } = deliveryUnknown(input.provider, input.requestId);
          this.ctx.storage.sql.exec(
            `UPDATE idempotency
             SET state = 'unknown', nonce = NULL, response_status = 409, response_body = ?,
                 response_headers = '{}', updated_at = ?, cleanup_at = ?
             WHERE key = ?`,
            body,
            now,
            now + this.retentionSeconds(),
            input.idempotencyKey,
          );
          return { kind: "response", response: { status: 409, body, headers: {} } };
        }
      }

      // Look up completed, unknown and active requests before applying the
      // newer dispatch contract. A legacy retry can never reserve another POST.
      if (!canDispatch) {
        return {
          kind: "response",
          response: errorResult(
            400, "invalid_field", "IDs must be trimmed and routing IDs supplied together", input.requestId,
          ),
        };
      }
      const nonce = crypto.randomUUID();
      if (existing) {
        this.ctx.storage.sql.exec(
          `UPDATE idempotency
           SET state = 'dispatching', nonce = ?, response_status = NULL, response_body = NULL,
               response_headers = NULL, updated_at = ?, cleanup_at = ?
           WHERE key = ?`,
          nonce,
          now,
          now + this.retentionSeconds(),
          input.idempotencyKey,
        );
        return { kind: "proceed", nonce };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO idempotency
         (key, payload_hash, state, nonce, created_at, updated_at, cleanup_at)
         VALUES (?, ?, 'dispatching', ?, ?, ?, ?)`,
        input.idempotencyKey,
        input.payloadHash,
        nonce,
        now,
        now,
        now + this.retentionSeconds(),
      );
      return { kind: "proceed", nonce };
    });
  }

  private recordedOutcome(input: DeploymentSendInput, stored?: IdempotencyRow): RelayResult {
    const row = stored ?? this.ctx.storage.sql.exec<IdempotencyRow>(
      "SELECT * FROM idempotency WHERE key = ?", input.idempotencyKey,
    ).toArray()[0];
    if (row?.payload_hash === input.payloadHash && (row.state === "done" || row.state === "unknown") &&
        row.response_status && row.response_body) {
      return {
        status: row.response_status,
        body: row.response_body,
        headers: parseStoredHeaders(row.response_headers),
      };
    }
    return deliveryUnknown(input.provider, input.requestId);
  }

  private finish(
    input: DeploymentSendInput,
    nonce: string,
    state: "done" | "unknown" | "retryable",
    response: RelayResult,
  ): RelayResult {
    const now = Math.floor(Date.now() / 1000);
    // Persist provider backoff in case the caller loses the response. Keep the
    // original indexed deadline on the common success path.
    const retry = state === "retryable";
    const delay = Number(response.headers?.["retry-after"] ?? 0);
    // SQLite times are whole seconds. Round the start up so a retry on a
    // second boundary can never shave time off a provider's minimum delay.
    const updated = delay > 0 ? Math.ceil(Date.now() / 1000) : now;
    const written = this.ctx.storage.sql.exec(
      `UPDATE idempotency SET state = ?, nonce = NULL, response_status = ?, response_body = ?,
       response_headers = ?, updated_at = ?${retry ? ", cleanup_at = ?" : ""}
       WHERE key = ? AND state = 'dispatching' AND nonce = ?`,
      state, response.status, response.body, JSON.stringify(response.headers ?? {}), updated,
      ...(retry ? [updated + Math.max(delay, this.retentionSeconds())] : []),
      input.idempotencyKey, nonce,
    ).rowsWritten;
    return written ? response : this.recordedOutcome(input);
  }

  private async getProviderToken(tokenName: string): Promise<CachedProviderToken> {
    const revision = await providerRevision(this.env, tokenName);
    const shared = sharedProviderTokens.get(tokenName);
    if (shared?.revision === revision && Date.now() / 1000 < shared.refreshAt) return shared;
    const cacheKey = tokenName + ":" + revision;
    const pending = sharedProviderTokenPromises.get(cacheKey);
    if (pending) return pending;

    const promise = this.env.PROVIDER_TOKENS.getByName(tokenName).getToken().then((token) => {
      if (token.revision !== revision) throw new Error("provider configuration changed");
      sharedProviderTokens.set(tokenName, token);
      return token;
    });
    sharedProviderTokenPromises.set(cacheKey, promise);
    try {
      return await promise;
    } finally {
      if (sharedProviderTokenPromises.get(cacheKey) === promise) {
        sharedProviderTokenPromises.delete(cacheKey);
      }
    }
  }

  private metadata(key: string): string {
    return this.ctx.storage.sql
      .exec<MetaRow>("SELECT value FROM metadata WHERE key = ?", key)
      .one().value;
  }

  async alarm(): Promise<void> {
    this.cleanupAlarmAt = undefined;
    const now = Math.floor(Date.now() / 1000);
    this.cleanup(now);
    const nextCleanupAt = this.nextCleanupAt();
    if (nextCleanupAt !== undefined) await this.setCleanupAlarmAt(nextCleanupAt);
  }

  private async restoreCleanupAlarm(): Promise<void> {
    const existing = await this.ctx.storage.getAlarm();
    if (existing !== null) {
      this.cleanupAlarmAt = existing;
      return;
    }
    const nextCleanupAt = this.nextCleanupAt();
    if (nextCleanupAt !== undefined) await this.setCleanupAlarmAt(nextCleanupAt);
  }

  private async setCleanupAlarmAt(expiresAt: number): Promise<void> {
    const target = this.cleanupAlarmTarget(expiresAt);
    if (this.cleanupAlarmAt !== undefined && this.cleanupAlarmAt <= target) return;
    // Publish only a confirmed schedule. A rejected write must leave no
    // provisional deadline for the next request to rely on.
    await this.ctx.storage.setAlarm(target);
    this.cleanupAlarmAt = target;
  }

  private cleanupAlarmTarget(expiresAt: number): number {
    const expiresAtMs = expiresAt * 1000;
    if (expiresAtMs <= Date.now()) return Date.now() + 1000;
    return Math.ceil(expiresAtMs / CLEANUP_INTERVAL_MS) * CLEANUP_INTERVAL_MS;
  }

  private nextCleanupAt(): number | undefined {
    const retention = this.retentionSeconds();
    const idempotencyCleanupAt = this.ctx.storage.sql
      .exec<{ value: number | null }>("SELECT MIN(cleanup_at) AS value FROM idempotency")
      .one().value;
    const rotationCreatedAt = this.ctx.storage.sql
      .exec<{ value: number | null }>("SELECT MIN(created_at) AS value FROM rotations")
      .one().value;
    const candidates = [
      idempotencyCleanupAt,
      rotationCreatedAt === null ? null : rotationCreatedAt + retention,
    ].filter((value): value is number => value !== null);
    return candidates.length > 0 ? Math.min(...candidates) : undefined;
  }

  private retentionSeconds(): number {
    return numberSetting(
      this.env.IDEMPOTENCY_RETENTION_SECONDS,
      "IDEMPOTENCY_RETENTION_SECONDS",
      MIN_RETENTION_SECONDS,
    );
  }

  private cleanup(now: number): void {
    const retention = this.retentionSeconds();
    // Repair deadlines written by older, shorter retention settings as they
    // come due. Limit the indexed candidate set before filtering on updated_at
    // so an upgrade never requires a full ledger scan on activation.
    const due = `SELECT key FROM idempotency WHERE cleanup_at <= ?
                 ORDER BY cleanup_at LIMIT ${CLEANUP_BATCH_SIZE}`;
    const cutoff = now - MIN_RETENTION_SECONDS;
    for (let batch = 0; batch < CLEANUP_MAX_BATCHES; batch += 1) {
      const deleted = this.ctx.storage.sql.exec(
        `DELETE FROM idempotency WHERE key IN (${due}) AND updated_at <= ?`,
        now,
        cutoff,
      ).rowsWritten;
      if (deleted >= CLEANUP_BATCH_SIZE) continue;
      const extended = this.ctx.storage.sql.exec(
        `UPDATE idempotency SET cleanup_at = updated_at + ?
         WHERE key IN (${due}) AND updated_at > ?`,
        MIN_RETENTION_SECONDS,
        now,
        cutoff,
      ).rowsWritten;
      if (deleted + extended < CLEANUP_BATCH_SIZE) break;
    }
    this.deleteInBatches(
      `DELETE FROM rotations
       WHERE idempotency_key IN (
         SELECT idempotency_key FROM rotations
         WHERE created_at <= ?
         LIMIT ${CLEANUP_BATCH_SIZE}
       )`,
      now - retention,
    );
  }

  private deleteInBatches(statement: string, cutoff: number): void {
    for (let batch = 0; batch < CLEANUP_MAX_BATCHES; batch += 1) {
      const result = this.ctx.storage.sql.exec(statement, cutoff);
      if (result.rowsWritten < CLEANUP_BATCH_SIZE) return;
    }
  }
}

function parseStoredHeaders(value: string | null): Record<string, string> | undefined {
  if (!value) return undefined;
  try {
    return JSON.parse(value) as Record<string, string>;
  } catch {
    return undefined;
  }
}
