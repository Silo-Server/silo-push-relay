import { DurableObject } from "cloudflare:workers";

import { base64url, sha256 } from "./crypto";
import type { Env } from "./env";
import { numberSetting } from "./env";
import { readProviderBody } from "./http";
import { fetchWithTimeout } from "./fetch-with-timeout";

const REFRESH_AFTER_SECONDS = 50 * 60;
const GOOGLE_OAUTH_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const GOOGLE_JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const encoder = new TextEncoder();

export interface ProviderToken {
  token: string;
  issuedAt: number;
}

export interface CachedProviderToken extends ProviderToken {
  refreshAt: number;
  revision: string;
}

// Configuration changes invalidate both the isolate cache and the persistent row.
// Hash once per bindings object, including changes that keep the same key ID.
const revisions = new WeakMap<Env, Map<string, Promise<string>>>();

export function providerRevision(env: Env, name: string): Promise<string> {
  let byName = revisions.get(env);
  if (!byName) {
    byName = new Map();
    revisions.set(env, byName);
  }
  let revision = byName.get(name);
  if (!revision) {
    const settings = name === "fcm"
      ? [env.FCM_PROJECT_ID, env.FCM_CLIENT_EMAIL, env.FCM_PRIVATE_KEY_PEM, env.FCM_TOKEN_URL]
      : [env.APNS_TEAM_ID, env.APNS_KEY_ID, env.APNS_PRIVATE_KEY_PEM];
    revision = sha256(JSON.stringify(settings));
    byName.set(name, revision);
  }
  return revision;
}

interface StoredProviderToken {
  [key: string]: SqlStorageValue;
  token: string;
  issued_at: number;
  revision: string | null;
  refresh_at: number | null;
}

// One instance per upstream provider: "apns" signs APNs provider JWTs locally,
// "fcm" exchanges a signed service-account assertion for a Google OAuth access
// token. Both cache under the same singleton row and refresh window.
export class ProviderTokenObject extends DurableObject<Env> {
  private cached?: CachedProviderToken;
  private refreshing?: Promise<CachedProviderToken>;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS provider_token (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        token TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        revision TEXT,
        refresh_at INTEGER
      )
    `);
    const columns = this.ctx.storage.sql.exec("PRAGMA table_info(provider_token)").toArray();
    if (!columns.some((column) => column.name === "revision")) {
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec("ALTER TABLE provider_token ADD COLUMN revision TEXT");
        this.ctx.storage.sql.exec("ALTER TABLE provider_token ADD COLUMN refresh_at INTEGER");
      });
    }
  }

  async getToken(): Promise<CachedProviderToken> {
    const revision = await providerRevision(this.env, this.ctx.id.name ?? "apns");
    const now = Math.floor(Date.now() / 1000);
    if (this.cached && this.cached.revision === revision && now < this.cached.refreshAt) {
      return this.cached;
    }
    if (this.refreshing) return this.refreshing;

    const stored = this.ctx.storage.sql
      .exec<StoredProviderToken>("SELECT * FROM provider_token WHERE singleton = 1")
      .toArray()[0];
    if (stored?.revision === revision && stored.refresh_at !== null && now < stored.refresh_at) {
      this.cached = { token: stored.token, issuedAt: stored.issued_at, refreshAt: stored.refresh_at, revision };
      return this.cached;
    }

    // External I/O lets other calls enter this object while a refresh is pending.
    // Share that work across callers, and allow another attempt after a failure.
    this.refreshing = this.refreshToken(now, revision);
    try {
      return await this.refreshing;
    } finally {
      this.refreshing = undefined;
    }
  }

  private async refreshToken(now: number, revision: string): Promise<CachedProviderToken> {
    const { token, lifetime } = this.ctx.id.name === "fcm"
      ? await mintFcmAccessToken(this.env, now)
      : { token: await signAPNsProviderToken(this.env, now), lifetime: 3600 };
    const margin = Math.min(60, Math.ceil(lifetime / 10));
    const refreshAt = now + Math.min(REFRESH_AFTER_SECONDS, lifetime - margin);
    if (refreshAt <= Date.now() / 1000) throw new Error("provider_token_expired");
    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO provider_token (singleton, token, issued_at, revision, refresh_at)
       VALUES (1, ?, ?, ?, ?)`,
      token,
      now,
      revision,
      refreshAt,
    );
    this.cached = { token, issuedAt: now, revision, refreshAt };
    return this.cached;
  }

  invalidate(expectedToken: string): boolean {
    const stored = this.ctx.storage.sql
      .exec<StoredProviderToken>("SELECT * FROM provider_token WHERE singleton = 1")
      .toArray()[0];
    if (!stored || stored.token !== expectedToken) return false;
    this.ctx.storage.sql.exec("DELETE FROM provider_token WHERE singleton = 1");
    if (this.cached?.token === expectedToken) this.cached = undefined;
    return true;
  }
}

async function signAPNsProviderToken(env: Env, issuedAt: number): Promise<string> {
  const header = base64url(JSON.stringify({ alg: "ES256", kid: env.APNS_KEY_ID }));
  const claims = base64url(JSON.stringify({ iss: env.APNS_TEAM_ID, iat: issuedAt }));
  const unsigned = `${header}.${claims}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    await apnsKey(env),
    encoder.encode(unsigned),
  );
  return `${unsigned}.${base64url(signature)}`;
}

async function mintFcmAccessToken(env: Env, issuedAt: number) {
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = base64url(
    JSON.stringify({
      iss: env.FCM_CLIENT_EMAIL,
      scope: GOOGLE_OAUTH_SCOPE,
      aud: env.FCM_TOKEN_URL,
      iat: issuedAt,
      exp: issuedAt + 3600,
    }),
  );
  const unsigned = `${header}.${claims}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    await fcmKey(env),
    encoder.encode(unsigned),
  );
  const assertion = `${unsigned}.${base64url(signature)}`;

  return fetchWithTimeout(
    env.FCM_TOKEN_URL,
    {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: GOOGLE_JWT_GRANT, assertion }).toString(),
    },
    numberSetting(env.FCM_TIMEOUT_MS, "FCM_TIMEOUT_MS", 1),
    async (response) => {
      if (!response.ok) {
        await response.body?.cancel();
        throw new Error(`google_token_exchange_failed_${response.status}`);
      }
      const parsed = JSON.parse(await readProviderBody(response)) as { access_token?: unknown; expires_in?: unknown };
      if (typeof parsed.access_token !== "string" || parsed.access_token.length === 0) {
        throw new Error("google_token_exchange_malformed");
      }
      const lifetime = parsed.expires_in;
      if (typeof lifetime !== "number" || !Number.isSafeInteger(lifetime) || lifetime <= 0) {
        throw new Error("google_token_exchange_malformed");
      }
      return { token: parsed.access_token, lifetime };
    },
  );
}

function pemBytes(pem: string, name: string): Uint8Array {
  const begin = "-----BEGIN PRIVATE KEY-----";
  const end = "-----END PRIVATE KEY-----";
  const normalized = pem.trim();
  if (!normalized.startsWith(begin) || !normalized.endsWith(end)) {
    throw new Error(`${name} must be a PKCS#8 PRIVATE KEY`);
  }
  const body = normalized.slice(begin.length, -end.length).replace(/\s+/gu, "");
  return Uint8Array.from(atob(body), (character) => character.charCodeAt(0));
}

function arrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function apnsKey(env: Env): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "pkcs8",
    arrayBuffer(pemBytes(env.APNS_PRIVATE_KEY_PEM, "APNS_PRIVATE_KEY_PEM")),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
}

function fcmKey(env: Env): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "pkcs8",
    arrayBuffer(pemBytes(env.FCM_PRIVATE_KEY_PEM, "FCM_PRIVATE_KEY_PEM")),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

export async function checkProviderKeys(env: Env): Promise<void> {
  await Promise.all([apnsKey(env), fcmKey(env)]);
}
