import { parseRetryAfter, readProviderBody } from "./http";
import type { Env } from "./env";
import { numberSetting } from "./env";
import { fetchWithTimeout } from "./fetch-with-timeout";
import type { ProviderToken } from "./provider-token-object";
import type { AppleSendRequest, ProviderSendResult } from "./types";

// Apple currently documents BadEnvironmentKeyIdInToken. APNs has also returned
// the older BadEnvironmentKeyInToken spelling in production, so recognize both.
const CONFIGURATION_REASONS = new Set([
  "BadCertificate",
  "BadCertificateEnvironment",
  "BadEnvironmentKeyIdInToken",
  "BadEnvironmentKeyInToken",
  "InvalidProviderToken",
  "MissingProviderToken",
  "TopicDisallowed",
]);

interface RawAPNsResult {
  status: number;
  apnsId: string;
  invalidatedAt?: number;
  reason: string;
  retryAfterSeconds?: number;
}

export async function sendToAPNs(
  env: Env,
  request: AppleSendRequest,
  providerToken: ProviderToken,
  remainingMs = Infinity,
): Promise<{ result: ProviderSendResult; expiredProviderToken?: string }> {
  let prepared: PreparedAPNsRequest;
  try {
    prepared = prepareAPNsRequest(env, request, providerToken.token);
  } catch {
    return { result: { kind: "internal", reason: "request_construction_failed" } };
  }

  let raw: RawAPNsResult;
  try {
    raw = await fetchWithTimeout(prepared.url, prepared.init, Math.min(prepared.timeoutMs, remainingMs), readAPNsResponse);
  } catch {
    return { result: { kind: "unknown", reason: "network_error" } };
  }

  if (raw.status >= 200 && raw.status < 300) {
    return { result: { kind: "accepted", messageId: raw.apnsId } };
  }
  if (raw.reason === "ExpiredProviderToken") {
    return {
      result: {
        kind: "retryable",
        messageId: raw.apnsId,
        reason: raw.reason,
        status: 503,
      },
      expiredProviderToken: providerToken.token,
    };
  }
  if (raw.reason !== "Forbidden" && (CONFIGURATION_REASONS.has(raw.reason) || raw.status === 403)) {
    return {
      result: {
        kind: "configuration",
        messageId: raw.apnsId,
        reason: raw.reason || "provider_auth_rejected",
      },
    };
  }
  if (raw.status === 429) {
    return {
      result: {
        kind: "retryable",
        messageId: raw.apnsId,
        reason: raw.reason || "TooManyRequests",
        status: 429,
        retryAfterSeconds: raw.retryAfterSeconds,
      },
    };
  }
  if (raw.status >= 400 && raw.status < 500) {
    return {
      result: {
        kind: "terminal",
        messageId: raw.apnsId,
        reason: raw.reason || `http_${raw.status}`,
        ...(raw.invalidatedAt === undefined ? {} : { invalidatedAt: raw.invalidatedAt }),
      },
    };
  }
  return {
    result: {
      kind: "retryable",
      messageId: raw.apnsId,
      reason: raw.reason || "upstream_error",
      status: 503,
      retryAfterSeconds: Math.max(900, raw.retryAfterSeconds ?? 0),
    },
  };
}

interface PreparedAPNsRequest {
  url: string;
  init: RequestInit;
  timeoutMs: number;
}

function prepareAPNsRequest(
  env: Env,
  request: AppleSendRequest,
  providerToken: string,
): PreparedAPNsRequest {
  const origin =
    request.environment === "production" ? env.APNS_PRODUCTION_URL : env.APNS_SANDBOX_URL;
  const expiration =
    Math.floor(Date.now() / 1000) +
    numberSetting(env.APNS_EXPIRATION_SECONDS, "APNS_EXPIRATION_SECONDS", 1);
  const timeout = numberSetting(env.APNS_TIMEOUT_MS, "APNS_TIMEOUT_MS", 1);
  const { body, pushType, priority } = buildPayload(request);
  const headers = new Headers({
    authorization: `bearer ${providerToken}`,
    "content-type": "application/json",
    "apns-topic": request.topic,
    "apns-push-type": pushType,
    "apns-priority": priority,
    "apns-expiration": String(expiration),
  });
  if (request.collapse_id) headers.set("apns-collapse-id", request.collapse_id);

  const url = new URL(`/3/device/${request.token}`, `${origin.replace(/\/$/u, "")}/`).toString();
  return {
    url,
    timeoutMs: timeout,
    init: {
      method: "POST",
      headers,
      body,
    },
  };
}

async function readAPNsResponse(response: Response): Promise<RawAPNsResult> {
  let text = "";
  try {
    text = await readProviderBody(response);
  } catch {
    // Response headers already prove whether APNs accepted or rejected the request.
  }
  let reason = "";
  let invalidatedAt: number | undefined;
  if (text) {
    try {
      const parsed = JSON.parse(text) as { reason?: unknown; timestamp?: unknown };
      if (typeof parsed.reason === "string" && /^[A-Za-z0-9_]{1,64}$/u.test(parsed.reason)) {
        reason = parsed.reason;
      }
      if (response.status === 410 && typeof parsed.timestamp === "number" &&
          Number.isSafeInteger(parsed.timestamp) && parsed.timestamp > 0 && parsed.timestamp <= Date.now()) {
        invalidatedAt = parsed.timestamp;
      }
    } catch {
      // APNs sometimes returns an empty/non-JSON proxy response. Status still controls retryability.
    }
  }
  return {
    status: response.status,
    invalidatedAt,
    apnsId: response.headers.get("apns-id") ?? "",
    reason,
    retryAfterSeconds: parseRetryAfter(response.headers.get("retry-after")),
  };
}

function buildPayload(request: AppleSendRequest): {
  body: string;
  pushType: string;
  priority: string;
} {
  const aps: Record<string, unknown> = { "content-available": 1 };
  const payload: Record<string, unknown> = {
    aps,
    silo_delivery_id: request.delivery_id,
  };
  if (request.server_id !== undefined) payload.silo_server_id = request.server_id;
  if (request.profile_id !== undefined) payload.silo_profile_id = request.profile_id;
  if (request.mode === "background_wake") {
    return { body: JSON.stringify(payload), pushType: "background", priority: "5" };
  }
  if (request.badge !== undefined) aps.badge = request.badge;
  aps.alert = { title: "Silo", body: "New notification available" };
  aps["mutable-content"] = 1;
  aps.sound = "default";
  return { body: JSON.stringify(payload), pushType: "alert", priority: "10" };
}
