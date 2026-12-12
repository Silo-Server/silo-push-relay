import { errorResult } from "./http";
import type { ProviderSendResult, PushProvider, RelayResult } from "./types";

const retiredAppleTokens = new Set([
  "BadDeviceToken", "InvalidToken", "DeviceTokenNotForTopic", "Unregistered", "ExpiredToken",
]);

export function upstreamLabels(provider: PushProvider) {
  return provider === "fcm"
    ? { name: "FCM", tokenName: "fcm", idField: "fcm_message_id", rejectedCode: "fcm_rejected" }
    : { name: "APNs", tokenName: "apns", idField: "apns_id", rejectedCode: "apns_rejected" };
}

export function deliveryUnknown(provider: PushProvider, requestId: string): RelayResult {
  return errorResult(
    409,
    "delivery_unknown",
    `delivery may have reached ${upstreamLabels(provider).name}; it will not be sent again`,
    requestId,
  );
}

export function deliveryResult(
  provider: PushProvider,
  requestId: string,
  result: ProviderSendResult,
): RelayResult {
  const { name, idField, rejectedCode } = upstreamLabels(provider);
  const ids = "messageId" in result && result.messageId ? { [idField]: result.messageId } : {};
  switch (result.kind) {
    case "accepted":
      return {
        status: 200,
        body: JSON.stringify({ request_id: requestId, [idField]: result.messageId, status: "accepted" }),
      };
    case "unknown":
      return deliveryUnknown(provider, requestId);
    case "internal":
      return errorResult(500, "internal_error", "internal server error", requestId);
    case "terminal": {
      const retire = provider === "apple"
        ? retiredAppleTokens.has(result.reason)
        : result.reason === "UNREGISTERED";
      return errorResult(
        422,
        rejectedCode,
        `${name} rejected the notification: ${result.reason}`,
        requestId,
        undefined,
        {
          ...ids,
          provider_reason: result.reason,
          device_action: retire ? "retire" : "keep",
          invalidated_at_ms: result.invalidatedAt,
        },
      );
    }
    case "configuration":
      return errorResult(
        502,
        "upstream_auth_error",
        `${name} authentication rejected: ${result.reason}`,
        requestId,
        { "retry-after": "60" },
        ids,
      );
    case "retryable": {
      const limited = result.status === 429;
      return errorResult(
        limited ? 429 : 503,
        limited ? "upstream_rate_limited" : "upstream_unavailable",
        limited ? `${name} upstream rate limited the request` : `${name} upstream unavailable`,
        requestId,
        result.retryAfterSeconds ? { "retry-after": String(result.retryAfterSeconds) } : undefined,
        ids,
      );
    }
  }
}
