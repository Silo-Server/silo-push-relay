import { newCapabilityClaims, signCapability, verifyCapability } from "./crypto";
import { allowedTopics, DELIVERY_BUDGET_MS, numberSetting, type Env } from "./env";
import { checkProviderKeys } from "./provider-token-object";

function providerUrl(value: string, origin: boolean): boolean {
  const url = new URL(value);
  return url.protocol === "https:" && !url.username && !url.password &&
    !url.search && !url.hash && (!origin || url.pathname === "/");
}

// Bindings are immutable for an environment. Avoid importing the same keys on every probe.
const verified = new WeakSet<Env>();

export async function configurationError(env: Env): Promise<string | undefined> {
  if (verified.has(env)) return;
  try {
    const required = [
      env.CAPABILITY_ISSUER, env.CAPABILITY_AUDIENCE, env.CAPABILITY_SIGNING_KEY_ID,
      env.APNS_TEAM_ID, env.APNS_KEY_ID, env.FCM_CLIENT_EMAIL, env.FCM_PROJECT_ID, env.ADMIN_TOKEN,
    ];
    if (required.some((value) => !value?.trim()) || !allowedTopics(env).size) return "missing_setting";
    if (![env.APNS_PRODUCTION_URL, env.APNS_SANDBOX_URL, env.FCM_SEND_URL]
      .every((url) => providerUrl(url, true)) || !providerUrl(env.FCM_TOKEN_URL, false)) {
      return "invalid_provider_url";
    }
    numberSetting(env.CAPABILITY_TTL_SECONDS, "CAPABILITY_TTL_SECONDS", 60);
    numberSetting(env.CAPABILITY_RENEW_GRACE_SECONDS, "CAPABILITY_RENEW_GRACE_SECONDS");
    numberSetting(env.APNS_EXPIRATION_SECONDS, "APNS_EXPIRATION_SECONDS", 1);
    const ttl = numberSetting(env.FCM_TTL_SECONDS, "FCM_TTL_SECONDS", 1);
    const apple = numberSetting(env.APNS_TIMEOUT_MS, "APNS_TIMEOUT_MS", 1);
    const fcm = numberSetting(env.FCM_TIMEOUT_MS, "FCM_TIMEOUT_MS", 1);
    const stale = numberSetting(env.IDEMPOTENCY_DISPATCH_TIMEOUT_SECONDS, "dispatch timeout", 1);
    const retention = numberSetting(env.IDEMPOTENCY_RETENTION_SECONDS, "retention", 86_400);
    if (ttl > 2_419_200 || Math.max(apple, fcm) > DELIVERY_BUDGET_MS ||
        stale * 1000 <= DELIVERY_BUDGET_MS || stale >= retention) return "invalid_limits";

    const claims = newCapabilityClaims(env, crypto.randomUUID(), 1);
    await verifyCapability(env, await signCapability(env, claims));
    await checkProviderKeys(env);
    verified.add(env);
  } catch {
    return "invalid_configuration";
  }
}
