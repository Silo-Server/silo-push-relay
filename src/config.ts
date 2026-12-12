import { newCapabilityClaims, signCapability, verifyCapability } from "./crypto";
import { allowedTopics, DELIVERY_BUDGET_MS, MIN_RETENTION_SECONDS, numberSetting, SettingError, type Env } from "./env";
import { checkProviderKeys } from "./provider-token-object";

function providerUrl(value: string, origin: boolean): boolean {
  // URL.search and URL.hash are empty even when a bare delimiter is present.
  if (!value || value.trim() !== value || /[?#]/u.test(value) || !URL.canParse(value)) return false;
  const url = new URL(value);
  return url.protocol === "https:" && !url.username && !url.password && (!origin || url.pathname === "/");
}

// Bindings are immutable for an environment. Avoid importing the same keys on every probe.
const verified = new WeakSet<Env>();

export async function configurationError(env: Env): Promise<string | undefined> {
  if (verified.has(env)) return;
  try {
    const required = [
      "CAPABILITY_ISSUER", "CAPABILITY_AUDIENCE", "CAPABILITY_SIGNING_KEY_ID",
      "CAPABILITY_SIGNING_PRIVATE_KEY_PEM", "CAPABILITY_VERIFY_KEYS_JSON",
      "APNS_TEAM_ID", "APNS_KEY_ID", "APNS_PRIVATE_KEY_PEM", "APNS_TOPICS",
      "FCM_CLIENT_EMAIL", "FCM_PROJECT_ID", "FCM_PRIVATE_KEY_PEM", "ADMIN_TOKEN",
    ] as const;
    for (const name of required) {
      if (!env[name]?.trim()) return `${name} is required`;
    }
    if (!allowedTopics(env).size) return "APNS_TOPICS must include at least one topic";
    for (const name of ["APNS_PRODUCTION_URL", "APNS_SANDBOX_URL", "FCM_SEND_URL"] as const) {
      if (!providerUrl(env[name], true)) return `${name} must be an HTTPS origin`;
    }
    if (!providerUrl(env.FCM_TOKEN_URL, false)) return "FCM_TOKEN_URL must be an HTTPS URL";

    numberSetting(env.CAPABILITY_TTL_SECONDS, "CAPABILITY_TTL_SECONDS", 60);
    numberSetting(env.CAPABILITY_RENEW_GRACE_SECONDS, "CAPABILITY_RENEW_GRACE_SECONDS");
    numberSetting(env.APNS_EXPIRATION_SECONDS, "APNS_EXPIRATION_SECONDS", 1);
    if (numberSetting(env.FCM_TTL_SECONDS, "FCM_TTL_SECONDS", 1) > 2_419_200) {
      return "FCM_TTL_SECONDS must be <= 2419200";
    }
    for (const name of ["APNS_TIMEOUT_MS", "FCM_TIMEOUT_MS"] as const) {
      if (numberSetting(env[name], name, 1) > DELIVERY_BUDGET_MS) {
        return `${name} must be <= ${DELIVERY_BUDGET_MS}`;
      }
    }
    const stale = numberSetting(
      env.IDEMPOTENCY_DISPATCH_TIMEOUT_SECONDS,
      "IDEMPOTENCY_DISPATCH_TIMEOUT_SECONDS",
      Math.floor(DELIVERY_BUDGET_MS / 1000) + 1,
    );
    const retention = numberSetting(
      env.IDEMPOTENCY_RETENTION_SECONDS,
      "IDEMPOTENCY_RETENTION_SECONDS",
      MIN_RETENTION_SECONDS,
    );
    if (stale >= retention) {
      return "IDEMPOTENCY_DISPATCH_TIMEOUT_SECONDS must be less than IDEMPOTENCY_RETENTION_SECONDS";
    }

    const claims = newCapabilityClaims(env, crypto.randomUUID(), 1);
    await verifyCapability(env, await signCapability(env, claims));
    await checkProviderKeys(env);
    verified.add(env);
  } catch (error) {
    return error instanceof SettingError ? error.message : "invalid_configuration";
  }
}
