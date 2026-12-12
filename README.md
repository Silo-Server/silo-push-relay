# Silo Push Relay

Silo Push Relay lets a self-hosted Silo Server wake the Silo app when something
needs its attention. It provides the small piece of shared infrastructure needed
to reach platform push services without putting Silo's provider credentials on
every self-hosted server.

The relay is not a store for notifications and does not carry your notification
content. Your library activity, media names, notification titles and bodies,
user names, profile names, and server address stay between your Silo Server and
your devices.

## How it works

1. A Silo Server registers with the relay and receives an opaque deployment ID
   and a signed, expiring capability.
2. When the app needs to be notified, the server sends an authenticated,
   content-free delivery request. The relay accepts only the fields required to
   route and safely deduplicate that request.
3. The relay validates and rate-limits the request, constructs a fixed generic
   push, and forwards it to Apple Push Notification service (APNs) for Apple
   devices or Firebase Cloud Messaging (FCM) for Android devices.
4. APNs delivers either a generic **New notification available** alert or a
   background wake; FCM delivers a data-only wake that the Android app turns
   into a local notification. The push carries only opaque IDs: the delivery
   ID and, when the server sends them, the server and profile IDs. The app
   uses these to fetch the actual content from the right Silo Server and
   profile. Notification content is never sent through the relay.

The relay can replay a result while the same deployment uses the same
`Idempotency-Key` and payload and the record is retained. A new deployment
has a separate ledger. The sender must stop if it loses access to the ledger
of a possibly accepted push. Provider acceptance does not confirm that a
device displayed the alert.

## Delivery contract

Supply both `server_id` and `profile_id` or omit both. IDs must be nonempty,
well formed and free of surrounding whitespace. The relay accepts APNs tokens
of 64 to 256 hexadecimal characters. Background Apple pushes carry only
`content-available` inside `aps`. For Android private alerts, a collapse ID
equal to the delivery ID stays in the request digest but is omitted from the
FCM payload. This avoids consuming FCM's four pending collapse keys with
unrelated alerts. A distinct explicit collapse key still groups updates.

| Response | Sender action |
| --- | --- |
| `200 accepted` | Record provider acceptance. |
| `401 deployment_disabled` | Pause delivery until an administrator registers again. |
| `409 delivery_unknown` | Stop. The provider may have received the request. |
| `422 apns_rejected` or `fcm_rejected` | End the attempt. Check the device action or legacy reason before retiring a registration. |
| `425 idempotency_in_progress` | Wait for the original attempt and retry with the same key. |
| `429` or `5xx` | Respect `Retry-After` and the remaining replay window. Keep the key and deployment. |

New provider rejections include `provider_reason` and `device_action` (`keep` or `retire`).
An APNs 410 may include `invalidated_at_ms` in Unix milliseconds. Compare it
with the registration time before retiring the token. An Apple 5xx delays
retry for at least 15 minutes. An FCM 429 without a delay defaults to one
minute. The relay enforces provider delays even if its first response is lost.

The Worker budgets 12 seconds from request entry for provider work, including
a possible credential refresh. `/healthz` reports liveness. `/readyz` checks
configuration and local key operations without sending a push. Deployment
verification requires a ready response.

## Upgrade and rollback

Set `IDEMPOTENCY_RETENTION_SECONDS` to at least `86400` in each Wrangler
environment. Earlier builds accepted overrides as low as 60 seconds. Raise
any shorter setting before upgrading. The sender can replay for up to
23 hours and 55 minutes, so an earlier deletion could allow another push.
At cleanup, the relay extends shorter deadlines to at least 24 hours from
the last update. Longer deadlines stay in effect. Increasing retention
cannot restore rows that have already been deleted.

To look up a retained result, retry with the original key and fields, even
if an earlier relay accepted just one routing ID. A matching recorded result
replays unchanged. A partial target cannot start another dispatch. Changing
the payload under the same key returns 422. A fresh key starts a new attempt
and could duplicate a push.

A retained 422 from an older relay has the original message and may lack
`provider_reason`, `device_action` and `invalidated_at_ms`. Silo Server checks
the provider's rejection code and falls back to its known device reasons in
that message. An unrecognized rejection keeps the registration. The relay
cannot reconstruct a missing invalidation time. A changed registration
remains protected by the sender's database check during delivery.

For rollback, keep the code that enforces stored provider delays. A build
that treats every retryable row as immediately eligible can send early
when a client lost the original response. If that code cannot be retained,
pause sends before rollback. Resume only after restoring support for the
stored delays or confirming that all outstanding delays have expired.
A provider delay may exceed the ordinary retention window.

## Infrastructure

The relay runs on [Cloudflare Workers](https://developers.cloudflare.com/workers/)
instead of a traditional application server. Requests enter Cloudflare's global
network close to the sending Silo Server, and the service can scale without a
central server or database becoming a bottleneck. Cloudflare also provides
automatic DDoS protection, while application-level rate limits add safeguards
for registrations, deployments, and individual devices.

The deployment is pinned to the dedicated Silo Server Cloudflare account in
`wrangler.jsonc`. GitHub Actions must use an account-scoped API token for that
same account; a mismatched account ID fails deployment instead of publishing
the relay into a personal Cloudflare account.

The relay's signing keys and APNs and FCM credentials are stored as encrypted
Worker secrets, separate from the source code and deployment configuration. The
serverless design also means there is no public origin server, operating system,
or long-running database for the Silo team to expose or maintain.

## Privacy by design

The relay is intentionally unable to accept arbitrary notification payloads.
Unknown fields are rejected, so a server cannot accidentally include a title,
message body, media name, user identity, or server URL.

To deliver a push, the relay briefly processes:

- the IP address the self-hosted Silo Server uses to contact the relay, for
  abuse prevention and rate limiting;
- an opaque deployment ID and signed capability;
- the APNs device token, environment, and app topic, or the FCM registration
  token;
- opaque device and delivery IDs;
- an optional pair of server and profile IDs, which together tell the app
  where to fetch the notification; and
- the delivery mode and optional badge or collapse identifier.

The device token and raw delivery request are used only while handling the
request. The relay application does not persist or log them. The server IP is
not placed in relay application storage or application logs.

The relay persists only the minimum state needed to operate safely:

- an opaque deployment's active or revoked status and credential generation;
- short-lived idempotency and credential-rotation records; and
- a one-way hash of each delivery request plus its redacted delivery outcome.

Rotation records become eligible for cleanup 24 hours after creation. A send
reserves a 24 hour replay window from the start of dispatch. A retryable
outcome, another dispatch, or marking a stale dispatch unknown starts a new
window. If a provider requires a longer wait, the retry record stays until
that delay expires. Replays of completed results do not extend the window.
Cleanup runs in batches at the next hour boundary. A delayed alarm or a backlog can keep a record
longer. Live row deletion is separate from [Cloudflare recovery history](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/#pitr-point-in-time-recovery-api).

Each provider has a separate operational cache with one issued provider token,
its issue and refresh times, and a configuration digest. The relay replaces
the record on refresh or removes it on invalidation. An expired record can
remain while the provider is idle. The cache contains no device registration
or push content.

The relay does not have Silo user accounts, does not know who a device belongs
to, and does not use relay traffic for advertising, profiling, or analytics.
APNs and FCM necessarily receive the device token and the fixed generic
payload, including its delivery ID and any server and profile IDs the server
supplied, in order to deliver the push; Cloudflare processes relay traffic at
the network edge where the service runs.

## Development

Use Node.js 22 and pnpm 10:

```sh
pnpm install --frozen-lockfile
pnpm run check
pnpm test
pnpm exec wrangler deploy --dry-run
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Production
deployment is intentionally separate from the validation commands above.
