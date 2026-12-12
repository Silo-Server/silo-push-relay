# Silo push relay

The Cloudflare Worker lives under `src/`. Worker bindings and Durable Object
migrations live in `wrangler.jsonc`.

## Architecture

- `src/index.ts` and `src/config.ts` own the public HTTP surface and capability
  authentication.
- Cloudflare Rate Limiting bindings own ingress, registration, deployment, and
  per-device abuse throttling; there is no daily usage quota.
- `DeploymentObject` owns per-deployment rotation, revocation, and fail-closed
  idempotency in Durable Object SQLite.
- `ProviderTokenObject` caches upstream credentials per provider instance:
  `"apns"` signs provider JWTs and `"fcm"` exchanges a service-account assertion
  for a Google OAuth access token.
- `src/apns.ts` and `src/fcm.ts` build fixed content-private payloads and map
  upstream responses into one shared result shape.
- Production runs at `push.siloserver.org`; `workers.dev` and preview URLs are
  disabled in `wrangler.jsonc`.

## Verification

Run `pnpm install --frozen-lockfile`, `pnpm run check`, `pnpm test` and
`pnpm exec wrangler deploy --dry-run` before a PR. Deploy only on explicit
production authorization. Keep Worker tests sequential because they share
state. Cover changed routes, validation, APNs mapping, rate limits,
idempotency and alarms in `test/*.test.ts`.

## Security & Configuration Tips

- Never accept, store, or log notification content, user identities, server
  URLs, raw bearer capabilities, or plaintext device tokens.
- Reject unknown request fields; this is the anti-smuggling boundary.
- Hash device tokens before storage, logging, idempotency, or rate-limit use.
- Treat ambiguous transport failures as delivery-unknown, never as safe to
  resend.
- Never commit `.dev.vars`, `.env*`, PEM or `.p8` keys, APNs keys, Cloudflare
  credentials, or provider secrets. Runtime secrets live in Cloudflare; CI gets
  only the narrowly scoped deployment token and account ID through the
  branch-selected GitHub `development` or `production` environment.

## Pull requests

Open a PR only when requested. Split changes that can ship separately.
Use a Conventional Commit title and explain the problem, fix and verification
in plain language. Follow [CONTRIBUTING.md](CONTRIBUTING.md) for evidence
and end with the AI disclosure, including exact model, harness and tools.
Keep private data and PR media out of git.
Include privacy, delivery and configuration risks, issue links and redacted
request and response examples.

When asked to monitor a PR, use the host's watch mechanism. Verify new
feedback against the current head. Fix confirmed issues, explain dismissals
and check outstanding reviews as well as CI before handing back.
