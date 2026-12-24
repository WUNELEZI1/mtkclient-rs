# Telemetry Worker stub (M4.3)

This directory is the **public, open-source** relay stub. It contains no secrets,
no endpoint address and no data. The client sealing happens locally with ECIES
(`X25519 + HKDF + AES-256-GCM`), so the Worker only ever handles ciphertext.

## Privacy model

- Content confidentiality depends on the recipient **private key**, which stays
  on the maintainer's machine / secrets store and is never in this repository or
  the client binary. The embedded public key is public by design.
- Cloudflare sees transport metadata (IP, timestamp, request size). To avoid
  retaining it, `wrangler.toml` sets `observability.enabled = false` and
  `redact_query_string = true`; `worker.js` never logs request bodies or stores
  `request.cf` / client IP.
- Store collected envelopes in a **private** data repository. Keep the
  GitHub App private key and any shared auth secret in `wrangler secret`.

## Deploy (placeholders only)

1. `cd deploy/telemetry-worker`
2. Create a KV namespace and replace `id = "REPLACE_WITH_KV_NAMESPACE_ID"` in `wrangler.toml`.
3. Set secrets with `npx wrangler secret put TELEMETRY_AUTH_SECRET` (and GitHub
   App secrets when forwarding to a private repository).
4. `npx wrangler deploy`
5. On the client: `MTK_TELEMETRY_ENDPOINT=https://<your-worker>/submit` enables
   `worker-stub`; `telemetry plan` previews the delivery plan without network I/O.

## Status

Both `stub-local-outbox` and `worker-stub` perform **no network I/O**. `worker.js`
is a working validation + KV stub; forwarding to GitHub and the real HTTP client
are intentionally left as the next step once the real endpoint exists.
