# Security Policy / 安全策略

## Reporting a vulnerability

Please open a private security advisory on GitHub:
<https://github.com/WUNELEZI1/mtkclient-rs/security/advisories/new>

Do not disclose exploitable details in public issues before a fix is released.

## Release verification

Every tagged release publishes:

- `mtkclient-rs-windows-x86_64.zip` — signed when a code-signing certificate is configured.
- `SHA256SUMS.txt` — SHA-256 for every artifact.
- `sbom.cdx.json` — CycloneDX 1.5 software bill of materials.

Verify the checksum before flashing:

```bash
sha256sum -c SHA256SUMS.txt
```

On Windows:

```bat
certutil -hashfile mtkclient-rs-windows-x86_64.zip SHA256
```

Compare the output with the matching line in `SHA256SUMS.txt`. If the archive is Authenticode-signed, `signtool verify /pa` (or the file properties dialog) must report a valid signature.

## Scope

This tool performs low-level storage writes. Destructive operations require explicit confirmation (`DangerConfirm`); release builds never bypass it. Reports about bricking risks, signature bypasses, or unsafe default behaviour are treated as security issues.

## Optional telemetry privacy model

Usage telemetry is **OFF by default** and opt-in (`telemetry on`). Before any
data leaves the machine it is redacted (no paths, emails, IPs, MACs or serials)
and sealed locally with ECIES (`X25519 + HKDF-SHA256 + AES-256-GCM`). The
recipient public key is public by design; the matching **private key must never
be committed to this repository or embedded in a binary**. `telemetry keygen`
prints a short public-key fingerprint (`fp=...`) so the embedded key can be
pinned and verified out of band against a tampered release.

The relay (`deploy/telemetry-worker/`) is open source and holds no decryption
key. Open source does not weaken content confidentiality: Cloudflare, GitHub and
the Worker see only sealed envelopes. It does **not** hide transport metadata
(IP, timestamp, request size) from Cloudflare — the Worker stub therefore
disables Workers Logs, never logs bodies, and never stores client IP. Collected
envelopes belong in a private data repository; GitHub App keys and auth secrets
are configured via `wrangler secret`, never in source.

Envelope `kid` binds the key identifier into AEAD associated data so keys can
be rotated; legacy v1 envelopes remain decryptable. Both built-in transports
(`stub-local-outbox`, `worker-stub`) are offline stubs and perform no network I/O.
