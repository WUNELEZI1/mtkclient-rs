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

Usage telemetry is **OFF by default** and opt-in (`telemetry on`). Records are
redacted before storage (no paths, emails, IPs, MACs or serials) and sealed
locally with ECIES (`X25519 + HKDF-SHA256 + AES-256-GCM`). The recipient public
key is public by design; the matching **private key must never be committed to
this repository or embedded in a binary**. `telemetry keygen` prints a short
public-key fingerprint (`fp=...`) so the embedded key can be pinned and verified
out of band against a tampered release.

This build has **no telemetry server, relay, endpoint, token, or automatic
network upload**. `telemetry bundle` (alias `telemetry send`) writes a local
JSON file containing only sealed ciphertext envelopes and prints instructions
and a `mailto:` link; the user must manually attach that file to an email sent
to `wunelezi114514@gmail.com`. Whether to send it is entirely the user's
decision, and the local bundle can be inspected or deleted at any time.

Envelope `kid` binds the key identifier into AEAD associated data so keys can
be rotated; legacy v1 envelopes remain decryptable. The maintainer decrypts a
received bundle offline with `telemetry decrypt <file> --key-file <path>` (or
`MTK_TELEMETRY_PRIVKEY`). No account token or private key is embedded in the
client.
