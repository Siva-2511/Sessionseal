# SessionSeal TECH_BIBLE.md

**Purpose.** One page every contributor reads first. If code and this file disagree, fix one of them in the same pull request.

## Repository layout

```text
sessionseal/
  extension/     TypeScript MV3 extension (src/, tests/, manifest.json)
  helper/        Rust native messaging host (src/, tests/)
  docs/          Documentation pack, ADRs, runbooks
```

## Stack and pinning
- **Extension**: TypeScript (strict), `web-ext`, `esbuild`, `Vitest`
- **Helper**: Rust stable, `serde`, `serde_json`, `sha2`, `aes-gcm`, `p256`, `rand`, Windows CNG/TPM (`windows` crate)
- Pin exact versions in lockfiles. Every new dependency needs a one-line justification in the pull request.

## Commands
- Extension: `npm run build`, `npm run test`, `npm run lint`, `npm run start:firefox`
- Helper: `cargo build --release`, `cargo test`

## Security rules
1. Never log, display, or store a cookie value, key material, or token outside the vault. Use the redacting logger only.
2. No `eval`, no remote code, no inline scripts. Strict CSP on extension pages.
3. Treat every web header and page input as hostile; validate before use.
4. Deny by default in the cookie scope engine.
5. No network call that is not to the visited site or its DBSC endpoints.
6. Helper messages are schema-validated; unknown fields are rejected (`#[serde(deny_unknown_fields)]`).
7. Vault entries use **AES-256-GCM** with **HKDF-SHA-256** domain-separated subkeys and **AAD** binding `(origin, cookieStoreId, cookieName)`.
