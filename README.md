# SessionSeal

**Hardware/OS-bound Session Cookie Protection for Firefox (Manifest V3 + Native Helper)**

SessionSeal protects your logged-in Firefox sessions against **infostealer malware** that copies browser profile files (`cookies.sqlite`, extension storage) to replay your sessions on another machine—without ever needing your password or 2FA.

---

## Architecture

```mermaid
flowchart LR
    Web["Websites / Local Testbed"] <-->|"HTTPS / HTTP"| Net["Firefox Network Stack"]
    Net -->|"webRequestBlocking\n(strip Set-Cookie)"| Ext["SessionSeal Extension (TS, MV3)"]
    Ext -->|"Inject Cookie Header\n(onBeforeSendHeaders)"| Net
    Ext <-->|"Non-extractable CryptoKey\nAES-256-GCM + HKDF-SHA-256"| Vault["Encrypted Vault\n(extension storage)"]
    Ext <-->|"Native Messaging\n(stdio JSON)"| Helper["Native Helper\n(Python DPAPI / Rust TPM)"]
    Helper <-->|"CryptProtectData + Entropy\n(or TPM 2.0 NCrypt)"| OS["Windows DPAPI / TPM 2.0"]
```

---

## How Sealed Mode Works

```mermaid
sequenceDiagram
    participant Site as Website
    participant FF as Firefox
    participant Ext as SessionSeal Extension
    participant Help as Native Helper (DPAPI/TPM)

    Site->>FF: HTTP 200 + Set-Cookie: sid=...
    FF->>Ext: webRequest.onHeadersReceived (blocking)
    Ext->>Help: unwrap_dek (once per unlock)
    Help-->>Ext: 256-bit DEK (imported non-extractable, raw zeroized)
    Ext->>Ext: Derive subkey via HKDF-SHA-256(origin, container)
    Ext->>Ext: Encrypt cookie with AES-256-GCM + AAD
    Ext-->>FF: Strip Set-Cookie (never written to cookies.sqlite)

    Note over FF,Ext: Later request to the same site
    FF->>Ext: webRequest.onBeforeSendHeaders (blocking)
    Ext->>Ext: Decrypt & verify scope (Domain, Path, Secure, SameSite)
    Ext-->>FF: Inject Cookie: sid=...
```

---

## Security Layers & Encryption

| Layer | Implementation | Protection |
| :--- | :--- | :--- |
| **1. Vault Encryption** | **AES-256-GCM** (96-bit random IV, 128-bit auth tag) | Confidentiality & integrity of every sealed cookie |
| **2. Key Derivation** | **HKDF-SHA-256** per `(origin, cookieStoreId)` | Domain & container separation |
| **3. Context Binding** | **AAD** = `origin\|cookieStoreId\|cookieName` | Prevents ciphertext transplanting or swapping |
| **4. Memory Hardening** | **Non-extractable `CryptoKey`** + `Uint8Array.fill(0)` | Raw DEK bytes are zeroized immediately after import |
| **5. Key Wrapping** | **Windows DPAPI** (`CRYPTPROTECT_UI_FORBIDDEN` + app entropy) | Vault copied to another PC cannot be decrypted |
| **6. Scope Engine** | Deny-by-default RFC 6265bis (`Domain`, `Path`, `Secure`, `SameSite`) | Prevents leaking cookies to wrong origins |
| **7. Diagnostics** | Allow-listed **Redacting Logger** | Zero secrets in exported diagnostic logs |
| **8. Private Windows** | Excluded by policy (`details.incognito`) | No vault writes from private browsing |

### Honest Threat Model & Limitations
- **What SessionSeal stops (`ADV-1`):** Offline / file-copy infostealers that exfiltrate your Firefox profile (`cookies.sqlite`, `storage.local`) and replay them elsewhere.
- **What no user-space extension can 100% stop (`ADV-2`):** Live malware actively running as your Windows user while the vault is unlocked can read Firefox's live process memory or ride your open browser session. **Mitigations:** Use **Lock Vault** when idle, keep cookies short-lived (DBSC), and upgrade to **TPM 2.0 + Windows Hello** in the Rust helper.

---

## Quick Start (Windows + Firefox)

### 1. Register the Lightweight Python DPAPI Helper (No Rust/VS Build Tools needed)
Run in PowerShell:
```powershell
New-Item -Path "HKCU:\Software\Mozilla\NativeMessagingHosts\com.sessionseal.helper" -Force
Set-ItemProperty -Path "HKCU:\Software\Mozilla\NativeMessagingHosts\com.sessionseal.helper" -Name "(default)" -Value "D:\Download\SessionSeal\helper\com.sessionseal.helper.json"
```

### 2. Build & Load the Firefox Extension
```powershell
cd D:\Download\SessionSeal\extension
npm install
npm run typecheck
npm run build
```
1. Open Firefox → `about:debugging#/runtime/this-firefox`
2. Click **Load Temporary Add-on...**
3. Select `D:\Download\SessionSeal\extension\dist\manifest.json`

### 3. Test Safely with the Local Server
```powershell
python D:\Download\SessionSeal\server.py
```
1. Open `http://localhost:8000/whoami` → shows `(none)`
2. Click **SessionSeal** toolbar icon → **Protect this site**
3. Open `http://localhost:8000/login`, then `http://localhost:8000/whoami` → shows `sid=TESTVALUE123`
4. Open DevTools (`F12`) → **Storage → Cookies** → empty (cookie is sealed off-disk).

---

## Documentation
- [TECH_BIBLE.md](TECH_BIBLE.md) — Contributor & security rules
- [SessionSeal Project Documentation Pack.md](../SessionSeal%20Project%20Documentation%20Pack.md) — Full 50-document project pack (Discovery, PRD, Threat Model, ADRs, Test Strategy, Runbooks)
