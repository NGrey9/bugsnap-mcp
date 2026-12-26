# Security Policy

## Supported Versions

Security updates are maintained for the active `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately through either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/bugsnap-mcp/security/advisories/new](https://github.com/NGrey9/bugsnap-mcp/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[BugSnap MCP Security]`)

Please include:
- Affected component (`core/redactor.mjs`, `extension/`, `mcp-server/collector.mjs`, `mcp-server/mcp-protocol.mjs`, or `docs/`) and commit SHA or release tag.
- Minimal reproduction steps or payload showing the leak, bypass, or vulnerability, plus observed vs. expected behavior.
- Potential security impact (e.g., redaction bypass / secret leak, CORS bypass, authentication bypass, cleartext credential egress, XSS/CSP bypass, or DoS).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Severity Classification:** Within **5 business days**, confirming reproducibility and target remediation timeline.
- **Critical Secret-Leak or Auth-Bypass Bugs:** Prioritized for emergency patch release and regression test coverage within **24–72 hours** of verification.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement once a verified patch and adversarial regression test are published.
- **Credit:** Reporters are credited in `CHANGELOG.md` and GitHub Security Advisories unless anonymity is requested.

## Security Architecture & Tested Invariants

BugSnap MCP enforces the following defense-in-depth invariants covered by automated tests:

1. **3-Layer Zero-Leak Secret & PII Redaction:**
   - **Layer 1 (In-Browser):** `extension/vendor/redactor.mjs` scrubs secrets and PII locally inside Chrome before anything touches `chrome.storage.local`, clipboard, JSON download, or network egress.
   - **Layer 2 (Collector & SQLite Store):** `mcp-server/store.mjs` re-runs `redactBugBundle()` and blocks persistence via `verifyZeroLeak()` before writing to SQLite WAL on disk.
   - **Layer 3 (MCP stdio Output Gate):** `mcp-server/mcp-protocol.mjs` enforces `assertZeroLeakOutput()` before emitting any JSON-RPC 2.0 response on `stdout`.
2. **Minimal Chrome MV3 Permissions:** Requests only `activeTab`, `storage`, and `scripting`. Zero `<all_urls>`, zero `host_permissions`, zero `cookies` access, strict `script-src 'self'; object-src 'self'` CSP, zero `innerHTML` in `popup.js`, and zero passive form-input value capture in `page-hook.js`.
3. **Hardened Local Collector (`127.0.0.1:4747`):**
   - Refuses non-loopback bind addresses (`0.0.0.0`, LAN IPs) by default.
   - Constant-time SHA-256 digest comparison (`crypto.timingSafeEqual`) for Bearer / `X-BugSnap-Token` auth.
   - Strict CORS allowlist (never emits `Access-Control-Allow-Origin: *`; rejects arbitrary web origins with `403`).
   - Enforces `application/json` (`415`), streaming 1 MiB body limit (`413`), and sliding-window rate limiting (`429`).
4. **Transport Security in Extension:** `validateCollectorUrl()` allows `http://` strictly for loopback (`127.0.0.1`, `localhost`, `::1`), requires `https://` for any remote host, rejects URL-embedded credentials, and blocks non-HTTP(S) schemes.
