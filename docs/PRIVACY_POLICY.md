# Privacy Policy — BugSnap MCP

**Effective Date:** December 26, 2026  
**Publisher / Maintainer:** Nguyen Thanh Nhan — VeriStack Studio (`NGrey9`)  
**Products Covered:** BugSnap MCP Capture (Chrome Extension MV3) & BugSnap MCP Server  
**Hosted Privacy Policy URL (Chrome Web Store):** [https://ngrey9.github.io/bugsnap-mcp/privacy.html](https://ngrey9.github.io/bugsnap-mcp/privacy.html)

## 1. 100% Local-First & Zero Telemetry

BugSnap MCP Capture and the BugSnap MCP Server are built as **100% local-first, zero-telemetry developer tools**:

- **Zero Analytics & Zero Tracking:** No Google Analytics, no advertising SDKs, no crash telemetry, no external CDN scripts, and no background phone-home requests.
- **Zero Accounts Required:** Works completely offline without sign-up, login, or cloud sync.
- **Strictly User-Initiated Egress:** Captured snapshots stay locally inside `chrome.storage.local` or your local filesystem unless you explicitly click **Send to Local/Cloud MCP Collector** to push an already-redacted bundle to your local loopback collector (`http://127.0.0.1:4747`) or an HTTPS collector URL you manually configure.

## 2. Minimal Chrome MV3 Permissions

BugSnap MCP Capture requests only the minimum Manifest V3 permissions required for on-demand bug capture:

| Permission | Purpose | What It Never Does |
| :--- | :--- | :--- |
| `activeTab` | Temporary, user-initiated access to the currently active tab only when you click Capture or Element Picker. | Never requests `<all_urls>`, persistent `host_permissions`, or background tab access. |
| `scripting` | On-demand injection of `page-hook.js` into the active `http://`/`https://` tab to collect console errors/warnings, failed `fetch`/`XHR` calls (HTTP >=400 or network error), and an optional DOM CSS selector. | Never injects automatically on page load; never records typed form input values in breadcrumbs. |
| `storage` | Stores your latest locally redacted bug bundle and local collector configuration in `chrome.storage.local`. | Never syncs secrets to external servers or reads browser `cookies` / browsing `history`. |

## 3. Deterministic 3-Layer Zero-Leak Secret & PII Redaction

Before any snapshot touches `chrome.storage.local`, clipboard, JSON download, or network egress, `extension/vendor/redactor.mjs` runs locally inside Chrome to redact:

- **HTTP Auth & Session Headers:** `Authorization` (Bearer/Basic), `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, CSRF/XSRF tokens.
- **Vendor Keys & Tokens:** JWTs, OpenAI/Anthropic/Stripe `sk-`/`sk_live_`, GitHub `ghp_`/`github_pat_`, Slack `xoxb-`, Google `AIza`, AWS `AKIA`, private PEM blocks, database connection passwords.
- **PII & Payment Data:** Luhn-verified credit card numbers (both strings and numeric JSON values), email addresses, passwords (including quoted passwords with spaces), CVV/SSN fields across URLs, query parameters, hash fragments, nested redirect URLs, form bodies, nested/stringified/truncated JSON bodies, DOM IDs/classes, and console logs.

When using the local Node.js Collector (`mcp-server/collector.mjs`), a second re-redaction + `verifyZeroLeak()` pass executes before SQLite WAL persistence, and a third output gate executes before any JSON-RPC 2.0 response leaves MCP `stdout`.

## 4. Chrome Web Store User Data Policy (Limited Use)

The use of information received from Chrome browser APIs adheres strictly to the **Chrome Web Store User Data Policy**, including the Limited Use requirements:

- Data is processed strictly to provide the local debugging, redaction, and MCP export features explicitly invoked by the user.
- User data is **never** sold, rented, or transferred to third-party advertisers, data brokers, or unrelated AI model training pipelines.

## 5. Data Retention, Deletion & Contact

- Click **Clear** in the extension popup or uninstall the extension to erase all `chrome.storage.local` data immediately.
- Delete `~/.bugsnap-mcp/` to remove local SQLite databases (`bugsnaps.sqlite`) and local auth tokens (`collector.token`).
- Contact the maintainer for privacy or security questions:
  - **Maintainer:** Nguyen Thanh Nhan (`NGrey9` / VeriStack Studio)
  - **Email:** `nguyennhanqng123@gmail.com`
  - **Repository:** [https://github.com/NGrey9/bugsnap-mcp](https://github.com/NGrey9/bugsnap-mcp)
  - **Studio Contact:** [https://ngrey9.github.io/veristack-studio/#contact](https://ngrey9.github.io/veristack-studio/#contact)
