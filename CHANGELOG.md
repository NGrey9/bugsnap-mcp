# Changelog

All notable changes to **BugSnap MCP** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-26

### Added
- **BugSnap MCP Pro — Live Polar.sh USD Checkouts (`$29` Indie & `$99` Team):**
  - Wired verified live Polar.sh Merchant of Record checkout links into `docs/index.html` and `README.md` with `target="_blank" rel="noopener noreferrer"`:
    - **Indie Pro (`$29` one-time):** `BUGSNAP-...` License Key (3 activations) + `bugsnap-mcp-pro-v1.0.0.zip` (`87,636` bytes, SHA-256 `a9984e8b8256f6c390a5a6036307086390d772d6d52e0f56def4d7b113b4844f`) & `.sha256`.
    - **Team Pro (`$99` one-time):** `BUGSNAP-TEAM-...` License Key (15 activations) + same verified Pro bundle & `.sha256`.
  - Commercial Pro Pack (`bugsnap-mcp-pro-v1.0.0.zip`) is delivered privately via Polar.sh and kept 100% separate from the public MIT repository (`0` `pro-pack/` directories, `0` commercial Pro `.zip` archives in Git).
- **Legal & Verification Hardening:**
  - Updated `docs/terms.html`, `docs/refund.html`, and `docs/privacy.html` for Polar.sh Merchant of Record licensing and 14-day full refund guarantee while maintaining MIT Free Core (`$0` forever) and Strict CSP (`connect-src 'none'`, `0` CDNs, `0` `innerHTML`).
  - Upgraded `test/repo-hygiene.test.mjs` with exact Polar.sh URL allowlist & Pro bundle separation checks, and added `test/playwright-subpath-audit.py` verifying `/bugsnap-mcp/` (`polarLinksVerified: 2`, `0px` desktop/mobile overflow, active XSS probe `undefined`).

## [1.1.0] - 2026-12-26

### Added
- **Live PII-Redacted Bug Bundle & MCP JSON-RPC Inspector (`docs/`):**
  - 100% client-side offline playground (`docs/index.html`, `docs/app.js`, `docs/styles.css`) under Strict CSP (`connect-src 'none'`) with 3 realistic production presets (`checkout-500`, `react-graphql`, `clean-bundle`), Side-by-Side Raw vs. Redacted Diff viewer, live MCP JSON-RPC 2.0 preview, and zero-leak JSON bundle export.

## [1.0.0] - 2026-12-26

### Added
- **Chrome Extension MV3 (`extension/`):**
  - Minimal Chrome Web Store permissions (`activeTab`, `storage`, `scripting`) with zero `<all_urls>`, zero `host_permissions`, zero `cookies`, strict CSP (`script-src 'self'; object-src 'self'`), and zero `innerHTML`.
  - On-demand MAIN-world ring buffer (`page-hook.js`) capturing `console.error`/`warn`, uncaught exceptions, unhandled rejections, failed `fetch`/`XMLHttpRequest` calls (HTTP `>= 400` or network errors), selector-only breadcrumbs (never typed form values), and interactive DOM Element Picker with React/Vue component hints.
  - Persistent MV3 Service Worker (`background.js`) storing redacted snapshots in `chrome.storage.local` and blocking cleartext remote `http://` collector URLs.
  - 1-click popup actions: Copy AI Fix Prompt (Markdown), Download Redacted Bug Bundle (`.json`), Copy GitHub Issue Markdown, and Push to Local/HTTPS MCP Collector.
- **Zero-Leak Secret & PII Redaction Engine (`core/redactor.mjs`):**
  - Deterministic, idempotent redaction across HTTP headers, URLs (userinfo, query params, fragments, nested encoded redirect URLs), nested/stringified/truncated JSON, form-urlencoded bodies, DOM targets, and console logs.
  - Covers Bearer/Basic tokens (case-insensitive), Cookies, JWTs, OpenAI/Anthropic/Stripe `sk-`/`sk_live_`, GitHub `ghp_`/`github_pat_`, Slack `xoxb-`, Google `AIza`, AWS `AKIA`, PEM private keys, database URLs, Luhn-verified credit cards (string and numeric JSON), emails, and quoted passwords with spaces.
  - `verifyZeroLeak()` audit gate enforced across browser storage, SQLite WAL persistence, and MCP `stdout`.
- **Real stdio JSON-RPC 2.0 MCP Server & Local Collector (`mcp-server/`):**
  - Zero-dependency Node.js implementation using built-in `node:sqlite` (WAL mode) and `node:http`.
  - 5 MCP tools (`list_bug_snaps`, `get_bug_snap`, `get_ai_fix_context`, `search_console_errors`, `export_github_issue`) and 2 MCP Resource URIs (`bugsnap://snap/<id>`, `bugsnap://snap/<id>/prompt`).
  - Hardened `127.0.0.1:4747` HTTP Collector with constant-time SHA-256 Bearer auth, strict CORS allowlist (never `*`, `403` on arbitrary web origins), `413` streaming 1 MiB body limit, `415` MIME check, and `429` sliding-window rate limiting.
  - CLI (`mcp-server/cli.mjs`) supporting `collector`, `config`, `token`, and `mcp` (`--with-collector`).
- **Release Package, Governance & GitHub Pages (`dist/`, `docs/`, `.github/`):**
  - Reproducible Chrome Web Store ZIP artifact `dist/bugsnap-mcp-v1.0.0.zip` (`38,252` bytes, 13 POSIX entries, SHA-256 `0ec5f4c8cac80b344e835849b398fed4a3d0d87ef36c82477e757faf16215624`).
  - MIT License, `SECURITY.md`, `CONTRIBUTING.md`, `glama.json`, cross-platform Linux/Windows CI workflow (`.github/workflows/ci.yml`), and zero-CDN GitHub Pages documentation + Chrome Web Store Privacy Policy (`docs/index.html`, `docs/privacy.html`, `docs/PRIVACY_POLICY.md`, `docs/terms.html`, `docs/refund.html`).
  - Comprehensive automated test suite including adversarial redactor regressions, collector security, real stdio MCP E2E, extension ZIP validation, repo/HTML hygiene, and real Chromium MV3 E2E (`scripts/test-chromium-mv3.py`).
