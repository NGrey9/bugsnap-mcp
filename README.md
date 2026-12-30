# BugSnap MCP

**Zero-Leak Chrome Extension MV3 + Real stdio JSON-RPC 2.0 MCP Server & Local Loopback Collector for AI Coding Agents.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Node.js >= 22.13](https://img.shields.io/badge/Node.js-%3E%3D22.13%20%280%20Deps%29-38bdf8.svg)](./package.json)
[![Chrome MV3](https://img.shields.io/badge/Chrome%20MV3-Minimal%20Permissions-6366f1.svg)](./extension/manifest.json)
[![MCP Protocol](https://img.shields.io/badge/MCP-JSON--RPC%202.0%20stdio-14b8a6.svg)](./mcp-server/mcp-protocol.mjs)

**[Live Zero-Install Bug Bundle & MCP Inspector](https://ngrey9.github.io/bugsnap-mcp/)** · **[Buy Indie Pro (`$29` USD)](https://buy.polar.sh/polar_cl_R7ydcgNGEYVaz7Nscma25HeWdJer3rkWaJkJS46xwpr)** · **[Buy Team Pro (`$99` USD)](https://buy.polar.sh/polar_cl_G49aQu90RoCFnpbTjUOqicAmTomKp1UQoyTC33DkfoQ)** · **[GitHub Releases (`v1.0.0`)](https://github.com/NGrey9/bugsnap-mcp/releases)** · **[Refund Policy](https://ngrey9.github.io/bugsnap-mcp/refund.html)** · **[Privacy Policy (CWS)](https://ngrey9.github.io/bugsnap-mcp/privacy.html)** · **[Security Policy](./SECURITY.md)** · **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)**

> **Free MIT Core (`$0` Forever) + Optional Pro Pack (Live USD Checkout via Polar.sh Merchant of Record):**
> Try the zero-upload browser inspector at **[ngrey9.github.io/bugsnap-mcp](https://ngrey9.github.io/bugsnap-mcp/)**, or unlock instant **License Key + `bugsnap-mcp-pro-v1.0.0.zip` (`87,636 B`) & `.sha256`** via **[Indie Pro (`$29` one-time)](https://buy.polar.sh/polar_cl_R7ydcgNGEYVaz7Nscma25HeWdJer3rkWaJkJS46xwpr)** or **[Team Pro (`$99` one-time)](https://buy.polar.sh/polar_cl_G49aQu90RoCFnpbTjUOqicAmTomKp1UQoyTC33DkfoQ)** (backed by our [14-Day Refund Policy](https://ngrey9.github.io/bugsnap-mcp/refund.html)).

---

## Why BugSnap MCP?

Debugging browser failures with AI coding agents (**Claude Desktop, Cursor, VS Code Copilot, Windsurf, Claude Code, Antigravity**) typically forces developers to choose between copy-pasting raw console/network dumps that accidentally leak `Authorization` headers, session cookies, and API keys into LLM context windows, or paying `$14/seat/mo`–`$199/mo` for cloud-only SaaS recorders.

**BugSnap MCP** solves both with an **MIT-licensed, zero-dependency, 100% local-first stack**:

- **Chrome Extension MV3 (`extension/`):** On-demand capture of `console.error`/`warn`, uncaught exceptions, unhandled promise rejections, failed `fetch`/`XMLHttpRequest` calls (HTTP `>= 400` or network/timeout errors), passive selector-only breadcrumbs (never typed input values), and an interactive DOM Element Picker with React/Vue component hints.
- **3-Layer Zero-Leak Secret & PII Redaction Engine (`core/redactor.mjs`):** Scrubs credentials and PII locally inside Chrome before storage, clipboard copy, JSON download, or network egress, re-verifies before SQLite WAL persistence, and gates every MCP `stdout` response via `verifyZeroLeak()`.
- **Real stdio JSON-RPC 2.0 MCP Server (`mcp-server/`):** Ships **5 real MCP tools** and **2 MCP Resource URIs** (`bugsnap://snap/<id>` and `bugsnap://snap/<id>/prompt`) backed by Node's built-in `node:sqlite` (WAL mode, zero external npm packages) and a hardened `127.0.0.1:4747` loopback collector.
- **Chrome Web Store Minimal Permissions:** Requests only `activeTab`, `storage`, and `scripting`. Zero `<all_urls>`, zero `host_permissions`, zero `cookies` access, zero telemetry.

---

## System Architecture

```text
[Active Browser Tab (http/https)]
   │  (on-demand via activeTab + chrome.scripting)
   ▼
[extension/page-hook.js (MAIN world ring buffer)]
   │  console error/warn, window.onerror, unhandledrejection,
   │  fetch/XHR >=400 or network error, DOM selector + React/Vue hint
   ▼
[extension/background.js + popup.js]
   │  Layer 1: extension/vendor/redactor.mjs (100% local Zero-Leak verified)
   ├─► 1-Click Copy AI Fix Prompt (Markdown)
   ├─► Download Redacted Bug Bundle (.json) / Copy GitHub Issue / Linear GraphQL
   └─► POST http://127.0.0.1:4747/api/v1/snaps (Timing-Safe Bearer + Strict CORS)
           ▼
[mcp-server/collector.mjs] ──(Layer 2: Re-Redaction + verifyZeroLeak)──► [SQLite WAL (~/.bugsnap-mcp/bugsnaps.sqlite)]
                                                                                ▲
[Claude Desktop / Cursor / VS Code / Windsurf / Claude Code] ◄── stdio JSON-RPC 2.0 (Layer 3 Gate) ── [mcp-server/index.mjs]
```

---

## Quickstart

### Prerequisites

- **Node.js `>= 22.13.0`** (verified on **Node.js `24.11.1`** — built-in `node:sqlite` & `node:test`, **0 npm dependencies to install**)
- **Google Chrome / Chromium** (Manifest V3)

### Step 1: Clone & Verify Locally

```bash
git clone https://github.com/NGrey9/bugsnap-mcp.git
cd bugsnap-mcp

# Optional: rebuild deterministic icons, sync core -> extension/vendor, rebuild ZIP
npm run build

# Run full unit, adversarial redactor, collector security, stdio MCP E2E & repo hygiene tests
npm test
```

### Step 2: Install the Chrome MV3 Extension (Unpacked or Pre-Built ZIP)

**Option A — Load unpacked from source:**
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` directory in your cloned `bugsnap-mcp` repository.

**Option B — Use the verified release ZIP (`dist/bugsnap-mcp-v1.0.0.zip`):**
1. Download `bugsnap-mcp-v1.0.0.zip` from [GitHub Releases (`v1.0.0`)](https://github.com/NGrey9/bugsnap-mcp/releases) or use `dist/bugsnap-mcp-v1.0.0.zip` in this repo.
2. Verify its SHA-256 checksum:
   ```text
   0ec5f4c8cac80b344e835849b398fed4a3d0d87ef36c82477e757faf16215624  dist/bugsnap-mcp-v1.0.0.zip
   ```
3. Unzip to a local folder, open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked** on the extracted folder.

### Step 3: Start the Local Loopback Collector (`127.0.0.1:4747`)

```bash
node mcp-server/cli.mjs collector
```

This generates a cryptographically random token (`~/.bugsnap-mcp/collector.token`, mode `0600`), listens strictly on `127.0.0.1:4747`, and prints:
- **Collector URL:** `http://127.0.0.1:4747/api/v1/snaps`
- **Auth Token:** `bsnap_...`

Open the **BugSnap MCP** Chrome popup → expand **Collector & MCP Settings** → paste the URL and Auth Token → click **Save Settings**.

> **Single-Process Mode:** You can also pass `"--with-collector"` in your MCP server `args` so your IDE spawns both the stdio MCP server and the embedded `127.0.0.1:4747` collector automatically. Run `node mcp-server/cli.mjs token` to print your local collector token.

### Step 4: Configure Your MCP Client (`mcpServers` JSON)

Print a ready-to-paste JSON snippet with your exact local paths via:

```bash
node mcp-server/cli.mjs config
```

Or copy the configuration for your IDE / AI client below (replace `/absolute/path/to/bugsnap-mcp` with your clone path):

#### Claude Desktop (`claude_desktop_config.json`)

- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "bugsnap-mcp": {
      "command": "node",
      "args": [
        "/absolute/path/to/bugsnap-mcp/mcp-server/index.mjs",
        "--with-collector"
      ]
    }
  }
}
```

#### Cursor (`.cursor/mcp.json` or `~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "bugsnap-mcp": {
      "command": "node",
      "args": [
        "/absolute/path/to/bugsnap-mcp/mcp-server/index.mjs",
        "--with-collector"
      ]
    }
  }
}
```

#### VS Code / GitHub Copilot (`.vscode/mcp.json`)

```json
{
  "servers": {
    "bugsnap-mcp": {
      "type": "stdio",
      "command": "node",
      "args": [
        "/absolute/path/to/bugsnap-mcp/mcp-server/index.mjs",
        "--with-collector"
      ]
    }
  }
}
```

#### Windsurf (`~/.codeium/windsurf/mcp_config.json`) & Claude Code (`.mcp.json`)

```json
{
  "mcpServers": {
    "bugsnap-mcp": {
      "command": "node",
      "args": [
        "/absolute/path/to/bugsnap-mcp/mcp-server/index.mjs"
      ]
    }
  }
}
```

*(For Claude Code CLI: `claude mcp add bugsnap-mcp -- node /absolute/path/to/bugsnap-mcp/mcp-server/index.mjs`)*

---

## MCP Tools & Resources

Protocol support: MCP JSON-RPC 2.0 over newline-delimited `stdio` (`2025-03-26` and `2024-11-05`). `stdout` is strictly reserved for JSON-RPC frames; diagnostics write exclusively to `stderr`.

| Primitive | Type | Parameters / URI | Description |
| :--- | :---: | :--- | :--- |
| `list_bug_snaps` | Tool | `limit`, `offset`, `domain`, `severity`, `query` | List stored zero-leak bug bundles with pagination and search filters. |
| `get_bug_snap` | Tool | `id` (required), `includeHar` (boolean) | Return the complete redacted bundle by ID, optionally with sanitized HAR 1.2 entries. |
| `get_ai_fix_context` | Tool | `id` (required), `agent` (`generic`, `claude-desktop`, `cursor`, `claude-code`, `copilot`, `windsurf`, `antigravity`) | Render a structured Markdown Fix Prompt with DOM selector, stack trace, failed HTTP calls, and repro steps. |
| `search_console_errors` | Tool | `query`, `level`, `statusMin`, `limit` | Search console errors, warnings, exceptions, and stack traces across all stored bundles. |
| `export_github_issue` | Tool | `id` (required), `format` (`github` \| `linear`), `includeWatermark`, `repoHint`, `teamId` | Export a sanitized GitHub Issue Markdown document or a Linear GraphQL `issueCreate` JSON payload. |
| `bugsnap://snap/<id>` | Resource | `resources/list`, `resources/read` | Canonical redacted JSON bundle (`application/json`). |
| `bugsnap://snap/<id>/prompt` | Resource | `resources/read` | Rendered Markdown AI Fix Prompt (`text/markdown`). |

---

## Zero-Leak Secret & PII Redactor Architecture

BugSnap MCP enforces deterministic, idempotent redaction across **3 independent boundaries**:

| Defense Layer | Location | Enforcement Behavior |
| :--- | :--- | :--- |
| **Layer 1 — In-Browser Scrub** | `extension/vendor/redactor.mjs` (called by `background.js` & `popup.js`) | Runs `redactBugBundle()` + `verifyZeroLeak()` immediately after active-tab capture, before writing `chrome.storage.local`, copying to clipboard, downloading JSON, or sending HTTP requests. |
| **Layer 2 — Collector & Storage** | `mcp-server/collector.mjs` + `mcp-server/store.mjs` | Re-runs `redactBugBundle()` and aborts with an error if `verifyZeroLeak()` detects any residual secret before inserting into SQLite WAL. Raw SQLite bytes on disk are verified to contain zero raw secrets. |
| **Layer 3 — MCP stdio Output Gate** | `mcp-server/mcp-protocol.mjs` (`assertZeroLeakOutput()`) | Audits every tool response and resource read payload before writing to `stdout`, blocking output if any pattern matches. |

### Redacted Secret & PII Categories

| Category | Examples Scrubbed | Replacement Marker |
| :--- | :--- | :--- |
| **Auth & Session Headers** | `Authorization` (Bearer/Basic, case-insensitive), `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, CSRF/XSRF | `Bearer [REDACTED:BEARER_TOKEN]`, `[REDACTED:COOKIE]`, `[REDACTED:SENSITIVE_HEADER]` |
| **Vendor API Keys & Tokens** | JWTs (`eyJ...`), OpenAI/Anthropic/Stripe `sk-`/`sk_live_`, GitHub `ghp_`/`github_pat_`, Slack `xoxb-`, Google `AIza`, AWS `AKIA`, GitLab `glpat-`, Linear `lin_api_`, npm `npm_`, SendGrid `SG.` | `[REDACTED:JWT]`, `[REDACTED:API_KEY]`, `[REDACTED:SECRET_TOKEN]` |
| **Private Keys & DB URLs** | `-----BEGIN ... PRIVATE KEY-----`, `postgres://user:pass@host`, `mongodb+srv://...`, `redis://...` | `[REDACTED:PRIVATE_KEY]`, `[REDACTED:DB_CREDENTIALS]` |
| **Payment & PII** | Luhn-verified credit cards (dashed, spaced, compact strings & numeric JSON values; preserves safe timestamps & non-Luhn IDs), email addresses, CVV/SSN fields | `[REDACTED:CREDIT_CARD]`, `[REDACTED:EMAIL]`, `[REDACTED:PAYMENT_FIELD]`, `[REDACTED:PII_FIELD]` |
| **Nested & Adversarial Contexts** | URL userinfo, sensitive query params & hash fragments, URL-encoded nested redirect URLs, stringified & truncated JSON bodies, `application/x-www-form-urlencoded` bodies, quoted passwords with spaces, DOM `id`/`classes`/`componentHint` | `[REDACTED:QUERY_PARAM]`, `[REDACTED:PASSWORD_FIELD]`, `[REDACTED:EMAIL_FIELD]` |

---

## Repository Structure

```text
bugsnap-mcp/
├── core/
│   ├── schema.mjs                 # Canonical v1.0.0 schema, URL transport validator, severity inference
│   ├── redactor.mjs               # Deterministic Zero-Leak Redaction Engine, Luhn check & verifyZeroLeak()
│   ├── formatter.mjs              # AI Fix Prompt (Markdown), GitHub Issue, Linear GraphQL, minimal HAR 1.2
│   └── index.mjs                  # Public ESM exports
├── mcp-server/
│   ├── store.mjs                  # Node built-in node:sqlite WAL persistence store (0 deps)
│   ├── collector.mjs              # Hardened 127.0.0.1 HTTP Collector (timing-safe auth, strict CORS, 1 MiB cap)
│   ├── mcp-protocol.mjs           # Real MCP JSON-RPC 2.0 over stdio (5 tools + 2 resources + zero-leak gate)
│   ├── index.mjs                  # stdio MCP Server entrypoint
│   └── cli.mjs                    # CLI subcommands: collector | config | token | mcp
├── extension/
│   ├── manifest.json              # Chrome MV3 minimal permissions (activeTab, storage, scripting)
│   ├── background.js              # MV3 Service Worker (ES module, zero idle-freeze loss via storage.local)
│   ├── page-hook.js               # On-demand MAIN-world ring buffer + Interactive Element Picker
│   ├── popup.html / .css / .js    # Developer-grade Popup UI (strict CSP, zero inline JS, zero innerHTML)
│   ├── vendor/                    # Byte-for-byte synced copies of core/{schema,redactor,formatter}.mjs
│   └── icons/                     # Deterministically generated RGBA PNG icons (16, 32, 48, 128)
├── dist/
│   └── bugsnap-mcp-v1.0.0.zip     # Reproducible POSIX ZIP ready for Chrome Web Store or unpacked loading
├── docs/                          # GitHub Pages site (https://ngrey9.github.io/bugsnap-mcp/) + CWS Privacy Policy
├── scripts/
│   ├── generate-icons.mjs         # Zero-dependency deterministic PNG generator
│   ├── build-extension.mjs        # Sync core -> vendor, validate MV3 manifest, build POSIX ZIP
│   └── test-chromium-mv3.py       # Real Chromium (--headless=new) MV3 Extension + Collector E2E test
├── test/                          # Full Node.js built-in test suite (unit, adversarial, E2E & repo hygiene)
├── types/bugsnap.d.ts             # TypeScript declarations
├── glama.json                     # Glama MCP server ownership metadata
├── .github/workflows/ci.yml       # Cross-platform Linux + Windows CI verification
├── SECURITY.md / CONTRIBUTING.md / CHANGELOG.md / LICENSE
└── package.json / tsconfig.json
```

---

## BugSnap MCP Pro (`v1.2.0` — Live Polar.sh USD Checkouts) & Custom B2B MCP Engineering

BugSnap MCP (`extension/`, `core/`, `mcp-server/`) is **MIT-licensed and free forever ($0)** for solo developers and teams.

For teams and solo engineers wanting instant commercial add-ons, **BugSnap MCP Pro** is available via **Polar.sh (Merchant of Record)** with instant License Key activation and private digital delivery of `bugsnap-mcp-pro-v1.0.0.zip` (**87,636 bytes**, SHA-256 `a9984e8b8256f6c390a5a6036307086390d772d6d52e0f56def4d7b113b4844f`) + `.sha256` checksum — kept 100% separate from this public MIT repository (`0` `pro-pack/` directories and `0` commercial Pro `.zip` archives in public Git):

| Tier | Price (USD) | License Key & Activations | Polar.sh Live Checkout |
| :--- | :---: | :--- | :--- |
| **BugSnap MCP Pro — Indie** | **`$29` One-Time** | `BUGSNAP-...` (`3` activations) + `bugsnap-mcp-pro-v1.0.0.zip` (`87,636 B`) & `.sha256` | [Buy Indie Pro ($29)](https://buy.polar.sh/polar_cl_R7ydcgNGEYVaz7Nscma25HeWdJer3rkWaJkJS46xwpr) |
| **BugSnap MCP Pro — Team** | **`$99` One-Time** | `BUGSNAP-TEAM-...` (`15` activations) + `bugsnap-mcp-pro-v1.0.0.zip` (`87,636 B`) & `.sha256` | [Buy Team Pro ($99)](https://buy.polar.sh/polar_cl_G49aQu90RoCFnpbTjUOqicAmTomKp1UQoyTC33DkfoQ) |

- **Pro Bundle Verification (`bugsnap-mcp-pro-v1.0.0.zip`, `87,636 B`):**
  ```text
  a9984e8b8256f6c390a5a6036307086390d772d6d52e0f56def4d7b113b4844f  bugsnap-mcp-pro-v1.0.0.zip
  ```
- **Merchant of Record & Refund Policy:** Checkout, global VAT/GST/Sales Tax compliance, and receipts are handled by **Polar.sh**, covered by our [14-Day Refund Policy](https://ngrey9.github.io/bugsnap-mcp/refund.html).
- **Custom B2B MCP & Browser Security Engineering (`$5.5k–$15k` fixed-price milestones):**
  - **Studio Contact & Scope Estimator:** [https://ngrey9.github.io/veristack-studio/#contact](https://ngrey9.github.io/veristack-studio/#contact)
  - **Maintainer Email:** [nguyennhanqng123@gmail.com](mailto:nguyennhanqng123@gmail.com)

---

## VeriStack Studio — 8 Active Official MCP Registry Servers

**BugSnap MCP** (`io.github.NGrey9/bugsnap-mcp` · `ghcr.io/ngrey9/bugsnap-mcp:v1.0.0`) is part of the **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)** zero-dependency, Strict-CSP offline ecosystem (`8` active Official MCP Registry servers, `0` telemetry):

| Server | Focus | Live Workbench | Official MCP Registry |
| :--- | :--- | :--- | :--- |
| **BurnClamp (`$9–$39`)** | AI Agent & MCP FinOps · `BigInt` Micro-USD · Bloat X-Ray | [ngrey9.github.io/burnclamp/](https://ngrey9.github.io/burnclamp/) | `io.github.NGrey9/burnclamp` |
| **PinFence (`$9–$39`)** | MCP Tool-Poisoning · `O(n)` Tag-Block Decoder · `mcp.lock.json` | [ngrey9.github.io/pinfence/](https://ngrey9.github.io/pinfence/) | `io.github.NGrey9/pinfence` |
| **HookGuard (`$9–$39`)** | 7-Scheme RFC 4231 HMAC Verifier · `20->100` Loopback Chaos | [ngrey9.github.io/hookguard/](https://ngrey9.github.io/hookguard/) | `io.github.NGrey9/hookguard` |
| **RowFence (`$9–$39`)** | 12 Postgres/Supabase RLS Rules · 4×4 Matrix · pgTAP Gen | [ngrey9.github.io/rowfence/](https://ngrey9.github.io/rowfence/) | `io.github.NGrey9/rowfence` |

Save `$48` (`$97` value -> `$49 USD` one-time) with the **[VeriStack MCP Security + FinOps All-in-One Bundle (Polar.sh)](https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC)** (BurnClamp Team `$39` + PinFence SecOps `$39` + DataExit Starter `$19`) or browse all 8 servers at **[VeriStack Studio](https://ngrey9.github.io/veristack-studio/)**.

---

## AI-Assisted Development Transparency

BugSnap MCP is designed, audited, and maintained by **Nguyen Thanh Nhan** (`NGrey9` / **VeriStack Studio**). Parts of the codebase, documentation, and adversarial test fixtures were developed with AI-assisted coding workflows under human architectural control, manual security review, and deterministic automated verification (unit tests, adversarial secret-leak regressions, real stdio JSON-RPC MCP tests, and live Chromium MV3 verification).

## Maintainer & License

- **Maintainer:** Nguyen Thanh Nhan (`NGrey9` · [VeriStack Studio](https://ngrey9.github.io/veristack-studio/))
- **Email:** `nguyennhanqng123@gmail.com`
- **License:** [MIT License](./LICENSE) (Copyright &copy; 2026 Nguyen Thanh Nhan / VeriStack Studio)
