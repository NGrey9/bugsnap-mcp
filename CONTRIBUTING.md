# Contributing to BugSnap MCP

Thank you for helping improve local-first, zero-leak browser debugging for AI coding agents and the Model Context Protocol (MCP) ecosystem.

## Prerequisites

- **Node.js `>= 22.13.0`** (verified on **Node.js `24.11.1`** — uses built-in `node:sqlite` and `node:test`, zero runtime npm dependencies)
- **Git**
- *(Optional, for live Chromium MV3 E2E)* **Python `>= 3.10`** with **Playwright** (`pip install playwright && playwright install chromium`)

## Core Engineering Principles

1. **Zero External Runtime Dependencies:** `core/`, `mcp-server/`, `extension/`, and `scripts/` rely strictly on standard Node.js built-ins and Web/Chrome MV3 APIs. Do not add third-party packages without a dedicated security review.
2. **Canonical `core/` → `extension/vendor/` Sync:** Never edit `extension/vendor/*.mjs` directly. Edit `core/{schema,redactor,formatter}.mjs` and run `npm run build` so vendored copies and `dist/bugsnap-mcp-v1.0.0.zip` remain byte-for-byte synchronized.
3. **Minimal Chrome Web Store Permissions:** Keep `extension/manifest.json` restricted to `activeTab`, `storage`, and `scripting`. Never introduce `<all_urls>`, `host_permissions`, `cookies`, or external scripts/CDNs.
4. **Adversarial Redaction Regressions:** Any change touching `core/redactor.mjs`, URL/body parsing, formatters, collector auth/CORS, or MCP handlers must include automated regression tests in `test/` (including `verifyZeroLeak()` and idempotency checks).
5. **No Secrets, Databases, or Local Paths:** Never commit `.sqlite*` files, `collector.token`, `.env`, real credentials, or hardcoded local filesystem paths.
6. **AI-Assisted Contributions:** AI-assisted contributions are welcome provided you have personally audited every line, verified security boundaries and redaction edge cases, passed the full test suite locally, and noted material AI assistance in your pull request description.

## Local Verification Workflow

Run all checks locally before opening a pull request:

```bash
# 1. Regenerate icons, sync core/ -> extension/vendor/, validate MV3 manifest & build ZIP
npm run build

# 2. Run the full zero-dependency Node.js test suite
#    (Redactor + Adversarial Suite, Formatters, Collector Security, Real stdio MCP E2E, Extension ZIP & Repo Hygiene)
npm test

# 3. Optional: Run real Chromium (--headless=new) MV3 Extension + Collector E2E
npm run test:chromium
```

## Pull Request Process

1. Fork [https://github.com/NGrey9/bugsnap-mcp](https://github.com/NGrey9/bugsnap-mcp) and create a focused branch from `main`.
2. Keep pull requests scoped to a single feature, security improvement, or bugfix with clear commit messages.
3. Ensure both `ubuntu-latest` and `windows-latest` CI jobs pass cleanly.
4. Update `README.md`, `docs/`, or `CHANGELOG.md` whenever user-facing MCP tools, CLI flags, redaction categories, or extension UI change.

## Licensing

By contributing to BugSnap MCP, you agree that your contributions will be licensed under the [MIT License](./LICENSE).

## Security Issues

Please follow [SECURITY.md](./SECURITY.md) for private vulnerability reporting rather than opening a public issue.
