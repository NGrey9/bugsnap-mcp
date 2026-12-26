/**
 * BugSnap MCP — AI Coding Agent Prompt, GitHub Issue, Linear Payload & Minimal HAR Formatter
 *
 * Defense-in-depth: ALWAYS runs `redactBugBundle()` prior to rendering so unredacted
 * secrets can NEVER leak into AI prompts, GitHub issues, Linear payloads, or HAR files.
 */

import { redactBugBundle } from './redactor.mjs';

/**
 * Safely renders a value into compact Markdown code-block text.
 * @param {unknown} value
 * @param {number} maxLen
 * @returns {string}
 */
function renderPayloadSnippet(value, maxLen = 2000) {
  if (value === null || value === undefined || value === '') return '';
  let text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  if (text.length > maxLen) {
    text = `${text.slice(0, maxLen)}\n... [truncated ${text.length - maxLen} chars]`;
  }
  // Prevent closing fenced code blocks inside captured content
  return text.replace(/```/g, '\\`\\`\\`');
}

/**
 * Formats headers object as clean `Key: Value` lines.
 * @param {Record<string, string> | undefined} headers
 * @returns {string}
 */
function renderHeaders(headers) {
  if (!headers || typeof headers !== 'object') return '';
  const entries = Object.entries(headers);
  if (entries.length === 0) return '';
  return entries.map(([k, v]) => `${k}: ${v}`).join('\n');
}

/**
 * Builds a minimal HAR 1.2 document from a redacted bug bundle.
 * @param {any} rawBundle
 */
export function formatMinimalHar(rawBundle) {
  const { redacted } = redactBugBundle(rawBundle);

  return {
    log: {
      version: '1.2',
      creator: {
        name: 'BugSnap MCP',
        version: '1.0.0'
      },
      pages: [
        {
          startedDateTime: redacted.capturedAt,
          id: `page_${redacted.id}`,
          title: redacted.page.title || redacted.page.url,
          pageTimings: {}
        }
      ],
      entries: redacted.networkFailures.map((req) => {
        const reqHeaders = Object.entries(req.requestHeaders || {}).map(([name, value]) => ({ name, value }));
        const resHeaders = Object.entries(req.responseHeaders || {}).map(([name, value]) => ({ name, value }));
        const reqText =
          req.requestBody === undefined
            ? ''
            : typeof req.requestBody === 'string'
              ? req.requestBody
              : JSON.stringify(req.requestBody);
        const resText =
          req.responseBody === undefined
            ? ''
            : typeof req.responseBody === 'string'
              ? req.responseBody
              : JSON.stringify(req.responseBody);

        return {
          pageref: `page_${redacted.id}`,
          startedDateTime: req.timestamp,
          time: req.durationMs ?? 0,
          request: {
            method: req.method,
            url: req.url,
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: reqHeaders,
            queryString: [],
            headersSize: -1,
            bodySize: reqText.length,
            ...(reqText
              ? {
                  postData: {
                    mimeType: req.requestHeaders?.['content-type'] || req.requestHeaders?.['Content-Type'] || 'application/json',
                    text: reqText
                  }
                }
              : {})
          },
          response: {
            status: req.status,
            statusText: req.statusText || (req.error ? `Error: ${req.error}` : ''),
            httpVersion: 'HTTP/1.1',
            cookies: [],
            headers: resHeaders,
            content: {
              size: resText.length,
              mimeType: req.responseHeaders?.['content-type'] || req.responseHeaders?.['Content-Type'] || 'application/json',
              text: resText
            },
            redirectURL: '',
            headersSize: -1,
            bodySize: resText.length
          },
          cache: {},
          timings: {
            send: 0,
            wait: req.durationMs ?? 0,
            receive: 0
          }
        };
      })
    }
  };
}

/**
 * Generates a 1-click Structured Markdown Fix Prompt for AI Coding Agents
 * (Antigravity, Cursor, Claude Code, Copilot, Windsurf).
 * @param {any} rawBundle
 * @param {{ agent?: string, includeHarSummary?: boolean }} [options]
 * @returns {string}
 */
export function formatAiFixPrompt(rawBundle, options = {}) {
  const { redacted, report } = redactBugBundle(rawBundle);
  const agent = options.agent || 'generic';
  const mcpUri = `bugsnap://snap/${redacted.id}`;

  const lines = [];
  lines.push(`# Bug Fix Context — ${redacted.title}`);
  lines.push('');
  lines.push(`> **BugSnap ID:** \`${redacted.id}\` | **MCP URI:** \`${mcpUri}\` | **Severity:** \`${redacted.severity.toUpperCase()}\` | **Captured:** \`${redacted.capturedAt}\``);
  lines.push(`> **Zero-Leak Redaction:** ${report.zeroLeakVerified ? 'VERIFIED' : 'CHECK REQUIRED'} (${report.totalRedactions} secrets/PII redacted locally)`);
  lines.push('');

  if (redacted.notes) {
    lines.push('## Reporter Notes');
    lines.push(redacted.notes);
    lines.push('');
  }

  lines.push('## Environment');
  lines.push(`- **URL:** \`${redacted.page.url}\``);
  if (redacted.page.title) lines.push(`- **Page Title:** ${redacted.page.title}`);
  if (redacted.page.viewport) {
    const vp = redacted.page.viewport;
    lines.push(`- **Viewport:** ${vp.width}x${vp.height}${vp.devicePixelRatio ? ` (DPR ${vp.devicePixelRatio})` : ''}`);
  }
  if (redacted.page.framework) lines.push(`- **Detected Framework:** ${redacted.page.framework}`);
  if (redacted.page.userAgent) lines.push(`- **User-Agent:** \`${redacted.page.userAgent}\``);
  if (redacted.page.language) lines.push(`- **Locale:** ${redacted.page.language}`);
  lines.push('');

  if (redacted.domTarget) {
    lines.push('## Target DOM Element');
    lines.push(`- **CSS Selector:** \`${redacted.domTarget.selector}\``);
    if (redacted.domTarget.tagName) lines.push(`- **Tag:** \`<${redacted.domTarget.tagName.toLowerCase()}>\``);
    if (redacted.domTarget.componentHint) lines.push(`- **Component Hint:** \`${redacted.domTarget.componentHint}\``);
    if (redacted.domTarget.textSnippet) lines.push(`- **Visible Text:** "${redacted.domTarget.textSnippet}"`);
    if (redacted.domTarget.rect) {
      const r = redacted.domTarget.rect;
      lines.push(`- **Bounding Box:** x=${r.x}, y=${r.y}, w=${r.width}, h=${r.height}`);
    }
    lines.push('');
  }

  lines.push(`## Console Errors & Warnings (${redacted.consoleEntries.length})`);
  if (redacted.consoleEntries.length === 0) {
    lines.push('_No console errors or warnings captured._');
  } else {
    redacted.consoleEntries.forEach((entry, idx) => {
      lines.push(`### ${idx + 1}. [${entry.level.toUpperCase()}] ${entry.timestamp}`);
      lines.push('```text');
      lines.push(renderPayloadSnippet(entry.message, 2000));
      if (entry.stack) {
        lines.push('--- Stack Trace ---');
        lines.push(renderPayloadSnippet(entry.stack, 3000));
      }
      lines.push('```');
      if (entry.source) lines.push(`Source: \`${entry.source}\``);
    });
  }
  lines.push('');

  lines.push(`## Failed Network Requests (${redacted.networkFailures.length})`);
  if (redacted.networkFailures.length === 0) {
    lines.push('_No failed network requests (HTTP >= 400 or network/timeout errors) captured._');
  } else {
    redacted.networkFailures.forEach((req, idx) => {
      const statusStr = req.status ? `HTTP ${req.status}${req.statusText ? ` ${req.statusText}` : ''}` : `NETWORK ERROR (${req.error || 'failed'})`;
      lines.push(`### ${idx + 1}. \`${req.method} ${req.url}\` -> **${statusStr}**${req.durationMs !== undefined ? ` (${req.durationMs}ms)` : ''}`);
      const reqHdr = renderHeaders(req.requestHeaders);
      if (reqHdr) {
        lines.push('Request Headers (Redacted):');
        lines.push('```http');
        lines.push(reqHdr);
        lines.push('```');
      }
      const reqBody = renderPayloadSnippet(req.requestBody, 1500);
      if (reqBody) {
        lines.push('Request Body (Redacted):');
        lines.push('```json');
        lines.push(reqBody);
        lines.push('```');
      }
      const resBody = renderPayloadSnippet(req.responseBody, 1500);
      if (resBody) {
        lines.push('Response Body (Redacted):');
        lines.push('```json');
        lines.push(resBody);
        lines.push('```');
      }
    });
  }
  lines.push('');

  if (redacted.reproSteps.length > 0) {
    lines.push('## Reproduction Steps');
    redacted.reproSteps.forEach((step, idx) => {
      const targetPart = step.target ? ` on \`${step.target}\`` : '';
      const detailPart = step.detail ? ` — ${step.detail}` : '';
      lines.push(`${idx + 1}. \`${step.action}\`${targetPart}${detailPart} _(${step.timestamp})_`);
    });
    lines.push('');
  }

  lines.push('## Instructions for AI Coding Agent');
  if (agent !== 'generic') {
    lines.push(`_Target Agent Preset: ${agent}_`);
  }
  lines.push('1. Locate the exact component, route handler, or API call corresponding to the stack trace, DOM selector, and failed network endpoint above.');
  lines.push('2. Explain the root cause concisely (distinguish frontend state/validation bug vs backend API contract/status bug).');
  lines.push('3. Propose the minimal, production-safe code fix without introducing regressions.');
  lines.push('4. Add or update an automated test that reproduces the failing condition above and passes with your patch.');

  return lines.join('\n');
}

/**
 * Generates a clean, zero-leak GitHub Issue Markdown object ({ title, body, labels }).
 * @param {any} rawBundle
 * @param {{ includeWatermark?: boolean, repoHint?: string }} [options]
 * @returns {import('../types/bugsnap.d.ts').GitHubIssueOutput}
 */
export function formatGitHubIssue(rawBundle, options = {}) {
  const { redacted, report } = redactBugBundle(rawBundle);
  const includeWatermark = options.includeWatermark !== false;
  const mcpUri = `bugsnap://snap/${redacted.id}`;

  const labels = ['bug', `severity:${redacted.severity}`];
  if (redacted.networkFailures.some((n) => n.status >= 500)) labels.push('backend');
  if (redacted.consoleEntries.length > 0 || redacted.domTarget) labels.push('frontend');

  const lines = [];
  lines.push('## Summary');
  lines.push(redacted.notes || redacted.title);
  lines.push('');
  lines.push('| Field | Value |');
  lines.push('|---|---|');
  lines.push(`| **URL** | \`${redacted.page.url}\` |`);
  lines.push(`| **Severity** | \`${redacted.severity}\` |`);
  lines.push(`| **Viewport** | ${redacted.page.viewport ? `${redacted.page.viewport.width}x${redacted.page.viewport.height}` : 'n/a'} |`);
  lines.push(`| **Framework** | ${redacted.page.framework || 'n/a'} |`);
  lines.push(`| **Captured At** | \`${redacted.capturedAt}\` |`);
  lines.push(`| **MCP Context URI** | \`${mcpUri}\` |`);
  lines.push(`| **Zero-Leak Security** | ${report.zeroLeakVerified ? 'Verified' : 'Warning'} (${report.totalRedactions} secrets/PII scrubbed locally) |`);
  if (options.repoHint) {
    lines.push(`| **Target Repo** | \`${options.repoHint}\` |`);
  }
  lines.push('');

  if (redacted.domTarget) {
    lines.push('## Target Element');
    lines.push(`- Selector: \`${redacted.domTarget.selector}\``);
    if (redacted.domTarget.componentHint) lines.push(`- Component: \`${redacted.domTarget.componentHint}\``);
    if (redacted.domTarget.textSnippet) lines.push(`- Text: "${redacted.domTarget.textSnippet}"`);
    lines.push('');
  }

  if (redacted.reproSteps.length > 0) {
    lines.push('## Steps to Reproduce');
    redacted.reproSteps.forEach((step, i) => {
      lines.push(`${i + 1}. **${step.action}**${step.target ? ` \`${step.target}\`` : ''}${step.detail ? ` — ${step.detail}` : ''}`);
    });
    lines.push('');
  }

  lines.push(`<details open><summary><strong>Console Errors & Warnings (${redacted.consoleEntries.length})</strong></summary>`);
  lines.push('');
  if (redacted.consoleEntries.length === 0) {
    lines.push('_None captured._');
  } else {
    redacted.consoleEntries.forEach((c) => {
      lines.push(`- **[${c.level.toUpperCase()}]** \`${c.timestamp}\``);
      lines.push('  ```text');
      lines.push(`  ${renderPayloadSnippet(c.message, 1000).replace(/\n/g, '\n  ')}`);
      if (c.stack) {
        lines.push(`  ${renderPayloadSnippet(c.stack, 1500).replace(/\n/g, '\n  ')}`);
      }
      lines.push('  ```');
    });
  }
  lines.push('');
  lines.push('</details>');
  lines.push('');

  lines.push(`<details open><summary><strong>Failed Network Requests (${redacted.networkFailures.length})</strong></summary>`);
  lines.push('');
  if (redacted.networkFailures.length === 0) {
    lines.push('_None captured._');
  } else {
    lines.push('| Method | Status | Duration | URL |');
    lines.push('|---|---|---|---|');
    redacted.networkFailures.forEach((n) => {
      lines.push(`| \`${n.method}\` | \`${n.status || 'ERR'}\` | ${n.durationMs ?? '-'}ms | \`${n.url}\` |`);
    });
    lines.push('');
    redacted.networkFailures.forEach((n, idx) => {
      if (n.requestBody !== undefined || n.responseBody !== undefined) {
        lines.push(`**#${idx + 1} ${n.method} ${n.url}**`);
        if (n.requestBody !== undefined) {
          lines.push('```json');
          lines.push(renderPayloadSnippet(n.requestBody, 1000));
          lines.push('```');
        }
        if (n.responseBody !== undefined) {
          lines.push('```json');
          lines.push(renderPayloadSnippet(n.responseBody, 1000));
          lines.push('```');
        }
      }
    });
  }
  lines.push('');
  lines.push('</details>');

  if (includeWatermark) {
    lines.push('');
    lines.push('---');
    lines.push('_Captured with Console + Network + MCP by [BugSnap MCP](https://github.com/NGrey9/bugsnap-mcp) (Zero-Leak Local Redaction)_');
  }

  return {
    title: `[Bug] ${redacted.title}`,
    body: lines.join('\n'),
    labels,
    redactionReport: report
  };
}

/**
 * Generates a ready-to-send Linear GraphQL `issueCreate` JSON payload.
 * @param {any} rawBundle
 * @param {{ teamId?: string, labelIds?: string[], includeWatermark?: boolean }} [options]
 * @returns {import('../types/bugsnap.d.ts').LinearIssuePayload}
 */
export function formatLinearPayload(rawBundle, options = {}) {
  const { redacted, report } = redactBugBundle(rawBundle);
  const gh = formatGitHubIssue(redacted, { includeWatermark: options.includeWatermark });

  /** @type {Record<string, 1 | 2 | 3 | 4>} */
  const priorityMap = {
    critical: 1,
    high: 2,
    medium: 3,
    low: 4
  };

  /** @type {import('../types/bugsnap.d.ts').LinearIssuePayload['variables']['input']} */
  const input = {
    title: gh.title,
    description: gh.body,
    priority: priorityMap[redacted.severity] ?? 3
  };
  if (options.teamId) input.teamId = options.teamId;
  if (Array.isArray(options.labelIds) && options.labelIds.length > 0) {
    input.labelIds = options.labelIds;
  }

  return {
    query: `mutation IssueCreate($input: IssueCreateInput!) {
  issueCreate(input: $input) {
    success
    issue {
      id
      identifier
      title
      url
    }
  }
}`,
    variables: { input },
    metadata: {
      bugSnapId: redacted.id,
      mcpUri: `bugsnap://snap/${redacted.id}`,
      severity: redacted.severity,
      redactionReport: report
    }
  };
}
