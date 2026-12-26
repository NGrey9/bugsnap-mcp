import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { verifyZeroLeak } from '../core/redactor.mjs';
import { createCollectorServer } from '../mcp-server/collector.mjs';
import { BugSnapStore } from '../mcp-server/store.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_SERVER_PATH = path.resolve(__dirname, '..', 'mcp-server', 'index.mjs');

class StdioJsonRpcClient {
  constructor(child) {
    this.child = child;
    this.nextId = 1;
    this.pending = new Map();
    this.rawLines = [];
    let buf = '';

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buf += chunk;
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        this.rawLines.push(line);
        const msg = JSON.parse(line);
        const resolver = this.pending.get(msg.id);
        if (resolver) {
          this.pending.delete(msg.id);
          resolver(msg);
        }
      }
    });
  }

  request(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timeout waiting for MCP response to ${method} (id=${id})`));
      }, 8000);
      this.pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  notify(method, params = {}) {
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, params })}\n`);
  }
}

test('Real stdio MCP Server end-to-end: Collector ingest -> spawn stdio JSON-RPC initialize -> tools/list -> all 5 tools/call -> resources -> zero-leak verified', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bugsnap-mcp-e2e-'));
  const dbPath = path.join(tmpDir, 'shared.sqlite');
  const collectorToken = 'bsnap_mcp_e2e_token_0123456789abcdef';

  const collectorStore = new BugSnapStore({ dbPath });
  const collector = createCollectorServer({
    store: collectorStore,
    host: '127.0.0.1',
    port: 0,
    token: collectorToken
  });

  const { url: collectorUrl } = await collector.start();

  const rawSecrets = [
    ['eyJhbGciOiJIUzI1NiJ9', 'eyJ1c2VyIjoiaW50ZWdyYXRpb24ifQ', 'FakeSignatureValue123456789'].join('.'),
    ['sk', 'proj', 'McpIntegrationSecretKey0123456789xyz'].join('-'),
    ['ghp', 'McpIntegrationGitHubToken1234567890abcd'].join('_'),
    ['xoxb', '999999999999', '8888888888888', 'SlackSecretTokenValue'].join('-'),
    ['AIza', 'SyB_McpIntegrationGoogleApiKey123456789'].join(''),
    ['AKIA', 'IOSFODNN7EXAMPLE'].join(''),
    'mcp_bearer_secret_9876543210',
    'cookie_session_raw_8888',
    'engineer@company-secret.dev',
    'UltraSecretPassword!99',
    '4532-0151-1283-0366'
  ];

  let child = null;

  try {
    // Step 1: Push real dirty bug bundle through Local HTTP Collector
    const pushRes = await fetch(`${collectorUrl}/api/v1/snaps`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${collectorToken}`
      },
      body: JSON.stringify({
        id: 'snap_mcp_e2e_01',
        title: `Billing crash for ${rawSecrets[8]}`,
        notes: `Occurred with Authorization: Bearer ${rawSecrets[6]}`,
        page: {
          url: `https://dashboard.acme.io/billing?api_key=${rawSecrets[4]}&password=${rawSecrets[9]}`,
          title: 'Billing Dashboard',
          viewport: { width: 1440, height: 900 },
          framework: 'Next.js'
        },
        domTarget: {
          selector: 'button#upgrade-team-19',
          tagName: 'BUTTON',
          componentHint: 'React:UpgradeModal',
          textSnippet: 'Upgrade ($19/mo flat)'
        },
        consoleEntries: [
          {
            timestamp: '2026-12-26T02:20:00.000Z',
            level: 'error',
            message: `TypeError: Cannot read invoiceId | jwt=${rawSecrets[0]} openai=${rawSecrets[1]} ghp=${rawSecrets[2]} slack=${rawSecrets[3]} aws=${rawSecrets[5]}`,
            stack: 'TypeError: Cannot read invoiceId\n  at UpgradeModal.tsx:42:17'
          }
        ],
        networkFailures: [
          {
            timestamp: '2026-12-26T02:20:01.000Z',
            method: 'POST',
            url: 'https://api.acme.io/v1/subscriptions',
            status: 502,
            statusText: 'Bad Gateway',
            durationMs: 410,
            requestHeaders: {
              Authorization: `Bearer ${rawSecrets[6]}`,
              Cookie: `sid=${rawSecrets[7]}`,
              'Content-Type': 'application/json'
            },
            requestBody: JSON.stringify({
              email: rawSecrets[8],
              password: rawSecrets[9],
              cardNumber: rawSecrets[10],
              plan: 'team_flat_19'
            }),
            responseBody: JSON.stringify({ message: 'Upstream billing timeout' })
          }
        ]
      })
    });
    assert.equal(pushRes.status, 201);

    // Step 2: Spawn real stdio MCP Server child process pointed at the same SQLite DB
    child = spawn(process.execPath, [MCP_SERVER_PATH, '--db', dbPath], {
      stdio: ['pipe', 'pipe', 'pipe']
    });

    const stderrChunks = [];
    child.stderr.on('data', (d) => stderrChunks.push(d.toString('utf8')));

    const client = new StdioJsonRpcClient(child);

    // 2a. initialize
    const initResp = await client.request('initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'bugsnap-test-harness', version: '1.0.0' }
    });
    assert.equal(initResp.jsonrpc, '2.0');
    assert.equal(initResp.result.protocolVersion, '2025-03-26');
    assert.equal(initResp.result.serverInfo.name, 'bugsnap-mcp');
    assert.ok(initResp.result.capabilities.tools);

    // 2b. notifications/initialized + ping
    client.notify('notifications/initialized', {});
    const pingResp = await client.request('ping', {});
    assert.deepEqual(pingResp.result, {});

    // 2c. tools/list
    const listToolsResp = await client.request('tools/list', {});
    const toolNames = listToolsResp.result.tools.map((t) => t.name).sort();
    assert.deepEqual(toolNames, [
      'export_github_issue',
      'get_ai_fix_context',
      'get_bug_snap',
      'list_bug_snaps',
      'search_console_errors'
    ]);

    // 2d. tools/call -> list_bug_snaps
    const listSnapsResp = await client.request('tools/call', {
      name: 'list_bug_snaps',
      arguments: { domain: 'dashboard.acme.io' }
    });
    assert.equal(listSnapsResp.result.isError, undefined);
    assert.equal(listSnapsResp.result.structuredContent.total, 1);
    assert.equal(listSnapsResp.result.structuredContent.items[0].id, 'snap_mcp_e2e_01');

    // 2e. tools/call -> get_bug_snap (with includeHar: true)
    const getSnapResp = await client.request('tools/call', {
      name: 'get_bug_snap',
      arguments: { id: 'snap_mcp_e2e_01', includeHar: true }
    });
    assert.equal(getSnapResp.result.isError, undefined);
    assert.equal(getSnapResp.result.structuredContent.snap.id, 'snap_mcp_e2e_01');
    assert.equal(getSnapResp.result.structuredContent.har.log.version, '1.2');

    // 2f. tools/call -> get_ai_fix_context
    const fixCtxResp = await client.request('tools/call', {
      name: 'get_ai_fix_context',
      arguments: { id: 'snap_mcp_e2e_01', agent: 'antigravity' }
    });
    const fixPrompt = fixCtxResp.result.content[0].text;
    assert.match(fixPrompt, /# Bug Fix Context/);
    assert.match(fixPrompt, /React:UpgradeModal/);
    assert.match(fixPrompt, /HTTP 502 Bad Gateway/);
    assert.match(fixPrompt, /team_flat_19/);

    // 2g. tools/call -> search_console_errors
    const searchResp = await client.request('tools/call', {
      name: 'search_console_errors',
      arguments: { query: 'invoiceId', level: 'error', statusMin: 500 }
    });
    assert.equal(searchResp.result.structuredContent.totalMatches, 1);
    assert.equal(searchResp.result.structuredContent.matches[0].snapId, 'snap_mcp_e2e_01');

    // 2h. tools/call -> export_github_issue (GitHub Markdown & Linear JSON)
    const ghResp = await client.request('tools/call', {
      name: 'export_github_issue',
      arguments: { id: 'snap_mcp_e2e_01', format: 'github', repoHint: 'acme/billing' }
    });
    assert.match(ghResp.result.content[0].text, /acme\/billing/);
    assert.match(ghResp.result.content[0].text, /severity:critical/);

    const linearResp = await client.request('tools/call', {
      name: 'export_github_issue',
      arguments: { id: 'snap_mcp_e2e_01', format: 'linear', teamId: 'lin_team_99' }
    });
    assert.equal(linearResp.result.structuredContent.variables.input.teamId, 'lin_team_99');
    assert.equal(linearResp.result.structuredContent.variables.input.priority, 1);

    // 2i. resources/list & resources/read
    const resList = await client.request('resources/list', {});
    assert.equal(resList.result.resources[0].uri, 'bugsnap://snap/snap_mcp_e2e_01');

    const resRead = await client.request('resources/read', { uri: 'bugsnap://snap/snap_mcp_e2e_01/prompt' });
    assert.equal(resRead.result.contents[0].mimeType, 'text/markdown');
    assert.match(resRead.result.contents[0].text, /UpgradeModal/);

    // Step 3: Assert ZERO secrets leaked across EVERY JSON-RPC message sent on stdout!
    const fullStdout = client.rawLines.join('\n');
    const zeroLeak = verifyZeroLeak(fullStdout);
    assert.equal(zeroLeak.clean, true, `Zero-leak audit failed on MCP stdout: ${JSON.stringify(zeroLeak.findings)}`);
    for (const secret of rawSecrets) {
      assert.equal(fullStdout.includes(secret), false, `CRITICAL MCP STDOUT LEAK: ${secret}`);
    }

    child.stdin.end();
    await new Promise((resolve) => child.once('exit', resolve));
  } finally {
    if (child && !child.killed) {
      child.kill();
    }
    await collector.close();
    collectorStore.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
