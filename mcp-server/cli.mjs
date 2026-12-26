#!/usr/bin/env node
/**
 * BugSnap MCP CLI
 *
 * Commands:
 *   collector [--port 4747] [--db path] [--token secret]   Start 127.0.0.1 HTTP Collector daemon
 *   config    [--db path]                                  Print MCP JSON config for Claude Desktop / Cursor / VS Code / Windsurf
 *   token                                                  Print/initialize local collector auth token
 *   mcp       [--db path] [--with-collector]               Run MCP stdio JSON-RPC 2.0 server
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createCollectorServer,
  DEFAULT_COLLECTOR_PORT,
  ensureCollectorToken
} from './collector.mjs';
import { createMcpHandler, startStdioTransport } from './mcp-protocol.mjs';
import { BugSnapStore, getDefaultDbPath } from './store.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const serverEntryPath = path.resolve(__dirname, 'index.mjs');

function parseFlags(argv) {
  /** @type {Record<string, string | boolean>} */
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    }
  }
  return flags;
}

async function runCollector(flags) {
  const dbPath = typeof flags.db === 'string' ? flags.db : getDefaultDbPath();
  const port = typeof flags.port === 'string' ? Number(flags.port) : DEFAULT_COLLECTOR_PORT;
  const tokenInfo = typeof flags.token === 'string'
    ? { token: flags.token, tokenPath: '(cli:--token)' }
    : ensureCollectorToken();

  const store = new BugSnapStore({ dbPath });
  const collector = createCollectorServer({
    store,
    port,
    token: tokenInfo.token
  });

  const info = await collector.start();
  console.log('BugSnap MCP Local Collector is running');
  console.log(`  URL        : ${info.url}/api/v1/snaps`);
  console.log(`  Health     : ${info.url}/health`);
  console.log(`  SQLite DB  : ${dbPath}`);
  console.log(`  Token file : ${tokenInfo.tokenPath}`);
  console.log(`  Auth Token : ${info.token}`);
  console.log('\nPaste the URL and Auth Token into the BugSnap Chrome Extension Settings.');

  const stop = async () => {
    await collector.close();
    store.close();
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
}

function runConfig(flags) {
  const dbPath = typeof flags.db === 'string' ? flags.db : getDefaultDbPath();
  const tokenInfo = ensureCollectorToken();

  const mcpJson = {
    mcpServers: {
      'bugsnap-mcp': {
        command: 'node',
        args: [serverEntryPath, '--db', dbPath],
        env: {
          BUGSNAP_DB_PATH: dbPath
        }
      }
    }
  };

  console.log('# Paste into Claude Desktop / Cursor (.cursor/mcp.json) / VS Code (.vscode/mcp.json) / Windsurf / Claude Code (.mcp.json):');
  console.log(JSON.stringify(mcpJson, null, 2));
  console.log('\n# Start the local collector in another terminal so the Chrome Extension can push bugs:');
  console.log(`node "${__filename}" collector`);
  console.log(`# Extension Collector Token: ${tokenInfo.token}`);
}

async function runMcp(flags) {
  const dbPath = typeof flags.db === 'string' ? flags.db : getDefaultDbPath();
  const store = new BugSnapStore({ dbPath });
  let collector = null;

  if (flags['with-collector']) {
    const port = typeof flags.port === 'string' ? Number(flags.port) : DEFAULT_COLLECTOR_PORT;
    const token = typeof flags.token === 'string' ? flags.token : ensureCollectorToken().token;
    collector = createCollectorServer({ store, port, token });
    const info = await collector.start();
    process.stderr.write(`[bugsnap-mcp] Embedded HTTP collector ready at ${info.url}\n`);
  }

  const handler = createMcpHandler({ store });
  const shutdown = async () => {
    if (collector) await collector.close();
    store.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  startStdioTransport({ handler, onClose: shutdown });
}

const [command = 'mcp', ...rest] = process.argv.slice(2);
const flags = parseFlags(rest);

if (command === 'collector') {
  runCollector(flags).catch((err) => {
    console.error(err);
    process.exit(1);
  });
} else if (command === 'config') {
  runConfig(flags);
} else if (command === 'token') {
  const info = ensureCollectorToken();
  console.log(JSON.stringify(info, null, 2));
} else if (command === 'mcp') {
  runMcp(flags).catch((err) => {
    process.stderr.write(`${err}\n`);
    process.exit(1);
  });
} else {
  console.log(`Usage: bugsnap-mcp <mcp|collector|config|token> [options]`);
  process.exit(command === '--help' || command === '-h' ? 0 : 1);
}
