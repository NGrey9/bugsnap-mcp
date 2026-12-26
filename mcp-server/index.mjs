#!/usr/bin/env node
/**
 * BugSnap MCP — Standard stdio MCP Server Entrypoint
 *
 * Spawned directly by Antigravity, Cursor, Claude Code, Copilot, or Windsurf.
 * stdout is strictly reserved for JSON-RPC 2.0 messages; diagnostics go only to stderr.
 *
 * Options / Env:
 *   --db <path> / BUGSNAP_DB_PATH           SQLite database file path
 *   --with-collector / BUGSNAP_WITH_COLLECTOR=1  Also start embedded 127.0.0.1 HTTP Collector
 *   --port <num> / BUGSNAP_COLLECTOR_PORT   Embedded collector port (default 4747)
 *   --token <str> / BUGSNAP_COLLECTOR_TOKEN Embedded collector bearer token
 */

import { createCollectorServer, DEFAULT_COLLECTOR_PORT } from './collector.mjs';
import { createMcpHandler, startStdioTransport } from './mcp-protocol.mjs';
import { BugSnapStore } from './store.mjs';

function parseArgs(argv) {
  const args = {
    dbPath: process.env.BUGSNAP_DB_PATH || undefined,
    withCollector: process.env.BUGSNAP_WITH_COLLECTOR === '1',
    port: process.env.BUGSNAP_COLLECTOR_PORT ? Number(process.env.BUGSNAP_COLLECTOR_PORT) : DEFAULT_COLLECTOR_PORT,
    token: process.env.BUGSNAP_COLLECTOR_TOKEN || undefined
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--db' && argv[i + 1]) {
      args.dbPath = argv[++i];
    } else if (arg === '--with-collector') {
      args.withCollector = true;
    } else if (arg === '--port' && argv[i + 1]) {
      args.port = Number(argv[++i]);
    } else if (arg === '--token' && argv[i + 1]) {
      args.token = argv[++i];
    }
  }
  return args;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const store = new BugSnapStore({ dbPath: opts.dbPath });
  let collector = null;

  if (opts.withCollector) {
    collector = createCollectorServer({
      store,
      port: opts.port,
      token: opts.token
    });
    const info = await collector.start();
    process.stderr.write(`[bugsnap-mcp] Embedded HTTP collector listening at ${info.url}\n`);
  }

  const handler = createMcpHandler({ store });

  const shutdown = async () => {
    if (collector) {
      await collector.close();
      collector = null;
    }
    store.close();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  startStdioTransport({
    handler,
    input: process.stdin,
    output: process.stdout,
    onClose: shutdown
  });
}

main().catch((err) => {
  process.stderr.write(`[bugsnap-mcp] Fatal error: ${err instanceof Error ? err.stack || err.message : String(err)}\n`);
  process.exit(1);
});
