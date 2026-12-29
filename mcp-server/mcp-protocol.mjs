/**
 * BugSnap MCP — Real Model Context Protocol (MCP) JSON-RPC 2.0 over stdio
 *
 * Implements standard MCP lifecycle & tool/resource primitives:
 * - initialize / notifications/initialized / ping
 * - tools/list & tools/call:
 *   1. list_bug_snaps
 *   2. get_bug_snap
 *   3. get_ai_fix_context
 *   4. search_console_errors
 *   5. export_github_issue
 * - resources/list & resources/read (bugsnap://snap/<id> & bugsnap://snap/<id>/prompt)
 *
 * Strictly zero non-protocol output on stdout; defense-in-depth verifyZeroLeak() on every tool output.
 */

import {
  formatAiFixPrompt,
  formatGitHubIssue,
  formatLinearPayload,
  formatMinimalHar,
  verifyZeroLeak
} from '../core/index.mjs';

export const SUPPORTED_PROTOCOL_VERSIONS = ['2025-03-26', '2024-11-05'];
export const SERVER_INFO = {
  name: 'bugsnap-mcp',
  version: '1.0.0'
};

export const TOOL_DEFINITIONS = [
  {
    name: 'list_bug_snaps',
    description:
      'List captured and zero-leak redacted browser bug snaps stored in BugSnap MCP. Filter by domain, severity, or search query.',
    annotations: {
      title: 'List Redacted BugSnap Bundles',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 20, description: 'Maximum snaps to return' },
        offset: { type: 'integer', minimum: 0, default: 0, description: 'Pagination offset' },
        domain: { type: 'string', description: 'Filter by hostname (e.g. app.acme.test)' },
        severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'], description: 'Filter by severity' },
        query: { type: 'string', description: 'Case-insensitive text search across titles, URLs, console errors, and network URLs' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'get_bug_snap',
    description:
      'Retrieve the complete zero-leak redacted BugSnap bundle by ID, including console errors, failed network requests, DOM selector, and redaction audit report.',
    annotations: {
      title: 'Get Full Redacted BugSnap Bundle',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'BugSnap ID (e.g. snap_...)' },
        includeHar: {
          type: 'boolean',
          default: false,
          description: 'When true, also attaches a sanitized minimal HAR 1.2 object for failed network requests'
        }
      },
      required: ['id'],
      additionalProperties: false
    }
  },
  {
    name: 'get_ai_fix_context',
    description:
      'Generate a structured 1-click Markdown Fix Prompt optimized for AI Coding Agents (Claude Desktop, Cursor, VS Code Copilot, Windsurf, Claude Code, Antigravity) from a captured BugSnap ID.',
    annotations: {
      title: 'Generate Zero-Leak AI Fix Prompt',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'BugSnap ID (e.g. snap_...)' },
        agent: {
          type: 'string',
          enum: ['generic', 'antigravity', 'cursor', 'claude-code', 'claude-desktop', 'copilot', 'windsurf'],
          default: 'generic',
          description: 'Optional target AI coding agent preset'
        }
      },
      required: ['id'],
      additionalProperties: false
    }
  },
  {
    name: 'search_console_errors',
    description:
      'Search across captured console errors, warnings, and unhandled rejections across all stored BugSnap bundles.',
    annotations: {
      title: 'Search Captured Console Errors',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Substring to match inside console message, stack trace, or source URL' },
        level: {
          type: 'string',
          enum: ['error', 'warn', 'exception', 'unhandledrejection', 'info', 'log'],
          description: 'Filter by console level'
        },
        statusMin: {
          type: 'integer',
          minimum: 400,
          maximum: 599,
          description: 'Only include snaps that also have a network failure with status >= statusMin'
        },
        limit: { type: 'integer', minimum: 1, maximum: 100, default: 25, description: 'Maximum matching entries to return' }
      },
      additionalProperties: false
    }
  },
  {
    name: 'export_github_issue',
    description:
      'Export a zero-leak GitHub Issue Markdown document (or a Linear GraphQL issueCreate JSON payload when format="linear") for a BugSnap ID.',
    annotations: {
      title: 'Export Zero-Leak GitHub Issue or Linear Payload',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    },
    inputSchema: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'BugSnap ID (e.g. snap_...)' },
        format: {
          type: 'string',
          enum: ['github', 'linear'],
          default: 'github',
          description: 'Export target format: github (Markdown) or linear (GraphQL JSON payload)'
        },
        includeWatermark: {
          type: 'boolean',
          default: true,
          description: 'Include BugSnap MCP attribution footer (set false for Flat Team tier)'
        },
        repoHint: { type: 'string', description: 'Optional repository slug (owner/repo) included in GitHub issue metadata' },
        teamId: { type: 'string', description: 'Optional Linear teamId when format="linear"' }
      },
      required: ['id'],
      additionalProperties: false
    }
  }
];

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message, data) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {})
    }
  };
}

/**
 * Ensures zero secrets ever cross the MCP stdout boundary.
 * @param {string} text
 */
function assertZeroLeakOutput(text) {
  const audit = verifyZeroLeak(text);
  if (!audit.clean) {
    throw new Error(`Zero-leak guard blocked MCP output (${audit.findings.map((f) => f.category).join(', ')})`);
  }
}

/**
 * Creates a stateless JSON-RPC 2.0 MCP request handler bound to a BugSnapStore.
 * @param {{ store: import('./store.mjs').BugSnapStore }} deps
 */
export function createMcpHandler({ store }) {
  /**
   * Processes a single parsed JSON-RPC 2.0 message.
   * Returns a response object, or `null` for notifications.
   * @param {any} msg
   * @returns {object | null}
   */
  function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      return jsonRpcError(msg?.id ?? null, -32600, 'Invalid JSON-RPC 2.0 Request');
    }

    const isNotification = msg.id === undefined;
    const { id, method } = msg;
    const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

    try {
      if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
        return null;
      }

      if (method === 'initialize') {
        const clientVersion = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
        const negotiated = SUPPORTED_PROTOCOL_VERSIONS.includes(clientVersion)
          ? clientVersion
          : SUPPORTED_PROTOCOL_VERSIONS[0];

        return jsonRpcResult(id, {
          protocolVersion: negotiated,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false }
          },
          serverInfo: SERVER_INFO,
          instructions:
            'Use list_bug_snaps or search_console_errors to find captured browser bugs, then call get_ai_fix_context or get_bug_snap to retrieve zero-leak redacted DOM, console, and network failure context.'
        });
      }

      if (method === 'ping') {
        return jsonRpcResult(id, {});
      }

      if (method === 'tools/list') {
        return jsonRpcResult(id, { tools: TOOL_DEFINITIONS });
      }

      if (method === 'tools/call') {
        const toolName = params.name;
        const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
        if (typeof toolName !== 'string') {
          return jsonRpcError(id, -32602, 'Invalid params: tools/call requires "name" (string)');
        }
        return jsonRpcResult(id, executeTool(toolName, args));
      }

      if (method === 'resources/list') {
        const listed = store.listSnaps({ limit: 50, offset: 0 });
        return jsonRpcResult(id, {
          resources: listed.items.map((item) => ({
            uri: item.uri,
            name: item.title,
            description: `[${item.severity.toUpperCase()}] ${item.domain} — ${item.consoleErrorCount} console / ${item.networkErrorCount} network failures`,
            mimeType: 'application/json'
          }))
        });
      }

      if (method === 'resources/read') {
        const uri = typeof params.uri === 'string' ? params.uri.trim() : '';
        const match = uri.match(/^bugsnap:\/\/snap\/([a-zA-Z0-9_-]{4,80})(\/prompt)?$/);
        if (!match) {
          return jsonRpcError(id, -32602, `Unsupported resource URI: ${uri}`);
        }
        const snapId = match[1];
        const wantsPrompt = Boolean(match[2]);
        const snap = store.getSnap(snapId);
        if (!snap) {
          return jsonRpcError(id, -32002, `Resource not found: ${uri}`);
        }
        const text = wantsPrompt ? formatAiFixPrompt(snap) : JSON.stringify(snap, null, 2);
        assertZeroLeakOutput(text);
        return jsonRpcResult(id, {
          contents: [
            {
              uri,
              mimeType: wantsPrompt ? 'text/markdown' : 'application/json',
              text
            }
          ]
        });
      }

      if (isNotification) return null;
      return jsonRpcError(id, -32601, `Method not found: ${method}`);
    } catch (err) {
      if (isNotification) return null;
      return jsonRpcError(id, -32603, err instanceof Error ? err.message : 'Internal server error');
    }
  }

  /**
   * Executes one of the 5 registered BugSnap MCP tools.
   * @param {string} name
   * @param {Record<string, any>} args
   */
  function executeTool(name, args) {
    switch (name) {
      case 'list_bug_snaps': {
        const data = store.listSnaps({
          limit: args.limit,
          offset: args.offset,
          domain: args.domain,
          severity: args.severity,
          query: args.query
        });
        const text = JSON.stringify(data, null, 2);
        assertZeroLeakOutput(text);
        return {
          content: [{ type: 'text', text }],
          structuredContent: data
        };
      }

      case 'get_bug_snap': {
        if (typeof args.id !== 'string' || !args.id.trim()) {
          return {
            isError: true,
            content: [{ type: 'text', text: 'Missing required argument: id (string)' }]
          };
        }
        const snap = store.getSnap(args.id);
        if (!snap) {
          return {
            isError: true,
            content: [{ type: 'text', text: `BugSnap not found: ${args.id}` }]
          };
        }
        const payload = args.includeHar ? { snap, har: formatMinimalHar(snap) } : snap;
        const text = JSON.stringify(payload, null, 2);
        assertZeroLeakOutput(text);
        return {
          content: [{ type: 'text', text }],
          structuredContent: payload
        };
      }

      case 'get_ai_fix_context': {
        if (typeof args.id !== 'string' || !args.id.trim()) {
          return {
            isError: true,
            content: [{ type: 'text', text: 'Missing required argument: id (string)' }]
          };
        }
        const snap = store.getSnap(args.id);
        if (!snap) {
          return {
            isError: true,
            content: [{ type: 'text', text: `BugSnap not found: ${args.id}` }]
          };
        }
        const prompt = formatAiFixPrompt(snap, { agent: args.agent || 'generic' });
        assertZeroLeakOutput(prompt);
        return {
          content: [{ type: 'text', text: prompt }]
        };
      }

      case 'search_console_errors': {
        const data = store.searchConsoleErrors({
          query: args.query,
          level: args.level,
          statusMin: args.statusMin,
          limit: args.limit
        });
        const text = JSON.stringify(data, null, 2);
        assertZeroLeakOutput(text);
        return {
          content: [{ type: 'text', text }],
          structuredContent: data
        };
      }

      case 'export_github_issue': {
        if (typeof args.id !== 'string' || !args.id.trim()) {
          return {
            isError: true,
            content: [{ type: 'text', text: 'Missing required argument: id (string)' }]
          };
        }
        const snap = store.getSnap(args.id);
        if (!snap) {
          return {
            isError: true,
            content: [{ type: 'text', text: `BugSnap not found: ${args.id}` }]
          };
        }
        const format = args.format === 'linear' ? 'linear' : 'github';
        if (format === 'linear') {
          const linear = formatLinearPayload(snap, {
            teamId: args.teamId,
            includeWatermark: args.includeWatermark
          });
          const text = JSON.stringify(linear, null, 2);
          assertZeroLeakOutput(text);
          return {
            content: [{ type: 'text', text }],
            structuredContent: linear
          };
        }
        const gh = formatGitHubIssue(snap, {
          includeWatermark: args.includeWatermark,
          repoHint: args.repoHint
        });
        const rendered = `# ${gh.title}\n\nLabels: ${gh.labels.join(', ')}\n\n${gh.body}`;
        assertZeroLeakOutput(rendered);
        return {
          content: [{ type: 'text', text: rendered }],
          structuredContent: gh
        };
      }

      default:
        return {
          isError: true,
          content: [{ type: 'text', text: `Unknown tool: ${name}` }]
        };
    }
  }

  return { handleMessage };
}

/**
 * Connects a BugSnap MCP handler to newline-delimited JSON-RPC 2.0 stdio streams.
 * @param {{
 *   handler: ReturnType<typeof createMcpHandler>,
 *   input?: NodeJS.ReadableStream,
 *   output?: NodeJS.WritableStream,
 *   onClose?: () => void
 * }} opts
 */
export function startStdioTransport({
  handler,
  input = process.stdin,
  output = process.stdout,
  onClose
}) {
  let buffer = '';
  input.setEncoding('utf8');

  const processLine = (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      const errResp = jsonRpcError(null, -32700, 'Parse error: invalid JSON');
      output.write(`${JSON.stringify(errResp)}\n`);
      return;
    }

    const response = handler.handleMessage(parsed);
    if (response !== null) {
      output.write(`${JSON.stringify(response)}\n`);
    }
  };

  input.on('data', (chunk) => {
    buffer += chunk;
    let nlIndex;
    while ((nlIndex = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, nlIndex);
      buffer = buffer.slice(nlIndex + 1);
      processLine(line);
    }
  });

  input.on('end', () => {
    if (buffer.trim()) {
      processLine(buffer);
      buffer = '';
    }
    if (typeof onClose === 'function') onClose();
  });

  return {
    stop() {
      input.pause();
    }
  };
}
