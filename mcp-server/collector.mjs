/**
 * BugSnap MCP — Local HTTP Ingest Collector (127.0.0.1)
 *
 * Security hardening:
 * - Binds strictly to 127.0.0.1 (loopback only by default)
 * - Mandatory Bearer / X-BugSnap-Token authentication (timing-safe comparison)
 * - Strict CORS Origin allowlist (NEVER Access-Control-Allow-Origin: *; rejects arbitrary web origins with 403)
 * - Strict payload size enforcement (413 Payload Too Large on streaming overflow)
 * - Simple in-memory rate limiting per loopback client
 * - Mandatory server-side re-redaction + zero-leak check inside BugSnapStore
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { formatAiFixPrompt } from '../core/index.mjs';
import { BugSnapStore, getDefaultDataDir } from './store.mjs';

const CHROME_EXT_ORIGIN_RE = /^chrome-extension:\/\/[a-p]{32}$/;

export const DEFAULT_COLLECTOR_HOST = '127.0.0.1';
export const DEFAULT_COLLECTOR_PORT = 4747;
export const DEFAULT_MAX_BODY_BYTES = 1_048_576; // 1 MiB

/**
 * Loads or generates a cryptographically strong local collector auth token.
 * @param {string} [dataDir]
 * @returns {{ token: string, tokenPath: string, created: boolean }}
 */
export function ensureCollectorToken(dataDir = getDefaultDataDir()) {
  if (process.env.BUGSNAP_COLLECTOR_TOKEN && process.env.BUGSNAP_COLLECTOR_TOKEN.trim().length >= 16) {
    return {
      token: process.env.BUGSNAP_COLLECTOR_TOKEN.trim(),
      tokenPath: '(env:BUGSNAP_COLLECTOR_TOKEN)',
      created: false
    };
  }

  const tokenPath = path.join(dataDir, 'collector.token');
  if (fs.existsSync(tokenPath)) {
    const existing = fs.readFileSync(tokenPath, 'utf8').trim();
    if (existing.length >= 16) {
      return { token: existing, tokenPath, created: false };
    }
  }

  fs.mkdirSync(dataDir, { recursive: true });
  const token = `bsnap_${crypto.randomBytes(24).toString('hex')}`;
  fs.writeFileSync(tokenPath, `${token}\n`, { encoding: 'utf8', mode: 0o600 });
  return { token, tokenPath, created: true };
}

/**
 * Constant-time token comparison using SHA-256 digests so length differences cannot leak timing.
 * @param {string} provided
 * @param {string} expected
 * @returns {boolean}
 */
function timingSafeEqualToken(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || !provided || !expected) {
    return false;
  }
  const h1 = crypto.createHash('sha256').update(provided).digest();
  const h2 = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(h1, h2);
}

/**
 * Validates whether an HTTP Origin header is permitted to call the local collector.
 * @param {string | undefined} origin
 * @param {{ allowedOrigins?: string[], allowedExtensionIds?: string[] }} policy
 * @returns {{ allowed: boolean, reflectOrigin: string | null }}
 */
function evaluateOrigin(origin, policy) {
  if (!origin) {
    return { allowed: true, reflectOrigin: null };
  }

  if (Array.isArray(policy.allowedOrigins) && policy.allowedOrigins.includes(origin)) {
    return { allowed: true, reflectOrigin: origin };
  }

  if (CHROME_EXT_ORIGIN_RE.test(origin)) {
    if (Array.isArray(policy.allowedExtensionIds) && policy.allowedExtensionIds.length > 0) {
      const extId = origin.slice('chrome-extension://'.length);
      if (!policy.allowedExtensionIds.includes(extId)) {
        return { allowed: false, reflectOrigin: null };
      }
    }
    return { allowed: true, reflectOrigin: origin };
  }

  return { allowed: false, reflectOrigin: null };
}

/**
 * Extracts auth token from Authorization: Bearer <token> or X-BugSnap-Token header.
 * @param {http.IncomingMessage} req
 * @returns {string}
 */
function extractAuthToken(req) {
  const auth = req.headers.authorization;
  if (typeof auth === 'string') {
    const match = auth.match(/^Bearer\s+(.+)$/i);
    if (match) return match[1].trim();
  }
  const alt = req.headers['x-bugsnap-token'];
  if (typeof alt === 'string' && alt.trim()) return alt.trim();
  return '';
}

/**
 * Reads JSON body with strict byte cap to protect against oversized payload DoS.
 * @param {http.IncomingMessage} req
 * @param {number} maxBytes
 * @returns {Promise<any>}
 */
function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const contentLength = Number(req.headers['content-length']);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      const err = new Error(`Payload exceeds max limit of ${maxBytes} bytes`);
      /** @type {any} */ (err).statusCode = 413;
      req.resume();
      reject(err);
      return;
    }

    /** @type {Buffer[]} */
    const chunks = [];
    let totalBytes = 0;
    let aborted = false;

    req.on('data', (chunk) => {
      if (aborted) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        aborted = true;
        const err = new Error(`Payload exceeds max limit of ${maxBytes} bytes`);
        /** @type {any} */ (err).statusCode = 413;
        req.pause();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      if (totalBytes === 0) {
        const err = new Error('Empty request body');
        /** @type {any} */ (err).statusCode = 400;
        reject(err);
        return;
      }
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(JSON.parse(raw));
      } catch {
        const err = new Error('Invalid JSON payload');
        /** @type {any} */ (err).statusCode = 400;
        reject(err);
      }
    });

    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });
}

/**
 * Sends a JSON response with security headers.
 * @param {http.ServerResponse} res
 * @param {number} statusCode
 * @param {unknown} payload
 * @param {string | null} reflectOrigin
 */
function sendJson(res, statusCode, payload, reflectOrigin) {
  const body = JSON.stringify(payload);
  /** @type {Record<string, string | number>} */
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    Vary: 'Origin'
  };
  if (reflectOrigin) {
    headers['Access-Control-Allow-Origin'] = reflectOrigin;
    headers['Access-Control-Allow-Methods'] = 'GET, POST, DELETE, OPTIONS';
    headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization, X-BugSnap-Token';
    headers['Access-Control-Max-Age'] = '600';
  }
  res.writeHead(statusCode, headers);
  res.end(body);
}

/**
 * Creates a hardened Local HTTP Collector server bound to 127.0.0.1.
 * @param {{
 *   store?: BugSnapStore,
 *   host?: string,
 *   port?: number,
 *   token?: string,
 *   maxBodyBytes?: number,
 *   allowedOrigins?: string[],
 *   allowedExtensionIds?: string[],
 *   rateLimitPerMinute?: number,
 *   allowNonLoopback?: boolean
 * }} [options]
 */
export function createCollectorServer(options = {}) {
  const host = options.host || DEFAULT_COLLECTOR_HOST;
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (!isLoopback && !options.allowNonLoopback) {
    throw new Error(`Refusing to bind local collector to non-loopback host "${host}". Use 127.0.0.1.`);
  }

  const store = options.store || new BugSnapStore();
  const ownsStore = !options.store;
  const token = options.token || ensureCollectorToken().token;
  if (!token || token.length < 16) {
    throw new Error('Collector auth token must be at least 16 characters');
  }

  const maxBodyBytes = options.maxBodyBytes || DEFAULT_MAX_BODY_BYTES;
  const rateLimitPerMinute = options.rateLimitPerMinute || 180;
  /** @type {number[]} */
  const requestTimestamps = [];

  const originPolicy = {
    allowedOrigins: options.allowedOrigins || [],
    allowedExtensionIds: options.allowedExtensionIds || []
  };

  const server = http.createServer(async (req, res) => {
    const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    const { allowed, reflectOrigin } = evaluateOrigin(originHeader, originPolicy);

    if (!allowed) {
      sendJson(res, 403, { ok: false, error: 'Origin not allowed by BugSnap local collector CORS policy' }, null);
      return;
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        ...(reflectOrigin
          ? {
              'Access-Control-Allow-Origin': reflectOrigin,
              'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
              'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-BugSnap-Token',
              'Access-Control-Max-Age': '600'
            }
          : {}),
        Vary: 'Origin'
      });
      res.end();
      return;
    }

    // Sliding-window rate limiting
    const now = Date.now();
    while (requestTimestamps.length > 0 && now - requestTimestamps[0] > 60_000) {
      requestTimestamps.shift();
    }
    if (requestTimestamps.length >= rateLimitPerMinute) {
      sendJson(res, 429, { ok: false, error: 'Rate limit exceeded' }, reflectOrigin);
      return;
    }
    requestTimestamps.push(now);

    const parsedUrl = new URL(req.url || '/', `http://${host}`);
    const pathname = parsedUrl.pathname;

    // Public minimal liveness check (leaks zero snap data)
    if (req.method === 'GET' && pathname === '/health') {
      sendJson(res, 200, { ok: true, service: 'bugsnap-mcp-collector', version: '1.0.0' }, reflectOrigin);
      return;
    }

    // All /api/v1/* endpoints require constant-time verified Bearer token
    if (!pathname.startsWith('/api/v1/')) {
      sendJson(res, 404, { ok: false, error: 'Not found' }, reflectOrigin);
      return;
    }

    const providedToken = extractAuthToken(req);
    if (!timingSafeEqualToken(providedToken, token)) {
      sendJson(res, 401, { ok: false, error: 'Unauthorized: invalid or missing BugSnap collector token' }, reflectOrigin);
      return;
    }

    try {
      // POST /api/v1/snaps — ingest & redact bug snap bundle
      if (req.method === 'POST' && pathname === '/api/v1/snaps') {
        const contentType = String(req.headers['content-type'] || '').toLowerCase();
        if (!contentType.includes('application/json')) {
          sendJson(res, 415, { ok: false, error: 'Content-Type must be application/json' }, reflectOrigin);
          return;
        }
        const payload = await readJsonBody(req, maxBodyBytes);
        const saved = store.saveSnap(payload);
        sendJson(
          res,
          201,
          {
            ok: true,
            id: saved.id,
            uri: saved.uri,
            capturedAt: saved.bundle.capturedAt,
            severity: saved.bundle.severity,
            redactionReport: saved.redactionReport
          },
          reflectOrigin
        );
        return;
      }

      // GET /api/v1/snaps — list snaps
      if (req.method === 'GET' && pathname === '/api/v1/snaps') {
        const result = store.listSnaps({
          limit: Number(parsedUrl.searchParams.get('limit')) || 20,
          offset: Number(parsedUrl.searchParams.get('offset')) || 0,
          domain: parsedUrl.searchParams.get('domain') || undefined,
          severity: parsedUrl.searchParams.get('severity') || undefined,
          query: parsedUrl.searchParams.get('query') || undefined
        });
        sendJson(res, 200, { ok: true, ...result }, reflectOrigin);
        return;
      }

      // Match /api/v1/snaps/:id or /api/v1/snaps/:id/prompt
      const snapMatch = pathname.match(/^\/api\/v1\/snaps\/([a-zA-Z0-9_-]{4,80})(\/prompt)?$/);
      if (snapMatch) {
        const snapId = snapMatch[1];
        const isPrompt = Boolean(snapMatch[2]);

        if (req.method === 'GET' && !isPrompt) {
          const snap = store.getSnap(snapId);
          if (!snap) {
            sendJson(res, 404, { ok: false, error: `BugSnap not found: ${snapId}` }, reflectOrigin);
            return;
          }
          sendJson(res, 200, { ok: true, snap }, reflectOrigin);
          return;
        }

        if (req.method === 'GET' && isPrompt) {
          const snap = store.getSnap(snapId);
          if (!snap) {
            sendJson(res, 404, { ok: false, error: `BugSnap not found: ${snapId}` }, reflectOrigin);
            return;
          }
          const promptMd = formatAiFixPrompt(snap, {
            agent: parsedUrl.searchParams.get('agent') || 'generic'
          });
          res.writeHead(200, {
            'Content-Type': 'text/markdown; charset=utf-8',
            'Content-Length': Buffer.byteLength(promptMd),
            'X-Content-Type-Options': 'nosniff',
            'Cache-Control': 'no-store',
            Vary: 'Origin',
            ...(reflectOrigin ? { 'Access-Control-Allow-Origin': reflectOrigin } : {})
          });
          res.end(promptMd);
          return;
        }

        if (req.method === 'DELETE' && !isPrompt) {
          const deleted = store.deleteSnap(snapId);
          if (!deleted) {
            sendJson(res, 404, { ok: false, error: `BugSnap not found: ${snapId}` }, reflectOrigin);
            return;
          }
          sendJson(res, 200, { ok: true, deleted: true, id: snapId }, reflectOrigin);
          return;
        }
      }

      sendJson(res, 404, { ok: false, error: 'Not found' }, reflectOrigin);
    } catch (err) {
      const status = Number(/** @type {any} */ (err)?.statusCode) || 400;
      sendJson(
        res,
        status,
        { ok: false, error: err instanceof Error ? err.message : 'Request processing failed' },
        reflectOrigin
      );
    }
  });

  const targetPort = options.port !== undefined ? options.port : DEFAULT_COLLECTOR_PORT;

  return {
    server,
    token,
    store,
    /**
     * Starts listening on loopback host:port.
     * @returns {Promise<{ host: string, port: number, url: string, token: string }>}
     */
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(targetPort, host, () => {
          server.off('error', reject);
          const addr = server.address();
          const boundPort = typeof addr === 'object' && addr ? addr.port : targetPort;
          resolve({
            host,
            port: boundPort,
            url: `http://${host}:${boundPort}`,
            token
          });
        });
      });
    },
    /**
     * Stops HTTP server cleanly.
     */
    close() {
      return new Promise((resolve) => {
        server.close(() => {
          if (ownsStore) store.close();
          resolve(undefined);
        });
      });
    }
  };
}
