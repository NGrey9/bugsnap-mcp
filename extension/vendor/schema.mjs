/**
 * Canonical BugSnap Bundle Schema, Validation & Normalization
 * Shared across core/, mcp-server/, and extension/vendor/
 */

export const SCHEMA_VERSION = '1.0.0';
export const MAX_CONSOLE_ENTRIES = 200;
export const MAX_NETWORK_ENTRIES = 100;
export const MAX_REPRO_STEPS = 100;
export const MAX_BODY_CHARS = 32_768;

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

/**
 * Validates that a Collector endpoint URL will never transmit Bearer tokens over cleartext HTTP
 * to non-loopback hosts or non-HTTP(S) schemes.
 * Allows https:// for any host, and http:// strictly for loopback (127.0.0.1, localhost, ::1).
 * @param {string} rawUrl
 * @returns {string} normalized URL string
 */
export function validateCollectorUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new Error('Collector URL is empty. Configure it in Collector Settings.');
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error('Collector URL must be a valid URL (e.g. http://127.0.0.1:4747/api/v1/snaps or https://...).');
  }

  if (parsed.username || parsed.password) {
    throw new Error('Collector URL must not embed username/password credentials.');
  }

  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== 'https:' && protocol !== 'http:') {
    throw new Error(`Disallowed Collector URL scheme "${protocol}". Only https:// or loopback http:// is allowed.`);
  }

  const host = parsed.hostname.toLowerCase();
  if (protocol === 'http:' && !LOOPBACK_HOSTS.has(host)) {
    throw new Error(
      `Refusing to send Collector token over insecure http:// to non-loopback host "${host}". Use https:// or loopback 127.0.0.1.`
    );
  }

  return parsed.toString();
}

/**
 * Generates a collision-resistant, URL-safe BugSnap ID.
 * Works identically in Node.js 24 and Chrome Extension MV3 (Web Crypto API).
 * @returns {string}
 */
export function generateSnapId() {
  const ts = Date.now().toString(36);
  const bytes = new Uint8Array(6);
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  const rand = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `snap_${ts}_${rand}`;
}

/**
 * Extracts hostname safely from a URL string.
 * @param {string} rawUrl
 * @returns {string}
 */
export function extractDomain(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return 'unknown';
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname || 'unknown';
  } catch {
    return 'unknown';
  }
}

/**
 * Infers bug severity from console & network failure signals.
 * @param {{ consoleEntries?: any[], networkFailures?: any[], severity?: string }} input
 * @returns {'critical' | 'high' | 'medium' | 'low'}
 */
export function inferSeverity(input) {
  const explicit = String(input?.severity || '').toLowerCase();
  if (['critical', 'high', 'medium', 'low'].includes(explicit)) {
    return /** @type {'critical' | 'high' | 'medium' | 'low'} */ (explicit);
  }

  const consoleEntries = Array.isArray(input?.consoleEntries) ? input.consoleEntries : [];
  const networkFailures = Array.isArray(input?.networkFailures) ? input.networkFailures : [];

  const has5xxOrCrash =
    networkFailures.some((n) => Number(n?.status) >= 500 || Number(n?.status) === 0) ||
    consoleEntries.some((c) => c?.level === 'exception' || c?.level === 'unhandledrejection');
  if (has5xxOrCrash) return 'critical';

  const has4xxOrError =
    networkFailures.some((n) => Number(n?.status) >= 400) ||
    consoleEntries.some((c) => c?.level === 'error');
  if (has4xxOrError) return 'high';

  if (consoleEntries.some((c) => c?.level === 'warn')) return 'medium';
  return 'low';
}

/**
 * Builds a sensible default title if none is provided.
 * @param {any} normalized
 * @returns {string}
 */
function inferTitle(normalized) {
  const firstConsoleError = normalized.consoleEntries.find(
    (e) => e.level === 'error' || e.level === 'exception' || e.level === 'unhandledrejection'
  );
  if (firstConsoleError?.message) {
    const snippet = firstConsoleError.message.split('\n')[0].slice(0, 90).trim();
    if (snippet) return `Console Error: ${snippet}`;
  }

  const firstNet = normalized.networkFailures[0];
  if (firstNet) {
    let pathHint = firstNet.url;
    try {
      const u = new URL(firstNet.url);
      pathHint = u.pathname || firstNet.url;
    } catch {
      // keep raw path
    }
    const statusLabel = firstNet.status ? `HTTP ${firstNet.status}` : 'Network Failure';
    return `${statusLabel} on ${firstNet.method || 'GET'} ${String(pathHint).slice(0, 70)}`;
  }

  const domain = extractDomain(normalized.page?.url);
  return `Bug report on ${domain}`;
}

/**
 * Truncates long strings defensively while preserving readability.
 * @param {unknown} value
 * @param {number} maxLen
 * @returns {string}
 */
function clampString(value, maxLen = MAX_BODY_CHARS) {
  if (value === null || value === undefined) return '';
  const str = typeof value === 'string' ? value : String(value);
  if (str.length <= maxLen) return str;
  return `${str.slice(0, maxLen)}...[TRUNCATED ${str.length - maxLen} chars]`;
}

/**
 * Validates and normalizes an incoming bug snap bundle to canonical v1.0.0 shape.
 * Throws Error with descriptive message if payload is structurally invalid.
 * @param {any} raw
 * @returns {import('../types/bugsnap.d.ts').BugSnapBundle}
 */
export function normalizeBugBundle(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('BugSnap bundle must be a JSON object');
  }

  const pageInput = raw.page && typeof raw.page === 'object' ? raw.page : {};
  const rawUrl = typeof pageInput.url === 'string' ? pageInput.url : (typeof raw.url === 'string' ? raw.url : '');
  if (!rawUrl) {
    throw new Error('BugSnap bundle requires page.url (string)');
  }

  const id =
    typeof raw.id === 'string' && /^[a-zA-Z0-9_-]{4,80}$/.test(raw.id.trim())
      ? raw.id.trim()
      : generateSnapId();

  const capturedAt =
    typeof raw.capturedAt === 'string' && !Number.isNaN(Date.parse(raw.capturedAt))
      ? new Date(raw.capturedAt).toISOString()
      : new Date().toISOString();

  const consoleEntries = (Array.isArray(raw.consoleEntries) ? raw.consoleEntries : [])
    .slice(-MAX_CONSOLE_ENTRIES)
    .filter((entry) => entry && typeof entry === 'object')
    .map((entry) => ({
      timestamp:
        typeof entry.timestamp === 'string' && !Number.isNaN(Date.parse(entry.timestamp))
          ? new Date(entry.timestamp).toISOString()
          : capturedAt,
      level: ['error', 'warn', 'info', 'log', 'unhandledrejection', 'exception'].includes(entry.level)
        ? entry.level
        : 'error',
      message: clampString(entry.message ?? '', 8192),
      ...(entry.stack ? { stack: clampString(entry.stack, 16384) } : {}),
      ...(entry.source ? { source: clampString(entry.source, 1024) } : {}),
      ...(Array.isArray(entry.args) ? { args: entry.args.slice(0, 10) } : {})
    }));

  const networkFailures = (Array.isArray(raw.networkFailures) ? raw.networkFailures : [])
    .slice(-MAX_NETWORK_ENTRIES)
    .filter((entry) => entry && typeof entry === 'object')
    .map((entry) => ({
      timestamp:
        typeof entry.timestamp === 'string' && !Number.isNaN(Date.parse(entry.timestamp))
          ? new Date(entry.timestamp).toISOString()
          : capturedAt,
      method: clampString(entry.method || 'GET', 16).toUpperCase(),
      url: clampString(entry.url || '', 4096),
      status: Number.isFinite(Number(entry.status)) ? Number(entry.status) : 0,
      ...(entry.statusText ? { statusText: clampString(entry.statusText, 128) } : {}),
      ...(Number.isFinite(Number(entry.durationMs)) ? { durationMs: Math.max(0, Math.round(Number(entry.durationMs))) } : {}),
      type: ['fetch', 'xhr', 'resource', 'other'].includes(entry.type) ? entry.type : 'fetch',
      ...(entry.error ? { error: clampString(entry.error, 2048) } : {}),
      ...(entry.requestHeaders && typeof entry.requestHeaders === 'object'
        ? { requestHeaders: entry.requestHeaders }
        : {}),
      ...(entry.responseHeaders && typeof entry.responseHeaders === 'object'
        ? { responseHeaders: entry.responseHeaders }
        : {}),
      ...(entry.requestBody !== undefined
        ? { requestBody: typeof entry.requestBody === 'string' ? clampString(entry.requestBody, MAX_BODY_CHARS) : entry.requestBody }
        : {}),
      ...(entry.responseBody !== undefined
        ? { responseBody: typeof entry.responseBody === 'string' ? clampString(entry.responseBody, MAX_BODY_CHARS) : entry.responseBody }
        : {})
    }));

  const reproSteps = (Array.isArray(raw.reproSteps) ? raw.reproSteps : [])
    .slice(-MAX_REPRO_STEPS)
    .filter((step) => step && typeof step === 'object')
    .map((step) => ({
      timestamp:
        typeof step.timestamp === 'string' && !Number.isNaN(Date.parse(step.timestamp))
          ? new Date(step.timestamp).toISOString()
          : capturedAt,
      action: clampString(step.action || 'custom', 64),
      ...(step.target ? { target: clampString(step.target, 512) } : {}),
      ...(step.detail ? { detail: clampString(step.detail, 1024) } : {})
    }));

  const domTarget =
    raw.domTarget && typeof raw.domTarget === 'object' && typeof raw.domTarget.selector === 'string'
      ? {
          selector: clampString(raw.domTarget.selector, 1024),
          ...(raw.domTarget.tagName ? { tagName: clampString(raw.domTarget.tagName, 64) } : {}),
          ...(raw.domTarget.id ? { id: clampString(raw.domTarget.id, 256) } : {}),
          ...(Array.isArray(raw.domTarget.classes)
            ? { classes: raw.domTarget.classes.slice(0, 20).map((c) => clampString(c, 128)) }
            : {}),
          ...(raw.domTarget.textSnippet ? { textSnippet: clampString(raw.domTarget.textSnippet, 512) } : {}),
          ...(raw.domTarget.ariaLabel ? { ariaLabel: clampString(raw.domTarget.ariaLabel, 256) } : {}),
          ...(raw.domTarget.componentHint !== undefined
            ? { componentHint: raw.domTarget.componentHint ? clampString(raw.domTarget.componentHint, 256) : null }
            : {}),
          ...(raw.domTarget.rect && typeof raw.domTarget.rect === 'object'
            ? {
                rect: {
                  x: Math.round(Number(raw.domTarget.rect.x) || 0),
                  y: Math.round(Number(raw.domTarget.rect.y) || 0),
                  width: Math.round(Number(raw.domTarget.rect.width) || 0),
                  height: Math.round(Number(raw.domTarget.rect.height) || 0)
                }
              }
            : {})
        }
      : null;

  const page = {
    url: clampString(rawUrl, 4096),
    ...(pageInput.title ? { title: clampString(pageInput.title, 512) } : {}),
    ...(pageInput.userAgent ? { userAgent: clampString(pageInput.userAgent, 512) } : {}),
    ...(pageInput.language ? { language: clampString(pageInput.language, 64) } : {}),
    ...(pageInput.viewport && typeof pageInput.viewport === 'object'
      ? {
          viewport: {
            width: Math.max(0, Math.round(Number(pageInput.viewport.width) || 0)),
            height: Math.max(0, Math.round(Number(pageInput.viewport.height) || 0)),
            ...(Number.isFinite(Number(pageInput.viewport.devicePixelRatio))
              ? { devicePixelRatio: Number(pageInput.viewport.devicePixelRatio) }
              : {})
          }
        }
      : {}),
    ...(pageInput.framework !== undefined
      ? { framework: pageInput.framework ? clampString(pageInput.framework, 128) : null }
      : {}),
    ...(pageInput.referrer ? { referrer: clampString(pageInput.referrer, 4096) } : {})
  };

  const base = {
    schemaVersion: /** @type {'1.0.0'} */ (SCHEMA_VERSION),
    id,
    capturedAt,
    title: '',
    ...(typeof raw.notes === 'string' && raw.notes.trim() ? { notes: clampString(raw.notes.trim(), 4096) } : {}),
    severity: inferSeverity({ severity: raw.severity, consoleEntries, networkFailures }),
    page,
    domTarget,
    consoleEntries,
    networkFailures,
    reproSteps
  };

  base.title =
    typeof raw.title === 'string' && raw.title.trim()
      ? clampString(raw.title.trim(), 200)
      : inferTitle(base);

  return base;
}
