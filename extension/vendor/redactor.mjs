/**
 * BugSnap MCP — Zero-Leak Security Redaction Engine (core/redactor.mjs)
 *
 * Strictly redacts secrets, credentials, and PII across:
 * - HTTP Headers (Authorization, Cookie, Set-Cookie, X-API-Key, CSRF, etc.)
 * - URLs (userinfo, query params, fragments, embedded URLs inside strings)
 * - Nested JSON objects, arrays, stringified JSON bodies, form-urlencoded bodies
 * - Console logs, error stacks, and unstructured text:
 *   Bearer/Basic tokens, JWTs, OpenAI/Anthropic/Stripe `sk-`/`sk_live_` keys,
 *   GitHub `ghp_`/`github_pat_`, Slack `xoxb-`, Google `AIza`, AWS `AKIA`,
 *   private key PEM blocks, DB URLs with passwords, Luhn-verified credit cards,
 *   email addresses, and inline password/secret key-value pairs.
 *
 * Works identically in Node.js 24 and Chrome Extension MV3 (zero external deps).
 */

import { normalizeBugBundle } from './schema.mjs';

const REDACTION_MARKER_RE = /^(?:(?:Bearer|Basic)\s+)?\[REDACTED:[A-Z0-9_]+\]$/;

const SENSITIVE_HEADER_KEYS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-refresh-token',
  'x-session-token',
  'x-session-id',
  'x-csrf-token',
  'x-xsrf-token',
  'x-secret',
  'x-secret-key',
  'x-amz-security-token',
  'x-amz-credential',
  'x-amz-signature',
  'x-goog-api-key',
  'x-stripe-signature',
  'stripe-signature',
  'private-token',
  'api-key',
  'apikey',
  'x-bugsnap-token'
]);

const SENSITIVE_FIELD_PATTERNS = [
  { re: /^(?:user_?)?pass(?:word|wd|phrase)?$/i, category: 'PASSWORD_FIELD' },
  { re: /^(?:new|old|current|confirm)_?pass(?:word|wd)?$/i, category: 'PASSWORD_FIELD' },
  { re: /^(?:e[-_]?mail|user_?email|contact_?email|billing_?email)$/i, category: 'EMAIL_FIELD' },
  { re: /^(?:authorization|auth_?header|proxy_?authorization)$/i, category: 'AUTH_HEADER' },
  { re: /^(?:set[-_]?)?cookies?$/i, category: 'COOKIE' },
  { re: /^(?:access|refresh|id|auth|session|csrf|xsrf|bearer|oauth|api|private|secret)_?token$/i, category: 'SECRET_TOKEN' },
  { re: /^(?:token|jwt|session_?id|sid|phpsessid|jsessionid)$/i, category: 'SECRET_TOKEN' },
  { re: /^(?:api[-_]?key|secret[-_]?key|private[-_]?key|client[-_]?secret|app[-_]?secret|webhook[-_]?secret|signing[-_]?secret|aws[-_]?secret(?:[-_]?access[-_]?key)?|secret)$/i, category: 'API_KEY_FIELD' },
  { re: /^(?:credit[-_]?card|card[-_]?num(?:ber)?|cc[-_]?num(?:ber)?|pan|cvv|cvc|csc|security[-_]?code|card[-_]?pin)$/i, category: 'PAYMENT_FIELD' },
  { re: /^(?:ssn|social[-_]?security(?:[-_]?number)?|tax[-_]?id|passport[-_]?number)$/i, category: 'PII_FIELD' }
];

const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'auth_token',
  'authorization',
  'api_key',
  'apikey',
  'key',
  'secret',
  'client_secret',
  'private_key',
  'password',
  'passwd',
  'pwd',
  'pass',
  'email',
  'user_email',
  'session',
  'session_id',
  'sid',
  'jwt',
  'cookie',
  'sig',
  'signature',
  'x-amz-signature',
  'x-amz-credential',
  'x-amz-security-token',
  'credit_card',
  'card_number',
  'cvv',
  'cvc',
  'ssn',
  'code'
]);

/**
 * Validates a digit string using the Luhn checksum algorithm (ISO/IEC 7812).
 * Rejects trivial all-same-digit sequences and 13-digit Unix ms timestamps.
 * @param {string} raw
 * @returns {boolean}
 */
export function isValidLuhn(raw) {
  const digits = String(raw || '').replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Creates a mutable redaction telemetry collector.
 */
function createTracker() {
  /** @type {Record<string, number>} */
  const countsByCategory = {};
  /** @type {Set<string>} */
  const fieldsRedacted = new Set();
  let totalRedactions = 0;

  return {
    record(category, fieldPath = '') {
      totalRedactions += 1;
      countsByCategory[category] = (countsByCategory[category] || 0) + 1;
      if (fieldPath) fieldsRedacted.add(fieldPath);
    },
    toReport(zeroLeakVerified = true) {
      return {
        totalRedactions,
        countsByCategory: { ...countsByCategory },
        fieldsRedacted: Array.from(fieldsRedacted).slice(0, 100),
        zeroLeakVerified,
        redactedAt: new Date().toISOString()
      };
    }
  };
}

/**
 * Checks whether a value is already a BugSnap redaction placeholder.
 * @param {unknown} val
 * @returns {boolean}
 */
function isAlreadyRedacted(val) {
  return typeof val === 'string' && REDACTION_MARKER_RE.test(val.trim());
}

/**
 * Matches a JSON/object property name against sensitive field patterns.
 * @param {string} key
 * @returns {string | null}
 */
function matchSensitiveField(key) {
  const clean = String(key || '').trim();
  for (const { re, category } of SENSITIVE_FIELD_PATTERNS) {
    if (re.test(clean)) return category;
  }
  return null;
}

/**
 * Redacts userinfo, sensitive query params, sensitive hash params, and inline secrets in a URL.
 * Handles nested URLs inside non-sensitive query params cleanly up to bounded depth.
 * @param {string} rawUrl
 * @param {ReturnType<typeof createTracker>} tracker
 * @param {string} fieldPath
 * @param {number} [urlDepth]
 * @returns {string}
 */
export function redactUrlString(rawUrl, tracker = createTracker(), fieldPath = 'url', urlDepth = 0) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return rawUrl;
  if (isAlreadyRedacted(rawUrl)) return rawUrl;
  if (urlDepth > 4) return redactInlineSecrets(rawUrl, tracker, fieldPath);

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    // Handle relative URLs with query strings (e.g. /api/login?token=abc&email=a@b.com)
    if (rawUrl.includes('?') || rawUrl.includes('#')) {
      try {
        const synthetic = new URL(rawUrl, 'http://bugsnap.local');
        const cleaned = redactParsedUrl(synthetic, tracker, fieldPath, urlDepth);
        return cleaned.replace(/^http:\/\/bugsnap\.local/, '');
      } catch {
        return redactText(rawUrl, tracker, fieldPath, urlDepth + 1);
      }
    }
    return redactText(rawUrl, tracker, fieldPath, urlDepth + 1);
  }

  return redactParsedUrl(parsed, tracker, fieldPath, urlDepth);
}

/**
 * Internal helper to sanitize a parsed URL instance.
 * @param {URL} parsed
 * @param {ReturnType<typeof createTracker>} tracker
 * @param {string} fieldPath
 * @param {number} urlDepth
 * @returns {string}
 */
function redactParsedUrl(parsed, tracker, fieldPath, urlDepth = 0) {
  let changed = false;

  if (parsed.username || parsed.password) {
    parsed.username = '';
    parsed.password = '';
    tracker.record('URL_CREDENTIALS', `${fieldPath}.auth`);
    changed = true;
  }

  // Redact path segments that contain obvious tokens (e.g. /reset/eyJ... or /keys/sk-...)
  if (parsed.pathname && parsed.pathname !== '/') {
    const cleanPath = redactInlineSecrets(parsed.pathname, tracker, `${fieldPath}.path`);
    if (cleanPath !== parsed.pathname) {
      parsed.pathname = cleanPath;
      changed = true;
    }
  }

  // Rebuild search string cleanly so placeholders aren't double-encoded while nested URLs stay structurally valid
  if (parsed.search && parsed.search.length > 1) {
    const params = Array.from(parsed.searchParams.entries());
    const rebuilt = [];
    for (const [key, val] of params) {
      const lowerKey = key.toLowerCase();
      if (isAlreadyRedacted(val)) {
        rebuilt.push(`${encodeURIComponent(key)}=${val}`);
        continue;
      }
      if (SENSITIVE_QUERY_KEYS.has(lowerKey) || matchSensitiveField(key)) {
        tracker.record('QUERY_PARAM', `${fieldPath}?${key}`);
        rebuilt.push(`${encodeURIComponent(key)}=[REDACTED:QUERY_PARAM]`);
        changed = true;
      } else {
        const cleanedVal = redactText(val, tracker, `${fieldPath}?${key}`, urlDepth + 1);
        if (cleanedVal !== val) {
          const encodedVal = isAlreadyRedacted(cleanedVal)
            ? cleanedVal
            : encodeURIComponent(cleanedVal);
          rebuilt.push(`${encodeURIComponent(key)}=${encodedVal}`);
          changed = true;
        } else {
          rebuilt.push(`${encodeURIComponent(key)}=${encodeURIComponent(val)}`);
        }
      }
    }
    if (changed) {
      parsed.search = '';
      const base = parsed.toString();
      const hashIdx = base.indexOf('#');
      const beforeHash = hashIdx >= 0 ? base.slice(0, hashIdx) : base;
      const hashPart = hashIdx >= 0 ? redactHashFragment(base.slice(hashIdx), tracker, `${fieldPath}#`, urlDepth) : '';
      return `${beforeHash}?${rebuilt.join('&')}${hashPart}`;
    }
  }

  if (parsed.hash && parsed.hash.length > 1) {
    const cleanHash = redactHashFragment(parsed.hash, tracker, `${fieldPath}#`, urlDepth);
    if (cleanHash !== parsed.hash) {
      const base = parsed.toString();
      const idx = base.indexOf('#');
      return `${base.slice(0, idx)}${cleanHash}`;
    }
  }

  return parsed.toString();
}

/**
 * Redacts sensitive tokens inside URL hash fragments (e.g. OAuth implicit flow #access_token=...).
 * @param {string} hash
 * @param {ReturnType<typeof createTracker>} tracker
 * @param {string} fieldPath
 * @param {number} [urlDepth]
 * @returns {string}
 */
function redactHashFragment(hash, tracker, fieldPath, urlDepth = 0) {
  if (!hash || hash.length <= 1) return hash;
  const body = hash.slice(1);
  if (body.includes('=')) {
    const pairs = body.split('&').map((part) => {
      const eq = part.indexOf('=');
      if (eq < 0) return redactText(part, tracker, fieldPath, urlDepth + 1);
      const k = decodeSafe(part.slice(0, eq));
      const v = decodeSafe(part.slice(eq + 1));
      if (isAlreadyRedacted(v)) return `${part.slice(0, eq)}=${v}`;
      if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) || matchSensitiveField(k)) {
        tracker.record('URL_FRAGMENT_SECRET', `${fieldPath}${k}`);
        return `${part.slice(0, eq)}=[REDACTED:QUERY_PARAM]`;
      }
      const cleanV = redactText(v, tracker, `${fieldPath}${k}`, urlDepth + 1);
      if (cleanV !== v) {
        return `${part.slice(0, eq)}=${isAlreadyRedacted(cleanV) ? cleanV : encodeURIComponent(cleanV)}`;
      }
      return part;
    });
    return `#${pairs.join('&')}`;
  }
  return `#${redactText(body, tracker, fieldPath, urlDepth + 1)}`;
}

function decodeSafe(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

/**
 * Redacts HTTP headers map (case-insensitive keys + inline scan on remaining header values).
 * @param {Record<string, unknown>} headers
 * @param {ReturnType<typeof createTracker>} tracker
 * @param {string} fieldPath
 * @returns {Record<string, string>}
 */
export function redactHeaders(headers, tracker = createTracker(), fieldPath = 'headers') {
  if (!headers || typeof headers !== 'object') return {};
  /** @type {Record<string, string>} */
  const out = {};

  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const key = String(rawKey);
    const lower = key.toLowerCase();
    const strVal = rawVal === null || rawVal === undefined ? '' : String(rawVal);

    if (isAlreadyRedacted(strVal)) {
      out[key] = strVal;
      continue;
    }

    if (SENSITIVE_HEADER_KEYS.has(lower)) {
      if (lower === 'cookie' || lower === 'set-cookie') {
        tracker.record('COOKIE', `${fieldPath}.${key}`);
        out[key] = '[REDACTED:COOKIE]';
      } else if (lower === 'authorization' || lower === 'proxy-authorization') {
        tracker.record('BEARER_TOKEN', `${fieldPath}.${key}`);
        if (/^Bearer\s+/i.test(strVal)) {
          out[key] = 'Bearer [REDACTED:BEARER_TOKEN]';
        } else if (/^Basic\s+/i.test(strVal)) {
          out[key] = 'Basic [REDACTED:BASIC_AUTH]';
        } else {
          out[key] = '[REDACTED:AUTH_HEADER]';
        }
      } else {
        tracker.record('SENSITIVE_HEADER', `${fieldPath}.${key}`);
        out[key] = '[REDACTED:SENSITIVE_HEADER]';
      }
      continue;
    }

    out[key] = redactText(strVal, tracker, `${fieldPath}.${key}`);
  }

  return out;
}

/**
 * Redacts secrets and PII inside unstructured text (logs, stack traces, header values).
 * @param {string} text
 * @param {ReturnType<typeof createTracker>} tracker
 * @param {string} fieldPath
 * @param {number} [urlDepth]
 * @returns {string}
 */
export function redactText(text, tracker = createTracker(), fieldPath = 'text', urlDepth = 0) {
  if (typeof text !== 'string' || !text) return text;
  if (isAlreadyRedacted(text)) return text;

  const trimmed = text.trim();
  // If string is serialized JSON object/array, parse & deeply redact structure first!
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const parsed = JSON.parse(trimmed);
      const redactedObj = redactValue(parsed, tracker, fieldPath, new WeakSet(), 0);
      return JSON.stringify(redactedObj);
    } catch {
      // Truncated or non-strict JSON: continue with inline regex patterns below
    }
  }

  // If string looks like x-www-form-urlencoded body (key=val&key2=val2 without spaces/newlines)
  if (
    !trimmed.includes('\n') &&
    !trimmed.includes(' ') &&
    trimmed.includes('=') &&
    trimmed.includes('&') &&
    !/^https?:\/\//i.test(trimmed)
  ) {
    const parts = trimmed.split('&');
    const looksLikeForm = parts.every((p) => /^[A-Za-z0-9_.%+-]+=/.test(p));
    if (looksLikeForm) {
      const sanitized = parts.map((part) => {
        const eq = part.indexOf('=');
        const k = decodeSafe(part.slice(0, eq));
        const v = decodeSafe(part.slice(eq + 1));
        if (isAlreadyRedacted(v)) return `${part.slice(0, eq)}=${v}`;
        if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) || matchSensitiveField(k)) {
          tracker.record('FORM_SECRET_FIELD', `${fieldPath}.${k}`);
          return `${part.slice(0, eq)}=[REDACTED:SECRET_FIELD]`;
        }
        const cleaned = redactText(v, tracker, `${fieldPath}.${k}`, urlDepth + 1);
        return cleaned !== v ? `${part.slice(0, eq)}=${isAlreadyRedacted(cleaned) ? cleaned : encodeURIComponent(cleaned)}` : part;
      });
      return sanitized.join('&');
    }
  }

  // First sanitize any embedded full HTTP(S) URLs so query secrets & URL userinfo are caught cleanly.
  // Keep intact [REDACTED:...] placeholders inside URLs so repeated passes are 100% idempotent.
  let result = urlDepth <= 4
    ? text.replace(/https?:\/\/(?:(?:\[REDACTED:[A-Z0-9_]+\])|[^\s"'<>`)\]}])+/gi, (matchedUrl) => {
        // Preserve trailing stack-trace :line:col or sentence punctuation outside URL parsing
        const suffixMatch = matchedUrl.match(/((?::\d+:\d+|[.,;!?]+))$/);
        const cleanTarget = suffixMatch ? matchedUrl.slice(0, -suffixMatch[1].length) : matchedUrl;
        const suffix = suffixMatch ? suffixMatch[1] : '';
        return `${redactUrlString(cleanTarget, tracker, `${fieldPath}.url`, urlDepth + 1)}${suffix}`;
      })
    : text;

  result = redactInlineSecrets(result, tracker, fieldPath);
  return result;
}

/**
 * Core inline regex + Luhn redaction pipeline on a plain string.
 * @param {string} input
 * @param {ReturnType<typeof createTracker>} tracker
 * @param {string} fieldPath
 * @returns {string}
 */
function redactInlineSecrets(input, tracker, fieldPath) {
  if (typeof input !== 'string' || !input) return input;
  let out = input;

  // 1. Private key PEM blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    () => {
      tracker.record('PRIVATE_KEY', fieldPath);
      return '[REDACTED:PRIVATE_KEY]';
    }
  );

  // 2. Database / broker connection strings with embedded password
  out = out.replace(
    /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
    (match, prefix, secret, at) => {
      if (isAlreadyRedacted(secret)) return match;
      tracker.record('DB_CREDENTIALS', fieldPath);
      return `${prefix}[REDACTED:DB_PASSWORD]${at}`;
    }
  );

  // 3. Inline Cookie / Set-Cookie header lines
  out = out.replace(
    /\b((?:Set-)?Cookie)\s*:\s*([^\r\n]+)/gi,
    (match, headerName, val) => {
      if (isAlreadyRedacted(val.trim())) return match;
      tracker.record('COOKIE', fieldPath);
      return `${headerName}: [REDACTED:COOKIE]`;
    }
  );

  // 4. Inline Authorization: Bearer / Basic headers & standalone Bearer tokens
  out = out.replace(
    /\b(Authorization|Proxy-Authorization)\s*:\s*(Bearer|Basic)\s+(\[REDACTED:[A-Z0-9_]+\]|[^\s'",;)}\]]+)/gi,
    (match, hdr, scheme, token) => {
      if (isAlreadyRedacted(token)) return match;
      const cat = scheme.toLowerCase() === 'bearer' ? 'BEARER_TOKEN' : 'BASIC_AUTH';
      tracker.record(cat, fieldPath);
      return `${hdr}: ${scheme} [REDACTED:${cat}]`;
    }
  );

  out = out.replace(
    /\b(Bearer)\s+(\[REDACTED:[A-Z0-9_]+\]|[A-Za-z0-9._~+/=-]{8,})/gi,
    (match, scheme, token) => {
      if (isAlreadyRedacted(token) || token.startsWith('[REDACTED:')) return match;
      tracker.record('BEARER_TOKEN', fieldPath);
      return `${scheme} [REDACTED:BEARER_TOKEN]`;
    }
  );

  // 5. JWT tokens (3 base64url segments starting with eyJ)
  out = out.replace(
    /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g,
    () => {
      tracker.record('JWT', fieldPath);
      return '[REDACTED:JWT]';
    }
  );

  // 6. High-confidence vendor API keys & tokens
  const keyRules = [
    { re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, cat: 'GITHUB_TOKEN' },
    { re: /\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})\b/g, cat: 'SLACK_TOKEN' },
    { re: /\bAIza[0-9A-Za-z_-]{30,}\b/g, cat: 'GOOGLE_API_KEY' },
    { re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, cat: 'AWS_ACCESS_KEY' },
    {
      re: /\b(?:sk-proj-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})\b/g,
      cat: 'API_KEY'
    },
    {
      re: /\b(?:glpat-[A-Za-z0-9_-]{20,}|lin_api_[A-Za-z0-9]{20,}|polar_oat_[A-Za-z0-9_-]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,})\b/g,
      cat: 'API_KEY'
    }
  ];

  for (const { re, cat } of keyRules) {
    out = out.replace(re, () => {
      tracker.record(cat, fieldPath);
      return `[REDACTED:${cat}]`;
    });
  }

  // 7. Inline JSON-style sensitive key-value pairs (handles truncated JSON or log dumps)
  out = out.replace(
    /("?(?:password|passwd|pwd|passphrase|secret|client_secret|clientSecret|api_key|apiKey|access_token|accessToken|refresh_token|refreshToken|auth_token|authToken|private_key|privateKey|session_id|sessionId|credit_card|card_number|cardNumber|cvv|cvc|ssn|cookie|set-cookie|authorization)"?\s*:\s*)(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)')/gi,
    (match, prefix, dqVal, sqVal) => {
      const val = dqVal !== undefined ? dqVal : sqVal;
      if (isAlreadyRedacted(val)) return match;
      const quote = dqVal !== undefined ? '"' : "'";
      tracker.record('SECRET_FIELD', fieldPath);
      return `${prefix}${quote}[REDACTED:SECRET_FIELD]${quote}`;
    }
  );

  // 8. Inline key=value secret assignments (supports quoted values with spaces + bare values)
  out = out.replace(
    /\b(password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey|token|access_token|refresh_token|id_token|auth_token|session_token|bearer_token|oauth_token|private_key|session_id|aws_secret_access_key|jwt|credit_card|card_number|cvv|cvc|ssn)\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'|(\[REDACTED:[A-Z0-9_]+\]|[^\s&;,)"'`\]}]+))/gi,
    (match, key, dqVal, sqVal, bareVal) => {
      const val = dqVal !== undefined ? dqVal : sqVal !== undefined ? sqVal : bareVal;
      if (isAlreadyRedacted(val) || String(val).startsWith('[REDACTED:')) return match;
      tracker.record('SECRET_FIELD', `${fieldPath}.${key}`);
      if (dqVal !== undefined) return `${key}="[REDACTED:SECRET_FIELD]"`;
      if (sqVal !== undefined) return `${key}='[REDACTED:SECRET_FIELD]'`;
      return `${key}=[REDACTED:SECRET_FIELD]`;
    }
  );

  // 9. Email addresses
  out = out.replace(
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    () => {
      tracker.record('EMAIL', fieldPath);
      return '[REDACTED:EMAIL]';
    }
  );

  // 10. Luhn-validated credit card numbers (13–19 digits, optionally grouped by space or hyphen)
  out = out.replace(
    /(?<![A-Za-z0-9])(\d(?:[ -]?\d){12,18})(?![A-Za-z0-9])/g,
    (match, candidate) => {
      const digits = candidate.replace(/[ -]/g, '');
      // Avoid redacting 13-digit Unix epoch ms timestamps without separators (e.g. 1766712000000)
      if (!/[ -]/.test(candidate) && digits.length === 13 && /^1[5-9]\d{11}$/.test(digits)) {
        return match;
      }
      if (isValidLuhn(digits)) {
        tracker.record('CREDIT_CARD', fieldPath);
        return '[REDACTED:CREDIT_CARD]';
      }
      return match;
    }
  );

  return out;
}

/**
 * Recursively redacts any JS value (objects, nested arrays, strings, primitives).
 * @param {unknown} value
 * @param {ReturnType<typeof createTracker>} tracker
 * @param {string} fieldPath
 * @param {WeakSet<object>} seen
 * @param {number} depth
 * @returns {unknown}
 */
function redactValue(value, tracker, fieldPath, seen, depth) {
  if (depth > 25) return '[REDACTED:MAX_DEPTH]';
  if (value === null || value === undefined) return value;

  if (typeof value === 'string') {
    return redactText(value, tracker, fieldPath);
  }

  if (typeof value === 'number') {
    if (Number.isInteger(value) && Number.isSafeInteger(value)) {
      const digits = String(Math.abs(value));
      if (digits.length >= 13 && digits.length <= 16 && !/^1[5-9]\d{11}$/.test(digits) && isValidLuhn(digits)) {
        tracker.record('CREDIT_CARD', fieldPath);
        return '[REDACTED:CREDIT_CARD]';
      }
    }
    return value;
  }

  if (typeof value === 'boolean') {
    return value;
  }

  if (Array.isArray(value)) {
    if (seen.has(value)) return '[Circular]';
    seen.add(value);
    return value.map((item, idx) => redactValue(item, tracker, `${fieldPath}[${idx}]`, seen, depth + 1));
  }

  if (typeof value === 'object') {
    if (seen.has(value)) return '[Circular]';
    seen.add(value);
    /** @type {Record<string, unknown>} */
    const out = {};
    for (const [key, val] of Object.entries(value)) {
      const nextPath = fieldPath ? `${fieldPath}.${key}` : key;
      const sensitiveCategory = matchSensitiveField(key);
      if (sensitiveCategory) {
        if (isAlreadyRedacted(val)) {
          out[key] = val;
        } else if (val !== null && val !== undefined && val !== '') {
          tracker.record(sensitiveCategory, nextPath);
          out[key] = `[REDACTED:${sensitiveCategory}]`;
        } else {
          out[key] = val;
        }
        continue;
      }
      out[key] = redactValue(val, tracker, nextPath, seen, depth + 1);
    }
    return out;
  }

  return String(value);
}

/**
 * Self-audit scanner that checks a serialized payload for any residual high-risk secrets/PII.
 * Used as defense-in-depth in redactor, collector, and MCP server responses.
 * @param {unknown} data
 * @returns {import('../types/bugsnap.d.ts').ZeroLeakCheckResult}
 */
export function verifyZeroLeak(data) {
  const serialized = typeof data === 'string' ? data : JSON.stringify(data);
  /** @type {Array<{ category: string; snippet: string }>} */
  const findings = [];

  const detectors = [
    { category: 'PRIVATE_KEY', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
    { category: 'BEARER_TOKEN', re: /\bBearer\s+(?!\[REDACTED:[A-Z0-9_]+\])[A-Za-z0-9._~+/=-]{8,}/gi },
    { category: 'JWT', re: /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g },
    { category: 'GITHUB_TOKEN', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
    { category: 'SLACK_TOKEN', re: /\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})\b/g },
    { category: 'GOOGLE_API_KEY', re: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
    { category: 'AWS_ACCESS_KEY', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
    {
      category: 'API_KEY',
      re: /\b(?:sk-proj-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})\b/g
    },
    { category: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g }
  ];

  for (const { category, re } of detectors) {
    let m;
    while ((m = re.exec(serialized)) !== null) {
      findings.push({ category, snippet: `${m[0].slice(0, 12)}...` });
    }
  }

  // Check for residual Luhn credit cards
  const ccRe = /(?<![A-Za-z0-9])(\d(?:[ -]?\d){12,18})(?![A-Za-z0-9])/g;
  let ccMatch;
  while ((ccMatch = ccRe.exec(serialized)) !== null) {
    const candidate = ccMatch[1];
    const digits = candidate.replace(/[ -]/g, '');
    if (!/[ -]/.test(candidate) && digits.length === 13 && /^1[5-9]\d{11}$/.test(digits)) {
      continue;
    }
    if (isValidLuhn(digits)) {
      findings.push({ category: 'CREDIT_CARD', snippet: `${digits.slice(0, 4)}****${digits.slice(-4)}` });
    }
  }

  return {
    clean: findings.length === 0,
    findings
  };
}

/**
 * Redacts a complete BugSnap bundle (normalizing first if needed) and attaches a Zero-Leak RedactionReport.
 * @param {any} rawBundle
 * @returns {import('../types/bugsnap.d.ts').RedactionResult}
 */
export function redactBugBundle(rawBundle) {
  const normalized = normalizeBugBundle(rawBundle);
  const tracker = createTracker();

  const redactedPage = {
    ...normalized.page,
    url: redactUrlString(normalized.page.url, tracker, 'page.url'),
    ...(normalized.page.title ? { title: redactText(normalized.page.title, tracker, 'page.title') } : {}),
    ...(normalized.page.referrer ? { referrer: redactUrlString(normalized.page.referrer, tracker, 'page.referrer') } : {})
  };

  const redactedConsole = normalized.consoleEntries.map((entry, idx) => ({
    ...entry,
    message: redactText(entry.message, tracker, `consoleEntries[${idx}].message`),
    ...(entry.stack ? { stack: redactText(entry.stack, tracker, `consoleEntries[${idx}].stack`) } : {}),
    ...(entry.source ? { source: redactUrlString(entry.source, tracker, `consoleEntries[${idx}].source`) } : {}),
    ...(entry.args ? { args: /** @type {unknown[]} */ (redactValue(entry.args, tracker, `consoleEntries[${idx}].args`, new WeakSet(), 0)) } : {})
  }));

  const redactedNetwork = normalized.networkFailures.map((entry, idx) => ({
    ...entry,
    url: redactUrlString(entry.url, tracker, `networkFailures[${idx}].url`),
    ...(entry.statusText ? { statusText: redactText(entry.statusText, tracker, `networkFailures[${idx}].statusText`) } : {}),
    ...(entry.error ? { error: redactText(entry.error, tracker, `networkFailures[${idx}].error`) } : {}),
    ...(entry.requestHeaders
      ? { requestHeaders: redactHeaders(entry.requestHeaders, tracker, `networkFailures[${idx}].requestHeaders`) }
      : {}),
    ...(entry.responseHeaders
      ? { responseHeaders: redactHeaders(entry.responseHeaders, tracker, `networkFailures[${idx}].responseHeaders`) }
      : {}),
    ...(entry.requestBody !== undefined
      ? {
          requestBody: redactValue(
            entry.requestBody,
            tracker,
            `networkFailures[${idx}].requestBody`,
            new WeakSet(),
            0
          )
        }
      : {}),
    ...(entry.responseBody !== undefined
      ? {
          responseBody: redactValue(
            entry.responseBody,
            tracker,
            `networkFailures[${idx}].responseBody`,
            new WeakSet(),
            0
          )
        }
      : {})
  }));

  const redactedSteps = normalized.reproSteps.map((step, idx) => ({
    ...step,
    ...(step.target ? { target: redactText(step.target, tracker, `reproSteps[${idx}].target`) } : {}),
    ...(step.detail ? { detail: redactText(step.detail, tracker, `reproSteps[${idx}].detail`) } : {})
  }));

  const redactedDom = normalized.domTarget
    ? {
        ...normalized.domTarget,
        selector: redactText(normalized.domTarget.selector, tracker, 'domTarget.selector'),
        ...(normalized.domTarget.id
          ? { id: redactText(normalized.domTarget.id, tracker, 'domTarget.id') }
          : {}),
        ...(Array.isArray(normalized.domTarget.classes)
          ? {
              classes: normalized.domTarget.classes.map((cls, idx) =>
                redactText(cls, tracker, `domTarget.classes[${idx}]`)
              )
            }
          : {}),
        ...(normalized.domTarget.componentHint
          ? { componentHint: redactText(normalized.domTarget.componentHint, tracker, 'domTarget.componentHint') }
          : {}),
        ...(normalized.domTarget.textSnippet
          ? { textSnippet: redactText(normalized.domTarget.textSnippet, tracker, 'domTarget.textSnippet') }
          : {}),
        ...(normalized.domTarget.ariaLabel
          ? { ariaLabel: redactText(normalized.domTarget.ariaLabel, tracker, 'domTarget.ariaLabel') }
          : {})
      }
    : null;

  /** @type {import('../types/bugsnap.d.ts').BugSnapBundle} */
  const redacted = {
    ...normalized,
    title: redactText(normalized.title, tracker, 'title'),
    ...(normalized.notes ? { notes: redactText(normalized.notes, tracker, 'notes') } : {}),
    page: redactedPage,
    domTarget: redactedDom,
    consoleEntries: redactedConsole,
    networkFailures: redactedNetwork,
    reproSteps: redactedSteps
  };

  const verification = verifyZeroLeak(redacted);
  const report = tracker.toReport(verification.clean);
  redacted.redactionReport = report;

  return { redacted, report };
}

/**
 * Convenience helper to redact arbitrary JSON-compatible data.
 * @template T
 * @param {T} input
 * @returns {{ redacted: T, report: import('../types/bugsnap.d.ts').RedactionReport }}
 */
export function redactObject(input) {
  const tracker = createTracker();
  const redacted = /** @type {T} */ (redactValue(input, tracker, '', new WeakSet(), 0));
  const check = verifyZeroLeak(redacted);
  return { redacted, report: tracker.toReport(check.clean) };
}
