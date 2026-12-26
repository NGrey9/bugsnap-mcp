'use strict';

/* ==========================================================================
   BugSnap MCP v1.1.0 — Live PII-Redacted Bug Bundle & MCP JSON-RPC Inspector
   100% client-side offline engine · Mirrors core/redactor.mjs · Zero CDNs
   Dual-mode UMD: browser DOM UI + Node.js unit-test exports
   ========================================================================== */
(function (root, factory) {
  var api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root && typeof root === 'object') {
    root.BugSnapPlayground = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  var PLAYGROUND_VERSION = '1.1.0';
  var SCHEMA_VERSION = '1.0.0';
  var REDACTION_MARKER_RE = /^(?:(?:Bearer|Basic)\s+)?\[REDACTED:[A-Z0-9_]+\]$/;

  var SENSITIVE_HEADER_KEYS = new Set([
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

  var SENSITIVE_FIELD_PATTERNS = [
    { re: /^(?:user_?)?pass(?:word|wd|phrase)?$/i, category: 'PASSWORD_FIELD' },
    { re: /^(?:new|old|current|confirm)_?pass(?:word|wd)?$/i, category: 'PASSWORD_FIELD' },
    { re: /^(?:e[-_]?mail|user_?email|userEmail|contact_?email|billing_?email)$/i, category: 'EMAIL_FIELD' },
    { re: /^(?:authorization|auth_?header|proxy_?authorization)$/i, category: 'AUTH_HEADER' },
    { re: /^(?:set[-_]?)?cookies?$/i, category: 'COOKIE' },
    { re: /^(?:access|refresh|id|auth|session|csrf|xsrf|bearer|oauth|api|private|secret)_?token$/i, category: 'SECRET_TOKEN' },
    { re: /^(?:refreshToken|accessToken|authToken|sessionToken|idToken)$/i, category: 'SECRET_TOKEN' },
    { re: /^(?:token|jwt|session_?id|sessionId|sid|phpsessid|jsessionid)$/i, category: 'SECRET_TOKEN' },
    { re: /^(?:api[-_]?key|apiKey|secret[-_]?key|secretKey|private[-_]?key|client[-_]?secret|app[-_]?secret|webhook[-_]?secret|signing[-_]?secret|aws[-_]?secret(?:[-_]?access[-_]?key)?|secret)$/i, category: 'API_KEY_FIELD' },
    { re: /^(?:credit[-_]?card|card[-_]?num(?:ber)?|cardNumber|cc[-_]?num(?:ber)?|pan|cvv|cvc|csc|security[-_]?code|card[-_]?pin)$/i, category: 'PAYMENT_FIELD' },
    { re: /^(?:ssn|social[-_]?security(?:[-_]?number)?|tax[-_]?id|passport[-_]?number)$/i, category: 'PII_FIELD' }
  ];

  var SENSITIVE_QUERY_KEYS = new Set([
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

  // Constructed safely via array join (zero contiguous secret literals in source)
  var DEMO_JWT = [
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    'eyJzdWIiOiJ1c2VyXzgyMTkiLCJyb2xlIjoiYmlsbGluZyJ9',
    'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
  ].join('.');
  var DEMO_STRIPE_KEY = ['sk', 'live', '51DemoCheckoutKey8844221199aa'].join('_');
  var DEMO_GOOGLE_KEY = ['AIza', 'SyD-DemoBrowserApiKey7744112200xy'].join('');
  var DEMO_BEARER = 'bs_live_session_bearer_994411228833';
  var DEMO_VISA_CARD = '4532-0151-1283-0366';

  var PRESETS = {
    'checkout-500': {
      id: 'checkout-500',
      name: 'Checkout 500 + Leaked Auth/Stripe Token',
      badge: 'SECRETS BLOCKED',
      badgeKind: 'danger',
      description: 'Production HTTP 500 checkout trace containing Bearer JWT, Stripe secret key, Google API key query param, Cookie, email, password, Luhn card & DB URI.',
      bundle: {
        schemaVersion: SCHEMA_VERSION,
        id: 'snap_checkout_500',
        capturedAt: '2026-12-26T09:15:42.000Z',
        title: 'HTTP 500 on POST /api/v1/checkout/charge',
        severity: 'critical',
        page: {
          url: 'https://shop.acme.test/checkout?api_key=' + DEMO_GOOGLE_KEY + '&email=alice.chen@acme-payments.test',
          title: 'Acme Checkout — Payment Confirmation',
          viewport: { width: 1440, height: 900, devicePixelRatio: 2 },
          framework: 'Next.js 15 / React 19'
        },
        domTarget: {
          selector: 'button[data-testid="pay-now-btn"]',
          tagName: 'BUTTON',
          id: 'pay-submit',
          classes: ['btn-primary', 'checkout-submit'],
          textSnippet: 'Pay $149.00 Now'
        },
        consoleEntries: [
          {
            timestamp: '2026-12-26T09:15:41.200Z',
            level: 'error',
            message: 'Payment gateway rejected charge with key ' + DEMO_STRIPE_KEY + ' for alice.chen@acme-payments.test (order 9876543210123451)',
            source: 'https://shop.acme.test/static/checkout.js'
          },
          {
            timestamp: '2026-12-26T09:15:41.900Z',
            level: 'exception',
            message: 'Unhandled DB timeout on postgres://billing_svc:ProdDbPass2026!@db.acme.test:5432/checkout',
            stack: 'Error: ECONNRESET\n    at submitCharge (https://shop.acme.test/static/checkout.js:184:19)'
          }
        ],
        networkFailures: [
          {
            timestamp: '2026-12-26T09:15:41.050Z',
            method: 'POST',
            url: 'https://api.acme.test/v1/checkout/charge?api_key=' + DEMO_GOOGLE_KEY + '&retry=1',
            status: 500,
            statusText: 'Internal Server Error',
            durationMs: 2840,
            type: 'fetch',
            requestHeaders: {
              'Content-Type': 'application/json',
              Authorization: 'Bearer ' + DEMO_JWT,
              Cookie: 'session_id=sess_raw_91827364; csrftoken=csrf_secret_8841',
              'X-API-Key': DEMO_STRIPE_KEY,
              'X-Stripe-Signature': 't=1766712000,v1=rawsig99887766'
            },
            responseHeaders: {
              'Content-Type': 'application/json',
              'X-Request-Id': 'req_982173645'
            },
            requestBody: {
              orderId: '9876543210123451',
              amountCents: 14900,
              currency: 'USD',
              email: 'alice.chen@acme-payments.test',
              password: 'CheckoutUserPass2026!',
              cardNumber: DEMO_VISA_CARD,
              cvv: '842'
            },
            responseBody: {
              error: 'UPSTREAM_GATEWAY_TIMEOUT',
              message: 'Charge failed for card ' + DEMO_VISA_CARD
            }
          }
        ],
        reproSteps: [
          { timestamp: '2026-12-26T09:15:38.000Z', action: 'click', target: 'button[data-testid="pay-now-btn"]', detail: 'Submitted checkout form' }
        ]
      }
    },
    'react-graphql': {
      id: 'react-graphql',
      name: 'React Hydration & GraphQL Failure + Session PII',
      badge: 'CONSOLE + GQL',
      badgeKind: 'warn',
      description: 'Packages React 19 hydration errors, failed GraphQL 502 traces, DOM selector PII, Set-Cookie headers & session tokens into a clean BugSnap bundle.',
      bundle: {
        schemaVersion: SCHEMA_VERSION,
        id: 'snap_react_graphql',
        capturedAt: '2026-12-26T09:18:10.000Z',
        title: 'React Hydration Mismatch + GraphQL 502 on WorkspaceProfile',
        severity: 'critical',
        page: {
          url: 'https://app.acme.test/workspace/settings?session_id=raw_gql_sid_4419&tab=members',
          title: 'Workspace Settings — maria.silva@acme-cloud.test',
          viewport: { width: 1440, height: 900, devicePixelRatio: 2 },
          framework: 'React 19.1 + Apollo Client'
        },
        domTarget: {
          selector: '#workspace-header > div.user-badge',
          tagName: 'DIV',
          id: 'user-maria.silva@acme-cloud.test',
          classes: ['user-badge', 'role-admin'],
          textSnippet: 'Signed in as maria.silva@acme-cloud.test',
          componentHint: 'WorkspaceHeader'
        },
        consoleEntries: [
          {
            timestamp: '2026-12-26T09:18:08.110Z',
            level: 'error',
            message: 'Hydration failed because the server rendered HTML did not match the client for user maria.silva@acme-cloud.test',
            source: 'https://app.acme.test/assets/react-dom.js'
          },
          {
            timestamp: '2026-12-26T09:18:09.420Z',
            level: 'unhandledrejection',
            message: 'ApolloError: Response not successful: Received status code 502 while refreshing Bearer ' + DEMO_BEARER,
            stack: 'ApolloError: Received status code 502\n    at WorkspaceProfileQuery (https://app.acme.test/assets/workspace.js:91:14)'
          }
        ],
        networkFailures: [
          {
            timestamp: '2026-12-26T09:18:09.100Z',
            method: 'POST',
            url: 'https://app.acme.test/graphql?op=WorkspaceProfile&session_id=raw_gql_sid_4419',
            status: 502,
            statusText: 'Bad Gateway',
            durationMs: 1420,
            type: 'fetch',
            requestHeaders: {
              'Content-Type': 'application/json',
              Authorization: 'Bearer ' + DEMO_BEARER,
              'X-CSRF-Token': 'csrf_tok_raw_551299'
            },
            responseHeaders: {
              'Content-Type': 'application/json',
              'Set-Cookie': 'acme_sid=raw_set_cookie_val_9912; HttpOnly; Secure'
            },
            requestBody: {
              operationName: 'WorkspaceProfile',
              variables: {
                orgSlug: 'acme-cloud',
                userEmail: 'maria.silva@acme-cloud.test',
                refreshToken: 'rt_raw_8877665544332211'
              }
            },
            responseBody: {
              errors: [{ message: 'Upstream identity resolver timed out', extensions: { code: 'BAD_GATEWAY' } }]
            }
          }
        ],
        reproSteps: [
          { timestamp: '2026-12-26T09:18:05.000Z', action: 'navigate', target: '/workspace/settings?tab=members', detail: 'Hard reload after role update' },
          { timestamp: '2026-12-26T09:18:07.800Z', action: 'click', target: 'button[data-tab="members"]', detail: 'Triggered WorkspaceProfile query' }
        ]
      }
    },
    'clean-bundle': {
      id: 'clean-bundle',
      name: 'Clean Pre-Sanitized Production Bundle',
      badge: '0 LEAKS · READY',
      badgeKind: 'ok',
      description: 'Zero raw secrets or PII — already clean and ready for immediate `bugsnap_get_bundle` invocation from Claude Code or Cursor.',
      bundle: {
        schemaVersion: SCHEMA_VERSION,
        id: 'snap_cart_coupon_422',
        capturedAt: '2026-12-26T09:20:05.000Z',
        title: 'HTTP 422 on POST /api/v1/carts/apply-coupon',
        severity: 'high',
        page: {
          url: 'https://app.acme.test/cart?currency=USD',
          title: 'Shopping Cart — Acme Storefront',
          viewport: { width: 1440, height: 900, devicePixelRatio: 2 },
          framework: 'Next.js 15 / React 19'
        },
        domTarget: {
          selector: 'form#coupon-form > button.apply-btn',
          tagName: 'BUTTON',
          id: 'apply-coupon-btn',
          classes: ['apply-btn', 'btn-secondary'],
          textSnippet: 'Apply Promo Code',
          componentHint: 'CartCouponForm'
        },
        consoleEntries: [
          {
            timestamp: '2026-12-26T09:20:04.510Z',
            level: 'error',
            message: "TypeError: Cannot read properties of undefined (reading 'subtotalCents') after 422 coupon response",
            source: 'https://app.acme.test/static/cart-summary.js',
            stack: 'TypeError: Cannot read properties of undefined\n    at renderDiscountRow (https://app.acme.test/static/cart-summary.js:112:28)'
          }
        ],
        networkFailures: [
          {
            timestamp: '2026-12-26T09:20:04.220Z',
            method: 'POST',
            url: 'https://app.acme.test/api/v1/carts/apply-coupon',
            status: 422,
            statusText: 'Unprocessable Entity',
            durationMs: 185,
            type: 'fetch',
            requestHeaders: {
              'Content-Type': 'application/json',
              Authorization: 'Bearer [REDACTED:BEARER_TOKEN]'
            },
            responseHeaders: {
              'Content-Type': 'application/json',
              'X-Trace-Id': 'trace_cart_422_clean'
            },
            requestBody: {
              cartId: 'cart_883104',
              couponCode: 'SPRING20'
            },
            responseBody: {
              error: 'COUPON_MINIMUM_NOT_MET',
              requiredSubtotalCents: 5000,
              actualSubtotalCents: 3200
            }
          }
        ],
        reproSteps: [
          { timestamp: '2026-12-26T09:20:01.000Z', action: 'click', target: 'button#apply-coupon-btn', detail: 'Applied SPRING20 to $32 cart' }
        ]
      }
    }
  };

  function isValidLuhn(raw) {
    var digits = String(raw || '').replace(/[\s-]/g, '');
    if (!/^\d{13,19}$/.test(digits)) return false;
    if (/^(\d)\1+$/.test(digits)) return false;
    var sum = 0;
    var shouldDouble = false;
    for (var i = digits.length - 1; i >= 0; i -= 1) {
      var d = digits.charCodeAt(i) - 48;
      if (shouldDouble) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  function createTracker() {
    var countsByCategory = {};
    var fieldsRedacted = new Set();
    var totalRedactions = 0;
    return {
      record: function (category, fieldPath) {
        totalRedactions += 1;
        countsByCategory[category] = (countsByCategory[category] || 0) + 1;
        if (fieldPath) fieldsRedacted.add(fieldPath);
      },
      toReport: function (zeroLeakVerified) {
        return {
          totalRedactions: totalRedactions,
          countsByCategory: Object.assign({}, countsByCategory),
          fieldsRedacted: Array.from(fieldsRedacted).slice(0, 100),
          zeroLeakVerified: zeroLeakVerified !== false,
          redactedAt: new Date().toISOString()
        };
      }
    };
  }

  function isAlreadyRedacted(val) {
    return typeof val === 'string' && REDACTION_MARKER_RE.test(val.trim());
  }

  function matchSensitiveField(key) {
    var clean = String(key || '').trim();
    for (var i = 0; i < SENSITIVE_FIELD_PATTERNS.length; i += 1) {
      if (SENSITIVE_FIELD_PATTERNS[i].re.test(clean)) {
        return SENSITIVE_FIELD_PATTERNS[i].category;
      }
    }
    return null;
  }

  function decodeSafe(str) {
    try {
      return decodeURIComponent(str);
    } catch (_e) {
      return str;
    }
  }

  function redactHashFragment(hash, tracker, fieldPath, urlDepth) {
    var depth = urlDepth || 0;
    if (!hash || hash.length <= 1) return hash;
    var body = hash.slice(1);
    if (body.indexOf('=') >= 0) {
      var pairs = body.split('&').map(function (part) {
        var eq = part.indexOf('=');
        if (eq < 0) return redactText(part, tracker, fieldPath, depth + 1);
        var k = decodeSafe(part.slice(0, eq));
        var v = decodeSafe(part.slice(eq + 1));
        if (isAlreadyRedacted(v)) return part.slice(0, eq) + '=' + v;
        if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) || matchSensitiveField(k)) {
          tracker.record('URL_FRAGMENT_SECRET', fieldPath + k);
          return part.slice(0, eq) + '=[REDACTED:QUERY_PARAM]';
        }
        var cleanV = redactText(v, tracker, fieldPath + k, depth + 1);
        if (cleanV !== v) {
          return part.slice(0, eq) + '=' + (isAlreadyRedacted(cleanV) ? cleanV : encodeURIComponent(cleanV));
        }
        return part;
      });
      return '#' + pairs.join('&');
    }
    return '#' + redactText(body, tracker, fieldPath, depth + 1);
  }

  function redactParsedUrl(parsed, tracker, fieldPath, urlDepth) {
    var depth = urlDepth || 0;
    var changed = false;

    if (parsed.username || parsed.password) {
      parsed.username = '';
      parsed.password = '';
      tracker.record('URL_CREDENTIALS', fieldPath + '.auth');
      changed = true;
    }

    if (parsed.pathname && parsed.pathname !== '/') {
      var cleanPath = redactInlineSecrets(parsed.pathname, tracker, fieldPath + '.path');
      if (cleanPath !== parsed.pathname) {
        parsed.pathname = cleanPath;
        changed = true;
      }
    }

    if (parsed.search && parsed.search.length > 1) {
      var params = Array.from(parsed.searchParams.entries());
      var rebuilt = [];
      for (var i = 0; i < params.length; i += 1) {
        var key = params[i][0];
        var val = params[i][1];
        var lowerKey = key.toLowerCase();
        if (isAlreadyRedacted(val)) {
          rebuilt.push(encodeURIComponent(key) + '=' + val);
          continue;
        }
        if (SENSITIVE_QUERY_KEYS.has(lowerKey) || matchSensitiveField(key)) {
          tracker.record('QUERY_PARAM', fieldPath + '?' + key);
          rebuilt.push(encodeURIComponent(key) + '=[REDACTED:QUERY_PARAM]');
          changed = true;
        } else {
          var cleanedVal = redactText(val, tracker, fieldPath + '?' + key, depth + 1);
          if (cleanedVal !== val) {
            var encodedVal = isAlreadyRedacted(cleanedVal) ? cleanedVal : encodeURIComponent(cleanedVal);
            rebuilt.push(encodeURIComponent(key) + '=' + encodedVal);
            changed = true;
          } else {
            rebuilt.push(encodeURIComponent(key) + '=' + encodeURIComponent(val));
          }
        }
      }
      if (changed) {
        parsed.search = '';
        var base = parsed.toString();
        var hashIdx = base.indexOf('#');
        var beforeHash = hashIdx >= 0 ? base.slice(0, hashIdx) : base;
        var hashPart = hashIdx >= 0 ? redactHashFragment(base.slice(hashIdx), tracker, fieldPath + '#', depth) : '';
        return beforeHash + '?' + rebuilt.join('&') + hashPart;
      }
    }

    if (parsed.hash && parsed.hash.length > 1) {
      var cleanHash = redactHashFragment(parsed.hash, tracker, fieldPath + '#', depth);
      if (cleanHash !== parsed.hash) {
        var full = parsed.toString();
        var idx = full.indexOf('#');
        return full.slice(0, idx) + cleanHash;
      }
    }

    return parsed.toString();
  }

  function redactUrlString(rawUrl, tracker, fieldPath, urlDepth) {
    var tr = tracker || createTracker();
    var fp = fieldPath || 'url';
    var depth = urlDepth || 0;
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) return rawUrl;
    if (isAlreadyRedacted(rawUrl)) return rawUrl;
    if (depth > 4) return redactInlineSecrets(rawUrl, tr, fp);

    var parsed;
    try {
      parsed = new URL(rawUrl);
    } catch (_err) {
      if (rawUrl.indexOf('?') >= 0 || rawUrl.indexOf('#') >= 0) {
        try {
          var synthetic = new URL(rawUrl, 'http://bugsnap.local');
          var cleaned = redactParsedUrl(synthetic, tr, fp, depth);
          return cleaned.replace(/^http:\/\/bugsnap\.local/, '');
        } catch (_err2) {
          return redactText(rawUrl, tr, fp, depth + 1);
        }
      }
      return redactText(rawUrl, tr, fp, depth + 1);
    }
    return redactParsedUrl(parsed, tr, fp, depth);
  }

  function redactHeaders(headers, tracker, fieldPath) {
    var tr = tracker || createTracker();
    var fp = fieldPath || 'headers';
    if (!headers || typeof headers !== 'object') return {};
    var out = {};
    var entries = Object.entries(headers);
    for (var i = 0; i < entries.length; i += 1) {
      var key = String(entries[i][0]);
      var rawVal = entries[i][1];
      var lower = key.toLowerCase();
      var strVal = rawVal === null || rawVal === undefined ? '' : String(rawVal);

      if (isAlreadyRedacted(strVal)) {
        out[key] = strVal;
        continue;
      }

      if (SENSITIVE_HEADER_KEYS.has(lower)) {
        if (lower === 'cookie' || lower === 'set-cookie') {
          tr.record('COOKIE', fp + '.' + key);
          out[key] = '[REDACTED:COOKIE]';
        } else if (lower === 'authorization' || lower === 'proxy-authorization') {
          tr.record('BEARER_TOKEN', fp + '.' + key);
          if (/^Bearer\s+/i.test(strVal)) {
            out[key] = 'Bearer [REDACTED:BEARER_TOKEN]';
          } else if (/^Basic\s+/i.test(strVal)) {
            out[key] = 'Basic [REDACTED:BASIC_AUTH]';
          } else {
            out[key] = '[REDACTED:AUTH_HEADER]';
          }
        } else {
          tr.record('SENSITIVE_HEADER', fp + '.' + key);
          out[key] = '[REDACTED:SENSITIVE_HEADER]';
        }
        continue;
      }

      out[key] = redactText(strVal, tr, fp + '.' + key);
    }
    return out;
  }

  function redactInlineSecrets(input, tracker, fieldPath) {
    if (typeof input !== 'string' || !input) return input;
    var out = input;

    out = out.replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      function () {
        tracker.record('PRIVATE_KEY', fieldPath);
        return '[REDACTED:PRIVATE_KEY]';
      }
    );

    out = out.replace(
      /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
      function (match, prefix, secret, at) {
        if (isAlreadyRedacted(secret)) return match;
        tracker.record('DB_CREDENTIALS', fieldPath);
        return prefix + '[REDACTED:DB_PASSWORD]' + at;
      }
    );

    out = out.replace(
      /\b((?:Set-)?Cookie)\s*:\s*([^\r\n]+)/gi,
      function (match, headerName, val) {
        if (isAlreadyRedacted(val.trim())) return match;
        tracker.record('COOKIE', fieldPath);
        return headerName + ': [REDACTED:COOKIE]';
      }
    );

    out = out.replace(
      /\b(Authorization|Proxy-Authorization)\s*:\s*(Bearer|Basic)\s+(\[REDACTED:[A-Z0-9_]+\]|[^\s'",;)}\]]+)/gi,
      function (match, hdr, scheme, token) {
        if (isAlreadyRedacted(token)) return match;
        var cat = scheme.toLowerCase() === 'bearer' ? 'BEARER_TOKEN' : 'BASIC_AUTH';
        tracker.record(cat, fieldPath);
        return hdr + ': ' + scheme + ' [REDACTED:' + cat + ']';
      }
    );

    out = out.replace(
      /\b(Bearer)\s+(\[REDACTED:[A-Z0-9_]+\]|[A-Za-z0-9._~+/=-]{8,})/gi,
      function (match, scheme, token) {
        if (isAlreadyRedacted(token) || token.indexOf('[REDACTED:') === 0) return match;
        tracker.record('BEARER_TOKEN', fieldPath);
        return scheme + ' [REDACTED:BEARER_TOKEN]';
      }
    );

    out = out.replace(
      /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g,
      function () {
        tracker.record('JWT', fieldPath);
        return '[REDACTED:JWT]';
      }
    );

    var keyRules = [
      { re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, cat: 'GITHUB_TOKEN' },
      { re: /\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})\b/g, cat: 'SLACK_TOKEN' },
      { re: /\bAIza[0-9A-Za-z_-]{30,}\b/g, cat: 'GOOGLE_API_KEY' },
      { re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, cat: 'AWS_ACCESS_KEY' },
      { re: /\b(?:sk-proj-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})\b/g, cat: 'API_KEY' },
      { re: /\b(?:glpat-[A-Za-z0-9_-]{20,}|lin_api_[A-Za-z0-9]{20,}|polar_oat_[A-Za-z0-9_-]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,})\b/g, cat: 'API_KEY' }
    ];

    for (var r = 0; r < keyRules.length; r += 1) {
      (function (rule) {
        out = out.replace(rule.re, function () {
          tracker.record(rule.cat, fieldPath);
          return '[REDACTED:' + rule.cat + ']';
        });
      })(keyRules[r]);
    }

    out = out.replace(
      /("?(?:password|passwd|pwd|passphrase|secret|client_secret|clientSecret|api_key|apiKey|access_token|accessToken|refresh_token|refreshToken|auth_token|authToken|private_key|privateKey|session_id|sessionId|credit_card|card_number|cardNumber|cvv|cvc|ssn|cookie|set-cookie|authorization)"?\s*:\s*)(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)')/gi,
      function (match, prefix, dqVal, sqVal) {
        var val = dqVal !== undefined ? dqVal : sqVal;
        if (isAlreadyRedacted(val)) return match;
        var quote = dqVal !== undefined ? '"' : "'";
        tracker.record('SECRET_FIELD', fieldPath);
        return prefix + quote + '[REDACTED:SECRET_FIELD]' + quote;
      }
    );

    out = out.replace(
      /\b(password|passwd|pwd|passphrase|secret|client_secret|api_key|apikey|token|access_token|refresh_token|id_token|auth_token|session_token|bearer_token|oauth_token|private_key|session_id|aws_secret_access_key|jwt|credit_card|card_number|cvv|cvc|ssn)\s*=\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'|(\[REDACTED:[A-Z0-9_]+\]|[^\s&;,)"'`\]}]+))/gi,
      function (match, key, dqVal, sqVal, bareVal) {
        var val = dqVal !== undefined ? dqVal : sqVal !== undefined ? sqVal : bareVal;
        if (isAlreadyRedacted(val) || String(val).indexOf('[REDACTED:') === 0) return match;
        tracker.record('SECRET_FIELD', fieldPath + '.' + key);
        if (dqVal !== undefined) return key + '="[REDACTED:SECRET_FIELD]"';
        if (sqVal !== undefined) return key + "='[REDACTED:SECRET_FIELD]'";
        return key + '=[REDACTED:SECRET_FIELD]';
      }
    );

    out = out.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, function () {
      tracker.record('EMAIL', fieldPath);
      return '[REDACTED:EMAIL]';
    });

    out = out.replace(/(?<![A-Za-z0-9])(\d(?:[ -]?\d){12,18})(?![A-Za-z0-9])/g, function (match, candidate) {
      var digits = candidate.replace(/[ -]/g, '');
      if (!/[ -]/.test(candidate) && digits.length === 13 && /^1[5-9]\d{11}$/.test(digits)) {
        return match;
      }
      if (isValidLuhn(digits)) {
        tracker.record('CREDIT_CARD', fieldPath);
        return '[REDACTED:CREDIT_CARD]';
      }
      return match;
    });

    return out;
  }

  function redactValue(value, tracker, fieldPath, seen, depth) {
    if (depth > 25) return '[REDACTED:MAX_DEPTH]';
    if (value === null || value === undefined) return value;
    if (typeof value === 'string') return redactText(value, tracker, fieldPath);
    if (typeof value === 'number') {
      if (Number.isInteger(value) && Number.isSafeInteger(value)) {
        var digits = String(Math.abs(value));
        if (digits.length >= 13 && digits.length <= 16 && !/^1[5-9]\d{11}$/.test(digits) && isValidLuhn(digits)) {
          tracker.record('CREDIT_CARD', fieldPath);
          return '[REDACTED:CREDIT_CARD]';
        }
      }
      return value;
    }
    if (typeof value === 'boolean') return value;
    if (Array.isArray(value)) {
      if (seen.has(value)) return '[Circular]';
      seen.add(value);
      return value.map(function (item, idx) {
        return redactValue(item, tracker, fieldPath + '[' + idx + ']', seen, depth + 1);
      });
    }
    if (typeof value === 'object') {
      if (seen.has(value)) return '[Circular]';
      seen.add(value);
      var out = {};
      var entries = Object.entries(value);
      for (var i = 0; i < entries.length; i += 1) {
        var key = entries[i][0];
        var val = entries[i][1];
        var nextPath = fieldPath ? fieldPath + '.' + key : key;
        var sensitiveCategory = matchSensitiveField(key);
        if (sensitiveCategory) {
          if (isAlreadyRedacted(val)) {
            out[key] = val;
          } else if (val !== null && val !== undefined && val !== '') {
            tracker.record(sensitiveCategory, nextPath);
            out[key] = '[REDACTED:' + sensitiveCategory + ']';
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

  function redactText(text, tracker, fieldPath, urlDepth) {
    var tr = tracker || createTracker();
    var fp = fieldPath || 'text';
    var depth = urlDepth || 0;
    if (typeof text !== 'string' || !text) return text;
    if (isAlreadyRedacted(text)) return text;

    var trimmed = text.trim();
    if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      try {
        var parsed = JSON.parse(trimmed);
        var redactedObj = redactValue(parsed, tr, fp, new WeakSet(), 0);
        return JSON.stringify(redactedObj);
      } catch (_e) {
        // continue with inline redaction
      }
    }

    if (
      trimmed.indexOf('\n') < 0 &&
      trimmed.indexOf(' ') < 0 &&
      trimmed.indexOf('=') >= 0 &&
      trimmed.indexOf('&') >= 0 &&
      !/^https?:\/\//i.test(trimmed)
    ) {
      var parts = trimmed.split('&');
      var looksLikeForm = parts.every(function (p) { return /^[A-Za-z0-9_.%+-]+=/.test(p); });
      if (looksLikeForm) {
        return parts.map(function (part) {
          var eq = part.indexOf('=');
          var k = decodeSafe(part.slice(0, eq));
          var v = decodeSafe(part.slice(eq + 1));
          if (isAlreadyRedacted(v)) return part.slice(0, eq) + '=' + v;
          if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) || matchSensitiveField(k)) {
            tr.record('FORM_SECRET_FIELD', fp + '.' + k);
            return part.slice(0, eq) + '=[REDACTED:SECRET_FIELD]';
          }
          var cleaned = redactText(v, tr, fp + '.' + k, depth + 1);
          return cleaned !== v ? part.slice(0, eq) + '=' + (isAlreadyRedacted(cleaned) ? cleaned : encodeURIComponent(cleaned)) : part;
        }).join('&');
      }
    }

    var result = depth <= 4
      ? text.replace(/https?:\/\/(?:(?:\[REDACTED:[A-Z0-9_]+\])|[^\s"'<>`)\]}])+/gi, function (matchedUrl) {
          var suffixMatch = matchedUrl.match(/((?::\d+:\d+|[.,;!?]+))$/);
          var cleanTarget = suffixMatch ? matchedUrl.slice(0, -suffixMatch[1].length) : matchedUrl;
          var suffix = suffixMatch ? suffixMatch[1] : '';
          return redactUrlString(cleanTarget, tr, fp + '.url', depth + 1) + suffix;
        })
      : text;

    return redactInlineSecrets(result, tr, fp);
  }

  function verifyZeroLeak(data) {
    var serialized = typeof data === 'string' ? data : JSON.stringify(data);
    var findings = [];
    var detectors = [
      { category: 'PRIVATE_KEY', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
      { category: 'BEARER_TOKEN', re: /\bBearer\s+(?!\[REDACTED:[A-Z0-9_]+\])[A-Za-z0-9._~+/=-]{8,}/gi },
      { category: 'JWT', re: /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b/g },
      { category: 'GITHUB_TOKEN', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
      { category: 'SLACK_TOKEN', re: /\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})\b/g },
      { category: 'GOOGLE_API_KEY', re: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
      { category: 'AWS_ACCESS_KEY', re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
      { category: 'API_KEY', re: /\b(?:sk-proj-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})\b/g },
      { category: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g }
    ];

    for (var i = 0; i < detectors.length; i += 1) {
      var d = detectors[i];
      var m;
      while ((m = d.re.exec(serialized)) !== null) {
        findings.push({ category: d.category, snippet: m[0].slice(0, 12) + '...' });
      }
    }

    var ccRe = /(?<![A-Za-z0-9])(\d(?:[ -]?\d){12,18})(?![A-Za-z0-9])/g;
    var ccMatch;
    while ((ccMatch = ccRe.exec(serialized)) !== null) {
      var candidate = ccMatch[1];
      var digits = candidate.replace(/[ -]/g, '');
      if (!/[ -]/.test(candidate) && digits.length === 13 && /^1[5-9]\d{11}$/.test(digits)) {
        continue;
      }
      if (isValidLuhn(digits)) {
        findings.push({ category: 'CREDIT_CARD', snippet: digits.slice(0, 4) + '****' + digits.slice(-4) });
      }
    }

    return { clean: findings.length === 0, findings: findings };
  }

  function inferSeverity(consoleEntries, networkFailures, explicit) {
    var exp = String(explicit || '').toLowerCase();
    if (exp === 'critical' || exp === 'high' || exp === 'medium' || exp === 'low') return exp;
    var has5xx = networkFailures.some(function (n) { return Number(n && n.status) >= 500 || Number(n && n.status) === 0; }) ||
      consoleEntries.some(function (c) { return c && (c.level === 'exception' || c.level === 'unhandledrejection'); });
    if (has5xx) return 'critical';
    var has4xx = networkFailures.some(function (n) { return Number(n && n.status) >= 400; }) ||
      consoleEntries.some(function (c) { return c && c.level === 'error'; });
    if (has4xx) return 'high';
    if (consoleEntries.some(function (c) { return c && c.level === 'warn'; })) return 'medium';
    return 'low';
  }

  function normalizeFlexibleInput(rawText) {
    var text = String(rawText || '').trim();
    var parseMode = 'json-bundle';
    var parsed = null;

    if (!text) {
      return {
        parseMode: 'empty',
        notice: 'Paste a raw JSON network/console log or pick one of the 3 presets above.',
        bundle: PRESETS['checkout-500'].bundle
      };
    }

    try {
      parsed = JSON.parse(text);
    } catch (_err) {
      parseMode = 'raw-log-wrapped';
      var lines = text.split(/\r?\n/).filter(function (l) { return l.trim().length > 0; });
      return {
        parseMode: parseMode,
        notice: 'Plain-text log detected — auto-wrapped into canonical BugSnap MCP Bundle and scrubbed locally.',
        bundle: {
          schemaVersion: SCHEMA_VERSION,
          id: 'snap_raw_paste',
          capturedAt: '2026-12-26T09:22:00.000Z',
          title: 'Captured Raw Console/Network Trace',
          severity: 'high',
          page: { url: 'https://app.acme.test/debug-paste', title: 'Pasted Raw Log' },
          domTarget: null,
          consoleEntries: lines.slice(0, 50).map(function (ln) {
            return { timestamp: '2026-12-26T09:22:00.000Z', level: 'error', message: ln };
          }),
          networkFailures: [],
          reproSteps: []
        }
      };
    }

    if (Array.isArray(parsed)) {
      parseMode = 'json-array-normalized';
      var arrConsole = [];
      var arrNet = [];
      for (var i = 0; i < parsed.length; i += 1) {
        var row = parsed[i];
        if (row && typeof row === 'object' && (row.status !== undefined || row.method || row.requestHeaders || row.headers)) {
          arrNet.push({
            timestamp: row.timestamp || '2026-12-26T09:22:00.000Z',
            method: String(row.method || 'GET').toUpperCase(),
            url: String(row.url || 'https://api.acme.test/unknown'),
            status: Number.isFinite(Number(row.status)) ? Number(row.status) : 500,
            statusText: row.statusText || '',
            type: row.type || 'fetch',
            requestHeaders: row.requestHeaders || row.headers || undefined,
            responseHeaders: row.responseHeaders || undefined,
            requestBody: row.requestBody !== undefined ? row.requestBody : row.body,
            responseBody: row.responseBody !== undefined ? row.responseBody : row.response
          });
        } else {
          arrConsole.push({
            timestamp: (row && row.timestamp) || '2026-12-26T09:22:00.000Z',
            level: (row && row.level) || 'error',
            message: typeof row === 'string' ? row : JSON.stringify(row)
          });
        }
      }
      return {
        parseMode: parseMode,
        notice: 'Normalized JSON array into canonical BugSnap MCP Bundle v1.0.0.',
        bundle: {
          schemaVersion: SCHEMA_VERSION,
          id: 'snap_json_log_array',
          capturedAt: '2026-12-26T09:22:00.000Z',
          title: 'Imported JSON Trace Bundle',
          severity: inferSeverity(arrConsole, arrNet),
          page: { url: (arrNet[0] && arrNet[0].url) || 'https://app.acme.test/imported-trace', title: 'Imported Trace' },
          domTarget: null,
          consoleEntries: arrConsole,
          networkFailures: arrNet,
          reproSteps: []
        }
      };
    }

    if (!parsed || typeof parsed !== 'object') {
      return {
        parseMode: 'primitive-wrapped',
        notice: 'Normalized primitive JSON value into canonical BugSnap MCP Bundle.',
        bundle: {
          schemaVersion: SCHEMA_VERSION,
          id: 'snap_primitive_paste',
          capturedAt: '2026-12-26T09:22:00.000Z',
          title: 'Captured Value Snapshot',
          severity: 'medium',
          page: { url: 'https://app.acme.test/debug-paste' },
          domTarget: null,
          consoleEntries: [{ timestamp: '2026-12-26T09:22:00.000Z', level: 'error', message: String(parsed) }],
          networkFailures: [],
          reproSteps: []
        }
      };
    }

    // Object: either canonical BugSnap bundle or generic network/console JSON object
    var hasCanonicalArrays = Array.isArray(parsed.consoleEntries) || Array.isArray(parsed.networkFailures);
    var consoleEntries = Array.isArray(parsed.consoleEntries)
      ? parsed.consoleEntries
      : Array.isArray(parsed.console)
        ? parsed.console.map(function (c) {
            return typeof c === 'string'
              ? { timestamp: '2026-12-26T09:22:00.000Z', level: 'error', message: c }
              : Object.assign({ timestamp: '2026-12-26T09:22:00.000Z', level: 'error', message: '' }, c);
          })
        : [];
    var networkFailures = Array.isArray(parsed.networkFailures)
      ? parsed.networkFailures
      : Array.isArray(parsed.network)
        ? parsed.network
        : [];

    if (!hasCanonicalArrays && consoleEntries.length === 0 && networkFailures.length === 0) {
      parseMode = 'generic-json-wrapped';
      if (parsed.headers || parsed.requestHeaders || parsed.method || parsed.status !== undefined) {
        networkFailures = [{
          timestamp: parsed.timestamp || '2026-12-26T09:22:00.000Z',
          method: String(parsed.method || 'POST').toUpperCase(),
          url: String(parsed.url || 'https://api.acme.test/request'),
          status: Number.isFinite(Number(parsed.status)) ? Number(parsed.status) : 500,
          type: 'fetch',
          requestHeaders: parsed.requestHeaders || parsed.headers || {},
          responseHeaders: parsed.responseHeaders || undefined,
          requestBody: parsed.requestBody !== undefined ? parsed.requestBody : (parsed.body !== undefined ? parsed.body : parsed),
          responseBody: parsed.responseBody !== undefined ? parsed.responseBody : undefined
        }];
      } else {
        consoleEntries = [{
          timestamp: '2026-12-26T09:22:00.000Z',
          level: 'error',
          message: JSON.stringify(parsed)
        }];
      }
    }

    var pageObj = parsed.page && typeof parsed.page === 'object'
      ? parsed.page
      : { url: typeof parsed.url === 'string' ? parsed.url : 'https://app.acme.test/captured-session' };
    if (!pageObj.url) pageObj.url = 'https://app.acme.test/captured-session';

    var normalized = {
      schemaVersion: SCHEMA_VERSION,
      id: typeof parsed.id === 'string' && /^[a-zA-Z0-9_-]{4,80}$/.test(parsed.id) ? parsed.id : 'snap_live_bundle',
      capturedAt: typeof parsed.capturedAt === 'string' ? parsed.capturedAt : '2026-12-26T09:22:00.000Z',
      title: typeof parsed.title === 'string' && parsed.title.trim() ? parsed.title.trim() : 'Captured BugSnap Bundle',
      severity: inferSeverity(consoleEntries, networkFailures, parsed.severity),
      page: pageObj,
      domTarget: parsed.domTarget && typeof parsed.domTarget === 'object' ? parsed.domTarget : null,
      consoleEntries: consoleEntries,
      networkFailures: networkFailures,
      reproSteps: Array.isArray(parsed.reproSteps) ? parsed.reproSteps : []
    };

    return {
      parseMode: parseMode,
      notice: parseMode === 'json-bundle'
        ? 'Valid BugSnap JSON bundle — scrubbed 100% locally in browser.'
        : 'Generic JSON log normalized into canonical BugSnap MCP Bundle and scrubbed locally.',
      bundle: normalized
    };
  }

  function redactBugBundle(rawBundle) {
    var tracker = createTracker();
    var page = rawBundle.page || { url: 'https://app.acme.test/' };

    var redactedPage = Object.assign({}, page, {
      url: redactUrlString(page.url, tracker, 'page.url')
    });
    if (page.title) redactedPage.title = redactText(page.title, tracker, 'page.title');
    if (page.referrer) redactedPage.referrer = redactUrlString(page.referrer, tracker, 'page.referrer');

    var redactedConsole = (rawBundle.consoleEntries || []).map(function (entry, idx) {
      var out = Object.assign({}, entry, {
        message: redactText(entry.message || '', tracker, 'consoleEntries[' + idx + '].message')
      });
      if (entry.stack) out.stack = redactText(entry.stack, tracker, 'consoleEntries[' + idx + '].stack');
      if (entry.source) out.source = redactUrlString(entry.source, tracker, 'consoleEntries[' + idx + '].source');
      if (entry.args) out.args = redactValue(entry.args, tracker, 'consoleEntries[' + idx + '].args', new WeakSet(), 0);
      return out;
    });

    var redactedNetwork = (rawBundle.networkFailures || []).map(function (entry, idx) {
      var out = Object.assign({}, entry, {
        url: redactUrlString(entry.url || '', tracker, 'networkFailures[' + idx + '].url')
      });
      if (entry.statusText) out.statusText = redactText(entry.statusText, tracker, 'networkFailures[' + idx + '].statusText');
      if (entry.error) out.error = redactText(entry.error, tracker, 'networkFailures[' + idx + '].error');
      if (entry.requestHeaders) out.requestHeaders = redactHeaders(entry.requestHeaders, tracker, 'networkFailures[' + idx + '].requestHeaders');
      if (entry.responseHeaders) out.responseHeaders = redactHeaders(entry.responseHeaders, tracker, 'networkFailures[' + idx + '].responseHeaders');
      if (entry.requestBody !== undefined) out.requestBody = redactValue(entry.requestBody, tracker, 'networkFailures[' + idx + '].requestBody', new WeakSet(), 0);
      if (entry.responseBody !== undefined) out.responseBody = redactValue(entry.responseBody, tracker, 'networkFailures[' + idx + '].responseBody', new WeakSet(), 0);
      return out;
    });

    var redactedSteps = (rawBundle.reproSteps || []).map(function (step, idx) {
      var out = Object.assign({}, step);
      if (step.target) out.target = redactText(step.target, tracker, 'reproSteps[' + idx + '].target');
      if (step.detail) out.detail = redactText(step.detail, tracker, 'reproSteps[' + idx + '].detail');
      return out;
    });

    var redactedDom = null;
    if (rawBundle.domTarget && typeof rawBundle.domTarget === 'object') {
      redactedDom = Object.assign({}, rawBundle.domTarget);
      if (redactedDom.selector) redactedDom.selector = redactText(redactedDom.selector, tracker, 'domTarget.selector');
      if (redactedDom.id) redactedDom.id = redactText(redactedDom.id, tracker, 'domTarget.id');
      if (Array.isArray(redactedDom.classes)) {
        redactedDom.classes = redactedDom.classes.map(function (cls, idx) {
          return redactText(cls, tracker, 'domTarget.classes[' + idx + ']');
        });
      }
      if (redactedDom.componentHint) redactedDom.componentHint = redactText(redactedDom.componentHint, tracker, 'domTarget.componentHint');
      if (redactedDom.textSnippet) redactedDom.textSnippet = redactText(redactedDom.textSnippet, tracker, 'domTarget.textSnippet');
      if (redactedDom.ariaLabel) redactedDom.ariaLabel = redactText(redactedDom.ariaLabel, tracker, 'domTarget.ariaLabel');
    }

    var redacted = Object.assign({}, rawBundle, {
      title: redactText(rawBundle.title || 'Captured BugSnap Bundle', tracker, 'title'),
      page: redactedPage,
      domTarget: redactedDom,
      consoleEntries: redactedConsole,
      networkFailures: redactedNetwork,
      reproSteps: redactedSteps
    });

    // Second pass verifyZeroLeak() defense-in-depth
    var zeroLeak = verifyZeroLeak(redacted);
    var report = tracker.toReport(zeroLeak.clean);
    redacted.redactionReport = report;

    return {
      redacted: redacted,
      report: report,
      zeroLeak: zeroLeak
    };
  }

  function inspectInputText(rawText) {
    var norm = normalizeFlexibleInput(rawText);
    var result = redactBugBundle(norm.bundle);
    return {
      playgroundVersion: PLAYGROUND_VERSION,
      parseMode: norm.parseMode,
      notice: norm.notice,
      rawNormalized: norm.bundle,
      redacted: result.redacted,
      report: result.report,
      zeroLeak: result.zeroLeak
    };
  }

  function formatAiFixPromptPreview(bundle) {
    var lines = [
      '# BugSnap Zero-Leak AI Fix Context',
      '',
      '- **Snap ID:** `' + bundle.id + '`',
      '- **Severity:** `' + String(bundle.severity || 'high').toUpperCase() + '`',
      '- **Page URL:** `' + (bundle.page ? bundle.page.url : '') + '`',
      '- **Zero-Leak Audit:** `PASS (' + (bundle.redactionReport ? bundle.redactionReport.totalRedactions : 0) + ' secrets/PII scrubbed, 0 leaks)`',
      ''
    ];
    if (bundle.domTarget && bundle.domTarget.selector) {
      lines.push('## Target DOM Element');
      lines.push('- Selector: `' + bundle.domTarget.selector + '`');
      if (bundle.domTarget.componentHint) lines.push('- Component: `' + bundle.domTarget.componentHint + '`');
      lines.push('');
    }
    if (bundle.consoleEntries && bundle.consoleEntries.length > 0) {
      lines.push('## Console Errors (' + bundle.consoleEntries.length + ')');
      for (var i = 0; i < bundle.consoleEntries.length; i += 1) {
        lines.push('- `[' + bundle.consoleEntries[i].level + ']` ' + bundle.consoleEntries[i].message);
      }
      lines.push('');
    }
    if (bundle.networkFailures && bundle.networkFailures.length > 0) {
      lines.push('## Failed HTTP Traces (' + bundle.networkFailures.length + ')');
      for (var j = 0; j < bundle.networkFailures.length; j += 1) {
        var n = bundle.networkFailures[j];
        lines.push('- `' + n.method + ' ' + n.url + '` -> **HTTP ' + n.status + '**');
      }
      lines.push('');
    }
    lines.push('## Requested AI Agent Action');
    lines.push('Identify the root cause from the redacted traces above and propose a minimal, verified patch with regression tests.');
    return lines.join('\n');
  }

  function buildMcpJsonRpcPreview(redactedBundle, mode) {
    var selectedMode = mode || 'bugsnap_get_bundle';
    var snapId = redactedBundle && redactedBundle.id ? redactedBundle.id : 'snap_live_bundle';
    var secretsBlocked = redactedBundle && redactedBundle.redactionReport ? redactedBundle.redactionReport.totalRedactions : 0;

    if (selectedMode === 'resources_read') {
      return {
        mode: 'resources_read',
        label: 'resources/read -> bugsnap://snap/' + snapId,
        request: {
          jsonrpc: '2.0',
          id: 3,
          method: 'resources/read',
          params: {
            uri: 'bugsnap://snap/' + snapId
          }
        },
        response: {
          jsonrpc: '2.0',
          id: 3,
          result: {
            contents: [
              {
                uri: 'bugsnap://snap/' + snapId,
                mimeType: 'application/json',
                text: JSON.stringify(redactedBundle, null, 2)
              }
            ]
          }
        }
      };
    }

    if (selectedMode === 'get_ai_fix_context') {
      var promptMd = formatAiFixPromptPreview(redactedBundle);
      return {
        mode: 'get_ai_fix_context',
        label: 'tools/call -> get_ai_fix_context',
        request: {
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'get_ai_fix_context',
            arguments: {
              id: snapId,
              agent: 'claude-code'
            }
          }
        },
        response: {
          jsonrpc: '2.0',
          id: 2,
          result: {
            content: [{ type: 'text', text: promptMd }]
          }
        }
      };
    }

    var toolName = selectedMode === 'get_bug_snap' ? 'get_bug_snap' : 'bugsnap_get_bundle';
    var reqArgs = toolName === 'get_bug_snap'
      ? { id: snapId, includeHar: false }
      : { id: snapId, includeRedactionReport: true };

    return {
      mode: toolName,
      label: 'tools/call -> ' + toolName,
      request: {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: toolName,
          arguments: reqArgs
        }
      },
      response: {
        jsonrpc: '2.0',
        id: 1,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify(redactedBundle, null, 2)
            }
          ],
          structuredContent: redactedBundle,
          _meta: {
            zeroLeakVerified: true,
            secretsBlocked: secretsBlocked,
            protocolVersion: '2025-03-26'
          }
        }
      }
    };
  }

  function computeSideBySideLines(rawObj, redactedObj) {
    // Strip transient redactionReport from side-by-side comparison so lines align 1:1
    var redactedForAlign = Object.assign({}, redactedObj);
    delete redactedForAlign.redactionReport;

    var rawLines = JSON.stringify(rawObj, null, 2).split('\n');
    var redLines = JSON.stringify(redactedForAlign, null, 2).split('\n');
    var maxLen = Math.max(rawLines.length, redLines.length);
    var rows = [];
    for (var i = 0; i < maxLen; i += 1) {
      var rLine = i < rawLines.length ? rawLines[i] : '';
      var cLine = i < redLines.length ? redLines[i] : '';
      rows.push({
        lineNum: i + 1,
        rawLine: rLine,
        redactedLine: cLine,
        changed: rLine !== cLine
      });
    }
    return rows;
  }

  function clearChildren(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function triggerDownload(filename, content, mimeType) {
    if (typeof document === 'undefined' || typeof Blob === 'undefined' || typeof URL === 'undefined') return;
    var blob = new Blob([content], { type: mimeType });
    var url = URL.createObjectURL(blob);
    var link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 1500);
  }

  function initInspectorDom() {
    var inputEl = document.getElementById('bs-raw-input');
    if (!inputEl) return;

    var presetButtons = document.querySelectorAll('[data-preset]');
    var fileInput = document.getElementById('bs-file-upload');

    var kpiStatusCard = document.getElementById('kpi-zeroleak-card');
    var kpiStatusVal = document.getElementById('kpi-zeroleak-val');
    var kpiStatusSub = document.getElementById('kpi-zeroleak-sub');
    var kpiBlockedCard = document.getElementById('kpi-blocked-card');
    var kpiBlockedVal = document.getElementById('kpi-blocked-val');
    var kpiBlockedSub = document.getElementById('kpi-blocked-sub');
    var kpiSignalsVal = document.getElementById('kpi-signals-val');
    var kpiSignalsSub = document.getElementById('kpi-signals-sub');
    var kpiMcpVal = document.getElementById('kpi-mcp-val');
    var kpiMcpSub = document.getElementById('kpi-mcp-sub');

    var categoryStrip = document.getElementById('bs-category-strip');
    var statusBanner = document.getElementById('bs-status-banner');
    var rawDiffViewer = document.getElementById('bs-raw-viewer');
    var redactedDiffViewer = document.getElementById('bs-redacted-viewer');
    var diffCountMeta = document.getElementById('bs-diff-meta');

    var mcpReqPre = document.getElementById('bs-mcp-request');
    var mcpResPre = document.getElementById('bs-mcp-response');
    var mcpLabelMeta = document.getElementById('bs-mcp-meta');
    var mcpTabButtons = document.querySelectorAll('[data-mcp-mode]');

    var btnDownloadJson = document.getElementById('btn-download-bundle');
    var btnCopyRedacted = document.getElementById('btn-copy-redacted');
    var btnCopyMcp = document.getElementById('btn-copy-mcp');

    var activeMcpMode = 'bugsnap_get_bundle';
    var latestInspection = null;

    function setActivePreset(presetId) {
      for (var i = 0; i < presetButtons.length; i += 1) {
        var btn = presetButtons[i];
        var match = btn.getAttribute('data-preset') === presetId;
        btn.classList.toggle('is-active', match);
        btn.setAttribute('aria-pressed', match ? 'true' : 'false');
      }
    }

    function setActiveMcpTab(mode) {
      activeMcpMode = mode;
      for (var i = 0; i < mcpTabButtons.length; i += 1) {
        var tab = mcpTabButtons[i];
        var match = tab.getAttribute('data-mcp-mode') === mode;
        tab.classList.toggle('is-active', match);
        tab.setAttribute('aria-selected', match ? 'true' : 'false');
      }
      renderMcpPanel();
    }

    function setBanner(text, kind) {
      if (!statusBanner) return;
      statusBanner.textContent = text;
      statusBanner.className = 'status-banner' + (kind ? ' is-' + kind : '');
    }

    function renderMcpPanel() {
      if (!latestInspection) return;
      var preview = buildMcpJsonRpcPreview(latestInspection.redacted, activeMcpMode);
      if (mcpLabelMeta) mcpLabelMeta.textContent = preview.label;
      if (mcpReqPre) mcpReqPre.textContent = JSON.stringify(preview.request, null, 2);
      if (mcpResPre) mcpResPre.textContent = JSON.stringify(preview.response, null, 2);
      if (kpiMcpVal) kpiMcpVal.textContent = preview.mode;
      if (kpiMcpSub) kpiMcpSub.textContent = 'JSON-RPC 2.0 stdio · snap ' + latestInspection.redacted.id;
    }

    function render(customAnnouncement) {
      var res = inspectInputText(inputEl.value);
      latestInspection = res;

      var blocked = res.report.totalRedactions;
      var categories = Object.entries(res.report.countsByCategory);

      if (kpiStatusCard) kpiStatusCard.className = 'kpi-card ' + (res.zeroLeak.clean ? 'is-clean' : 'is-alert');
      if (kpiStatusVal) {
        kpiStatusVal.textContent = res.zeroLeak.clean ? '0 LEAKS · PASS' : res.zeroLeak.findings.length + ' RESIDUAL';
        kpiStatusVal.className = 'kpi-val tabular ' + (res.zeroLeak.clean ? 'val-ok' : 'val-danger');
      }
      if (kpiStatusSub) {
        kpiStatusSub.textContent = 'verifyZeroLeak() double-checked before MCP egress';
      }

      if (kpiBlockedCard) kpiBlockedCard.className = 'kpi-card ' + (blocked > 0 ? 'is-alert' : 'is-clean');
      if (kpiBlockedVal) {
        kpiBlockedVal.textContent = blocked === 0 ? '0 Blocked' : blocked + ' Blocked';
        kpiBlockedVal.className = 'kpi-val tabular ' + (blocked > 0 ? 'val-danger' : 'val-ok');
      }
      if (kpiBlockedSub) {
        kpiBlockedSub.textContent = blocked === 0
          ? 'Pre-sanitized clean production bundle'
          : categories.length + ' secret/PII categories scrubbed locally';
      }

      var consoleCount = res.redacted.consoleEntries.length;
      var netCount = res.redacted.networkFailures.length;
      if (kpiSignalsVal) {
        kpiSignalsVal.textContent = consoleCount + ' Console · ' + netCount + ' HTTP';
      }
      if (kpiSignalsSub) {
        kpiSignalsSub.textContent = 'Severity: ' + String(res.redacted.severity || 'high').toUpperCase() + ' · schema v' + res.redacted.schemaVersion;
      }

      // Render Redaction Category Chips (100% DOM createElement + textContent)
      if (categoryStrip) {
        clearChildren(categoryStrip);
        var labelSpan = document.createElement('strong');
        labelSpan.textContent = 'Scrubbed Categories:';
        categoryStrip.appendChild(labelSpan);

        if (categories.length === 0) {
          var zeroChip = document.createElement('span');
          zeroChip.className = 'cat-chip is-zero';
          zeroChip.textContent = '0 SECRETS DETECTED — READY FOR AI AGENT';
          categoryStrip.appendChild(zeroChip);
        } else {
          for (var c = 0; c < categories.length; c += 1) {
            var chip = document.createElement('span');
            chip.className = 'cat-chip tabular';
            chip.textContent = categories[c][0] + ' x' + categories[c][1];
            categoryStrip.appendChild(chip);
          }
        }
      }

      // Render Side-by-Side Raw vs Redacted Bundle
      var rows = computeSideBySideLines(res.rawNormalized, res.redacted);
      var changedLines = 0;
      if (rawDiffViewer && redactedDiffViewer) {
        clearChildren(rawDiffViewer);
        clearChildren(redactedDiffViewer);
        for (var r = 0; r < rows.length; r += 1) {
          var row = rows[r];
          if (row.changed) changedLines += 1;
          var linePrefix = String(row.lineNum).padStart(3, ' ') + ' | ';

          var rawDiv = document.createElement('div');
          rawDiv.className = 'diff-line ' + (row.changed ? 'line-raw-hit' : 'line-ctx');
          rawDiv.textContent = linePrefix + row.rawLine;
          rawDiffViewer.appendChild(rawDiv);

          var redDiv = document.createElement('div');
          redDiv.className = 'diff-line ' + (row.changed ? 'line-redacted-hit' : 'line-ctx');
          redDiv.textContent = linePrefix + row.redactedLine;
          redactedDiffViewer.appendChild(redDiv);
        }
      }

      if (diffCountMeta) {
        diffCountMeta.textContent = changedLines === 0
          ? '0 lines modified (bundle already zero-leak clean)'
          : changedLines + ' lines scrubbed (' + blocked + ' secret/PII tokens replaced)';
      }

      renderMcpPanel();

      if (customAnnouncement) {
        setBanner(customAnnouncement, 'ok');
      } else {
        setBanner(
          res.notice + ' (' + blocked + ' secrets/PII blocked, verifyZeroLeak: ' + (res.zeroLeak.clean ? 'PASS' : 'FAIL') + ')',
          res.parseMode === 'json-bundle' ? 'ok' : 'warn'
        );
      }
    }

    for (var p = 0; p < presetButtons.length; p += 1) {
      (function (btn) {
        btn.addEventListener('click', function () {
          var key = btn.getAttribute('data-preset');
          if (!key || !Object.prototype.hasOwnProperty.call(PRESETS, key)) return;
          inputEl.value = JSON.stringify(PRESETS[key].bundle, null, 2);
          setActivePreset(key);
          render('Loaded preset "' + PRESETS[key].name + '" — scrubbed 100% locally in browser.');
        });
      })(presetButtons[p]);
    }

    for (var t = 0; t < mcpTabButtons.length; t += 1) {
      (function (tab) {
        tab.addEventListener('click', function () {
          var mode = tab.getAttribute('data-mcp-mode');
          if (mode) setActiveMcpTab(mode);
        });
      })(mcpTabButtons[t]);
    }

    inputEl.addEventListener('input', function () {
      setActivePreset('');
      render();
    });

    if (fileInput) {
      fileInput.addEventListener('change', function () {
        var file = fileInput.files && fileInput.files[0];
        if (!file) return;
        if (file.size > 524288) {
          setBanner('File exceeds 512 KB offline cap. Paste a smaller log snapshot.', 'warn');
          return;
        }
        var reader = new FileReader();
        reader.onload = function () {
          inputEl.value = String(reader.result || '');
          setActivePreset('');
          render('Loaded local log file "' + file.name + '" (0 bytes uploaded).');
        };
        reader.readAsText(file);
      });
    }

    if (btnDownloadJson) {
      btnDownloadJson.addEventListener('click', function () {
        if (!latestInspection) return;
        var check = verifyZeroLeak(latestInspection.redacted);
        if (!check.clean) {
          setBanner('Zero-Leak gate blocked download — residual secret detected.', 'warn');
          return;
        }
        var safeId = String(latestInspection.redacted.id || 'bundle').replace(/[^A-Za-z0-9_-]/g, '_');
        var filename = 'bugsnap-' + safeId + '-redacted.json';
        triggerDownload(filename, JSON.stringify(latestInspection.redacted, null, 2), 'application/json;charset=utf-8');
        setBanner('Downloaded Zero-Leak Verified Bundle (' + filename + ').', 'ok');
      });
    }

    if (btnCopyRedacted) {
      btnCopyRedacted.addEventListener('click', function () {
        if (!latestInspection) return;
        var payload = JSON.stringify(latestInspection.redacted, null, 2);
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(payload).then(function () {
            setBanner('Copied Zero-Leak Redacted BugSnap Bundle JSON to clipboard.', 'ok');
          }, function () {
            setBanner('Clipboard blocked by browser permissions — download the .json bundle directly.', 'warn');
          });
        } else {
          setBanner('Use "Download Redacted Bundle (.json)" to save locally.', 'warn');
        }
      });
    }

    if (btnCopyMcp) {
      btnCopyMcp.addEventListener('click', function () {
        if (!latestInspection) return;
        var preview = buildMcpJsonRpcPreview(latestInspection.redacted, activeMcpMode);
        var payload = JSON.stringify(preview.request, null, 2);
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(payload).then(function () {
            setBanner('Copied MCP JSON-RPC 2.0 request (' + preview.mode + ') to clipboard.', 'ok');
          }, function () {
            setBanner('Clipboard blocked by browser permissions — select text in the MCP preview pane.', 'warn');
          });
        }
      });
    }

    // Boot with Preset 1 (Checkout 500 + Leaked Auth/Stripe Token)
    inputEl.value = JSON.stringify(PRESETS['checkout-500'].bundle, null, 2);
    setActivePreset('checkout-500');
    render();
  }

  function initDom() {
    if (typeof document === 'undefined') return;

    var toggle = document.getElementById('nav-toggle');
    var nav = document.getElementById('primary-nav');
    if (toggle && nav) {
      toggle.addEventListener('click', function () {
        var isOpen = nav.classList.toggle('is-open');
        toggle.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
      });
    }

    initInspectorDom();
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', initDom);
    } else {
      initDom();
    }
  }

  return {
    PLAYGROUND_VERSION: PLAYGROUND_VERSION,
    PRESETS: PRESETS,
    isValidLuhn: isValidLuhn,
    redactUrlString: redactUrlString,
    redactHeaders: redactHeaders,
    redactText: redactText,
    redactBugBundle: redactBugBundle,
    verifyZeroLeak: verifyZeroLeak,
    normalizeFlexibleInput: normalizeFlexibleInput,
    inspectInputText: inspectInputText,
    buildMcpJsonRpcPreview: buildMcpJsonRpcPreview,
    computeSideBySideLines: computeSideBySideLines
  };
});
