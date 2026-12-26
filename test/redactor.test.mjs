import assert from 'node:assert/strict';
import test from 'node:test';
import {
  isValidLuhn,
  redactBugBundle,
  redactHeaders,
  redactObject,
  redactText,
  redactUrlString,
  verifyZeroLeak
} from '../core/redactor.mjs';
import { BugSnapStore } from '../mcp-server/store.mjs';

const FAKE_JWT = [
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  'eyJzdWIiOiJ1c2VyXzQyIiwiZW1haWwiOiJ0ZXN0QGV4YW1wbGUuY29tIn0',
  'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
].join('.');
const FAKE_OPENAI_KEY = ['sk', 'proj', 'TestSecretKey9876543210abcdefABCDEF'].join('-');
const FAKE_STRIPE_KEY = ['sk', 'live', '51TestStripeSecretKey0987654321xyz'].join('_');
const FAKE_GH_TOKEN = ['ghp', '1234567890abcdefghijklmnopQRSTUV1234'].join('_');
const FAKE_SLACK_TOKEN = ['xoxb', '123456789012', '1234567890123', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('-');
const FAKE_GOOGLE_KEY = ['AIza', 'SyD-TestFakeGoogleApiKey1234567890abcd'].join('');
const FAKE_AWS_KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const FAKE_BEARER = 'live_bearer_token_998877665544332211';
const FAKE_COOKIE = 'session_id=abc987xyz; csrftoken=csrf_secret_555';
const FAKE_EMAIL = 'victim.user+qa@acme-corp.io';
const FAKE_PASS = 'Super$ecretPass2026!';
const FAKE_VISA_DASHED = '4532-0151-1283-0366'; // valid Luhn
const FAKE_MC_RAW = '5425233430109903'; // valid Luhn
const FAKE_AMEX_SPACED = '3782 822463 10005'; // valid Luhn

const ALL_RAW_SECRETS = [
  FAKE_JWT,
  FAKE_OPENAI_KEY,
  FAKE_STRIPE_KEY,
  FAKE_GH_TOKEN,
  FAKE_SLACK_TOKEN,
  FAKE_GOOGLE_KEY,
  FAKE_AWS_KEY,
  FAKE_BEARER,
  'abc987xyz',
  'csrf_secret_555',
  FAKE_EMAIL,
  FAKE_PASS,
  FAKE_VISA_DASHED,
  FAKE_MC_RAW,
  FAKE_AMEX_SPACED,
  'dbPassWord999!'
];

test('Luhn credit card validator distinguishes real cards from non-Luhn IDs & trivial digits', () => {
  assert.equal(isValidLuhn(FAKE_VISA_DASHED), true);
  assert.equal(isValidLuhn(FAKE_MC_RAW), true);
  assert.equal(isValidLuhn(FAKE_AMEX_SPACED), true);
  assert.equal(isValidLuhn('4532-0151-1283-0367'), false); // bad check digit
  assert.equal(isValidLuhn('0000000000000000'), false); // all same digit rejected
  assert.equal(isValidLuhn('12345'), false); // too short
});

test('redactHeaders scrubs Authorization, Cookie, Set-Cookie, X-API-Key, and inline tokens', () => {
  const out = redactHeaders({
    Authorization: `Bearer ${FAKE_BEARER}`,
    'Proxy-Authorization': 'Basic dXNlcjpwYXNzMTIz',
    Cookie: FAKE_COOKIE,
    'Set-Cookie': 'sid=raw_set_cookie_val; HttpOnly; Secure',
    'X-API-Key': FAKE_OPENAI_KEY,
    'X-Custom-Debug': `user=${FAKE_EMAIL} jwt=${FAKE_JWT}`,
    'Content-Type': 'application/json'
  });

  assert.equal(out.Authorization, 'Bearer [REDACTED:BEARER_TOKEN]');
  assert.equal(out['Proxy-Authorization'], 'Basic [REDACTED:BASIC_AUTH]');
  assert.equal(out.Cookie, '[REDACTED:COOKIE]');
  assert.equal(out['Set-Cookie'], '[REDACTED:COOKIE]');
  assert.equal(out['X-API-Key'], '[REDACTED:SENSITIVE_HEADER]');
  assert.equal(out['Content-Type'], 'application/json');

  const serialized = JSON.stringify(out);
  for (const s of [FAKE_BEARER, 'dXNlcjpwYXNzMTIz', 'abc987xyz', 'raw_set_cookie_val', FAKE_OPENAI_KEY, FAKE_EMAIL, FAKE_JWT]) {
    assert.equal(serialized.includes(s), false, `Header leak detected: ${s}`);
  }
});

test('redactUrlString strips URL credentials, sensitive query params, fragments, and inline secrets', () => {
  const dirtyUrl = `https://admin:${FAKE_PASS}@api.acme.test/v1/charge?token=${FAKE_JWT}&api_key=${FAKE_GOOGLE_KEY}&email=${encodeURIComponent(FAKE_EMAIL)}&password=${encodeURIComponent(FAKE_PASS)}&page=2&note=${FAKE_GH_TOKEN}#access_token=${FAKE_BEARER}&tab=billing`;
  const clean = redactUrlString(dirtyUrl);

  assert.match(clean, /page=2/);
  assert.match(clean, /tab=billing/);
  for (const secret of [FAKE_PASS, FAKE_JWT, FAKE_GOOGLE_KEY, FAKE_EMAIL, FAKE_GH_TOKEN, FAKE_BEARER]) {
    assert.equal(clean.includes(secret), false, `URL leaked secret: ${secret}`);
  }
  assert.equal(verifyZeroLeak(clean).clean, true);
});

test('redactText preserves safe timestamps & non-Luhn order IDs while scrubbing all secret patterns', () => {
  const safeEpoch = '1766712000000';
  const nonLuhnOrderId = '9876543210123451'; // Luhn-invalid
  assert.equal(isValidLuhn(nonLuhnOrderId), false);

  const line = `ts=${safeEpoch} order=${nonLuhnOrderId} card=${FAKE_VISA_DASHED} amex=${FAKE_AMEX_SPACED} db=postgres://root:dbPassWord999!@db.internal:5432/prod aws=${FAKE_AWS_KEY} slack=${FAKE_SLACK_TOKEN}`;
  const clean = redactText(line);

  assert.equal(clean.includes(safeEpoch), true, 'Epoch ms timestamp should be preserved');
  assert.equal(clean.includes(nonLuhnOrderId), true, 'Non-Luhn numeric ID should be preserved');
  for (const secret of [FAKE_VISA_DASHED, FAKE_AMEX_SPACED, 'dbPassWord999!', FAKE_AWS_KEY, FAKE_SLACK_TOKEN]) {
    assert.equal(clean.includes(secret), false, `Inline text leaked: ${secret}`);
  }
  assert.equal(verifyZeroLeak(clean).clean, true);
});

test('redactBugBundle achieves 100% Zero-Leak across headers, URLs, nested JSON, stringified JSON, form bodies & console logs', () => {
  const dirtyBundle = {
    id: 'snap_test_zero_leak_01',
    title: `Checkout failed for ${FAKE_EMAIL} with ${FAKE_OPENAI_KEY}`,
    notes: `Repro with Authorization: Bearer ${FAKE_BEARER} and Cookie: ${FAKE_COOKIE}`,
    page: {
      url: `https://app.acme.test/checkout?email=${FAKE_EMAIL}&api_key=${FAKE_GOOGLE_KEY}&password=${FAKE_PASS}`,
      title: 'Acme Checkout',
      viewport: { width: 1440, height: 900 },
      userAgent: 'Mozilla/5.0 Chrome/135.0'
    },
    domTarget: {
      selector: 'button#pay-now',
      tagName: 'BUTTON',
      textSnippet: `Pay with ${FAKE_VISA_DASHED} (${FAKE_EMAIL})`
    },
    consoleEntries: [
      {
        timestamp: '2026-12-26T01:00:00.000Z',
        level: 'error',
        message: `AuthError: Bearer ${FAKE_BEARER} jwt=${FAKE_JWT} ghp=${FAKE_GH_TOKEN} stripe=${FAKE_STRIPE_KEY} aws=${FAKE_AWS_KEY} slack=${FAKE_SLACK_TOKEN}`,
        stack: `Error: failed at postgres://app:dbPassWord999!@pg.internal/app\n  at login (https://app.acme.test/app.js?token=${FAKE_JWT}:12:4)`
      },
      {
        timestamp: '2026-12-26T01:00:01.000Z',
        level: 'warn',
        message: `Truncated payload: {"user":{"email":"${FAKE_EMAIL}","password":"${FAKE_PASS}","card":"${FAKE_MC_RAW}"`
      }
    ],
    networkFailures: [
      {
        timestamp: '2026-12-26T01:00:02.000Z',
        method: 'POST',
        url: `https://api.acme.test/v2/payments?secret=${FAKE_OPENAI_KEY}&email=${FAKE_EMAIL}`,
        status: 500,
        statusText: 'Internal Server Error',
        durationMs: 312,
        requestHeaders: {
          Authorization: `Bearer ${FAKE_BEARER}`,
          Cookie: FAKE_COOKIE,
          'Content-Type': 'application/json'
        },
        responseHeaders: {
          'Set-Cookie': `session=${FAKE_COOKIE}; HttpOnly`,
          'X-Request-Id': 'req_safe_123'
        },
        // Stringified nested JSON body (real browser fetch format!)
        requestBody: JSON.stringify({
          customer: {
            email: FAKE_EMAIL,
            credentials: {
              password: FAKE_PASS,
              accessToken: FAKE_JWT
            },
            payment: {
              cardNumber: FAKE_VISA_DASHED,
              backupCard: FAKE_MC_RAW,
              note: `Amex ${FAKE_AMEX_SPACED}`
            }
          },
          amountCents: 1900,
          currency: 'USD'
        }),
        responseBody: {
          error: 'Payment gateway rejected',
          debug: {
            ghToken: FAKE_GH_TOKEN,
            googleKey: FAKE_GOOGLE_KEY,
            awsKey: FAKE_AWS_KEY,
            slack: FAKE_SLACK_TOKEN
          }
        }
      },
      {
        timestamp: '2026-12-26T01:00:03.000Z',
        method: 'POST',
        url: 'https://api.acme.test/v2/form-login',
        status: 401,
        requestBody: `username=alice&email=${encodeURIComponent(FAKE_EMAIL)}&password=${encodeURIComponent(FAKE_PASS)}&remember=1`
      }
    ],
    reproSteps: [
      { timestamp: '2026-12-26T01:00:00.000Z', action: 'click', target: 'button#pay-now', detail: `Email ${FAKE_EMAIL}` }
    ]
  };

  const { redacted, report } = redactBugBundle(dirtyBundle);
  assert.equal(report.zeroLeakVerified, true);
  assert.ok(report.totalRedactions >= 20, `Expected >=20 redactions, got ${report.totalRedactions}`);

  const serialized = JSON.stringify(redacted);
  for (const secret of ALL_RAW_SECRETS) {
    assert.equal(serialized.includes(secret), false, `CRITICAL LEAK DETECTED: ${secret}`);
  }

  // Non-sensitive business fields remain intact for debugging!
  assert.equal(serialized.includes('1900'), true);
  assert.equal(serialized.includes('USD'), true);
  assert.equal(serialized.includes('req_safe_123'), true);
  assert.equal(verifyZeroLeak(redacted).clean, true);

  // Idempotency check: second pass produces 0 new redactions
  const secondPass = redactBugBundle(redacted);
  assert.equal(secondPass.report.totalRedactions, 0);
  assert.equal(secondPass.report.zeroLeakVerified, true);
});

test('redactObject handles circular references and deep nesting safely', () => {
  /** @type {any} */
  const obj = { ok: true, nested: { password: FAKE_PASS, email: FAKE_EMAIL } };
  obj.self = obj;
  const { redacted, report } = redactObject(obj);
  assert.equal(report.zeroLeakVerified, true);
  assert.equal(redacted.self, '[Circular]');
  assert.equal(redacted.nested.password, '[REDACTED:PASSWORD_FIELD]');
  assert.equal(redacted.nested.email, '[REDACTED:EMAIL_FIELD]');
});

test('Adversarial regression suite: domTarget id/classes, numeric Luhn CC, lowercase bearer, nested redirect URL, inline token & quoted password with spaces + store.saveSnap() succeeds with 0 leaks', () => {
  const FAKE_DOM_GH_TOKEN = ['ghp', 'DomClassLeakToken1234567890abcdefgh'].join('_');
  const adversarialSecrets = [
    'alice@secret.com',
    FAKE_DOM_GH_TOKEN,
    '4532015112830366',
    'lowercase_secret_token_99887766',
    'TopSecret99',
    'raw_tok_12345',
    'raw_inline_token_abc12345',
    'my super secret 2026',
    'single quoted secret 2026'
  ];

  const adversarialBundle = {
    id: 'snap_adversarial_reg_01',
    page: {
      url: 'https://app.acme.test/login?redirect=https%3A%2F%2Fadmin%3ATopSecret99%40internal.local%2Fcb%3Ftoken%3Draw_tok_12345%26next%3D%2Fhome'
    },
    domTarget: {
      selector: '#user-alice@secret.com',
      tagName: 'DIV',
      id: 'user-alice@secret.com',
      classes: ['card-box', `tok-${FAKE_DOM_GH_TOKEN}`],
      componentHint: 'React:UserProfile(alice@secret.com)'
    },
    consoleEntries: [
      {
        timestamp: '2026-12-26T03:00:00.000Z',
        level: 'error',
        message: 'Auth failed: bearer lowercase_secret_token_99887766 | token=raw_inline_token_abc12345 | password="my super secret 2026" | secret=\'single quoted secret 2026\''
      }
    ],
    networkFailures: [
      {
        timestamp: '2026-12-26T03:00:01.000Z',
        method: 'POST',
        url: 'https://api.acme.test/v1/meta?redirect=https://admin:TopSecret99@internal.local/cb?token=raw_tok_12345',
        status: 500,
        requestBody: {
          meta: {
            val: 4532015112830366,
            safeTimestamp: 1766712000000,
            safeCount: 42
          }
        }
      }
    ]
  };

  // 1. Direct redactBugBundle + verifyZeroLeak
  const { redacted, report } = redactBugBundle(adversarialBundle);
  assert.equal(report.zeroLeakVerified, true);
  assert.equal(verifyZeroLeak(redacted).clean, true);
  assert.equal(redacted.networkFailures[0].requestBody.meta.val, '[REDACTED:CREDIT_CARD]');
  assert.equal(redacted.networkFailures[0].requestBody.meta.safeTimestamp, 1766712000000);
  assert.equal(redacted.networkFailures[0].requestBody.meta.safeCount, 42);

  const serialized = JSON.stringify(redacted);
  for (const s of adversarialSecrets) {
    assert.equal(serialized.includes(s), false, `Adversarial leak detected: ${s}`);
  }

  // 2. Verify lowercase bearer is also caught directly by verifyZeroLeak()
  assert.equal(verifyZeroLeak('debug: bearer lowercase_secret_token_99887766').clean, false);

  // 3. Verify idempotency (second pass records 0 new redactions)
  const pass2 = redactBugBundle(redacted);
  assert.equal(pass2.report.totalRedactions, 0);
  assert.equal(pass2.report.zeroLeakVerified, true);

  // 4. Verify BugSnapStore.saveSnap() succeeds cleanly without throwing Zero-Leak error & stores 0 secrets
  const store = new BugSnapStore({ dbPath: ':memory:' });
  try {
    const saved = store.saveSnap(adversarialBundle);
    assert.equal(saved.id, 'snap_adversarial_reg_01');
    assert.equal(saved.redactionReport.zeroLeakVerified, true);
    const loaded = store.getSnap('snap_adversarial_reg_01');
    const loadedText = JSON.stringify(loaded);
    for (const s of adversarialSecrets) {
      assert.equal(loadedText.includes(s), false, `Persisted snap leaked: ${s}`);
    }
  } finally {
    store.close();
  }
});
