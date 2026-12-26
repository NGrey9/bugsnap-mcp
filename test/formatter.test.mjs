import assert from 'node:assert/strict';
import test from 'node:test';
import {
  formatAiFixPrompt,
  formatGitHubIssue,
  formatLinearPayload,
  formatMinimalHar,
  verifyZeroLeak
} from '../core/index.mjs';

const FAKE_FMT_GH_TOKEN = ['ghp', '1234567890abcdefghijklmnopQRSTUV1234'].join('_');
const FAKE_FMT_OPENAI_KEY = ['sk', 'proj', 'TestSecretKey9876543210abcdefABCDEF'].join('-');

const RAW_BUNDLE = {
  id: 'snap_fmt_001',
  capturedAt: '2026-12-26T02:00:00.000Z',
  title: 'Checkout submit returns 500 for dev@acme.io',
  notes: 'Clicked Pay Now button with Authorization: Bearer top_secret_bearer_token_123456',
  page: {
    url: `https://shop.acme.test/checkout?token=${FAKE_FMT_GH_TOKEN}`,
    title: 'Checkout',
    viewport: { width: 1280, height: 720, devicePixelRatio: 2 },
    framework: 'Next.js',
    userAgent: 'Mozilla/5.0 Chromium'
  },
  domTarget: {
    selector: 'button[data-testid="checkout-submit"]',
    tagName: 'BUTTON',
    componentHint: 'React:CheckoutForm',
    textSnippet: 'Pay $19/mo'
  },
  consoleEntries: [
    {
      timestamp: '2026-12-26T02:00:00.000Z',
      level: 'error',
      message: `TypeError: Cannot read properties of undefined (reading "chargeId") key=${FAKE_FMT_OPENAI_KEY}`,
      stack: 'TypeError: Cannot read...\n  at CheckoutForm.onSubmit (checkout.tsx:88:12)'
    }
  ],
  networkFailures: [
    {
      timestamp: '2026-12-26T02:00:00.500Z',
      method: 'POST',
      url: 'https://api.acme.test/v1/checkout',
      status: 500,
      statusText: 'Internal Server Error',
      durationMs: 245,
      requestHeaders: {
        Authorization: 'Bearer top_secret_bearer_token_123456',
        Cookie: 'sid=cookie_raw_secret_777',
        'Content-Type': 'application/json'
      },
      requestBody: JSON.stringify({ email: 'dev@acme.io', password: 'MyRawPassword99', plan: 'team-flat-19' }),
      responseBody: JSON.stringify({ error: 'CHARGE_FAILED', code: 'E500' })
    }
  ],
  reproSteps: [
    { timestamp: '2026-12-26T01:59:58.000Z', action: 'click', target: 'button[data-testid="checkout-submit"]', detail: 'Pay $19/mo' }
  ]
};

const SECRETS = [
  'top_secret_bearer_token_123456',
  FAKE_FMT_GH_TOKEN,
  FAKE_FMT_OPENAI_KEY,
  'cookie_raw_secret_777',
  'dev@acme.io',
  'MyRawPassword99'
];

test('formatAiFixPrompt generates structured AI prompt and scrubs all secrets automatically', () => {
  const prompt = formatAiFixPrompt(RAW_BUNDLE, { agent: 'antigravity' });
  assert.match(prompt, /# Bug Fix Context/);
  assert.match(prompt, /bugsnap:\/\/snap\/snap_fmt_001/);
  assert.match(prompt, /React:CheckoutForm/);
  assert.match(prompt, /button\[data-testid="checkout-submit"\]/);
  assert.match(prompt, /TypeError: Cannot read properties of undefined/);
  assert.match(prompt, /POST https:\/\/api\.acme\.test\/v1\/checkout/);
  assert.match(prompt, /team-flat-19/);
  assert.match(prompt, /Instructions for AI Coding Agent/);

  for (const s of SECRETS) {
    assert.equal(prompt.includes(s), false, `AI Fix Prompt leaked secret: ${s}`);
  }
  assert.equal(verifyZeroLeak(prompt).clean, true);
});

test('formatGitHubIssue produces clean Markdown, labels, optional watermark, and zero leaks', () => {
  const gh = formatGitHubIssue(RAW_BUNDLE, { includeWatermark: true, repoHint: 'acme/web' });
  assert.match(gh.title, /^\[Bug\]/);
  assert.ok(gh.labels.includes('bug'));
  assert.ok(gh.labels.includes('severity:critical'));
  assert.ok(gh.labels.includes('backend'));
  assert.ok(gh.labels.includes('frontend'));
  assert.match(gh.body, /acme\/web/);
  assert.match(gh.body, /BugSnap MCP/);

  const ghNoWatermark = formatGitHubIssue(RAW_BUNDLE, { includeWatermark: false });
  assert.equal(ghNoWatermark.body.includes('Captured with Console + Network + MCP'), false);

  const combined = `${gh.title}\n${gh.body}`;
  for (const s of SECRETS) {
    assert.equal(combined.includes(s), false, `GitHub Issue leaked secret: ${s}`);
  }
  assert.equal(verifyZeroLeak(combined).clean, true);
});

test('formatLinearPayload produces valid GraphQL issueCreate payload with priority & zero leaks', () => {
  const linear = formatLinearPayload(RAW_BUNDLE, { teamId: 'team_eng_01' });
  assert.match(linear.query, /mutation IssueCreate/);
  assert.equal(linear.variables.input.teamId, 'team_eng_01');
  assert.equal(linear.variables.input.priority, 1); // critical -> Urgent (1)
  assert.equal(linear.metadata.mcpUri, 'bugsnap://snap/snap_fmt_001');

  const serialized = JSON.stringify(linear);
  for (const s of SECRETS) {
    assert.equal(serialized.includes(s), false, `Linear payload leaked secret: ${s}`);
  }
  assert.equal(verifyZeroLeak(serialized).clean, true);
});

test('formatMinimalHar generates valid HAR 1.2 with zero leaked headers or bodies', () => {
  const har = formatMinimalHar(RAW_BUNDLE);
  assert.equal(har.log.version, '1.2');
  assert.equal(har.log.creator.name, 'BugSnap MCP');
  assert.equal(har.log.entries.length, 1);
  assert.equal(har.log.entries[0].response.status, 500);

  const serialized = JSON.stringify(har);
  for (const s of SECRETS) {
    assert.equal(serialized.includes(s), false, `HAR leaked secret: ${s}`);
  }
  assert.equal(verifyZeroLeak(serialized).clean, true);
});
