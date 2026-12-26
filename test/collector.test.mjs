import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createCollectorServer } from '../mcp-server/collector.mjs';
import { BugSnapStore } from '../mcp-server/store.mjs';
import { verifyZeroLeak } from '../core/redactor.mjs';

test('Collector refuses non-loopback host by default', () => {
  assert.throws(
    () => createCollectorServer({ host: '0.0.0.0', token: 'bsnap_test_token_1234567890abcdef' }),
    /Refusing to bind local collector/
  );
});

test('Collector enforces auth, strict CORS (no wildcard), payload size cap, and server-side zero-leak SQLite persistence', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bugsnap-collector-test-'));
  const dbPath = path.join(tmpDir, 'collector.sqlite');
  const token = 'bsnap_test_collector_token_abcdef1234567890';
  const store = new BugSnapStore({ dbPath });
  const collector = createCollectorServer({
    store,
    host: '127.0.0.1',
    port: 0,
    token,
    maxBodyBytes: 8192
  });

  const { url } = await collector.start();

  try {
    // 1. Public health check works and returns minimal status
    const health = await fetch(`${url}/health`);
    assert.equal(health.status, 200);
    const healthJson = await health.json();
    assert.equal(healthJson.ok, true);

    // 2. Missing auth token -> 401
    const unauth = await fetch(`${url}/api/v1/snaps`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ page: { url: 'https://app.acme.test' } })
    });
    assert.equal(unauth.status, 401);

    // 3. Wrong auth token -> 401
    const badAuth = await fetch(`${url}/api/v1/snaps`, {
      method: 'GET',
      headers: { Authorization: 'Bearer wrong_token_0000000000000000' }
    });
    assert.equal(badAuth.status, 401);

    // 4. Arbitrary web origin -> 403 and NO Access-Control-Allow-Origin header (blocks drive-by CORS/CSRF)
    const evilCors = await fetch(`${url}/api/v1/snaps`, {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil-attacker.acme.test' }
    });
    assert.equal(evilCors.status, 403);
    assert.equal(evilCors.headers.get('access-control-allow-origin'), null);

    // 5. Valid Chrome extension origin -> exact reflected Origin (NEVER *)
    const extOrigin = 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const goodPreflight = await fetch(`${url}/api/v1/snaps`, {
      method: 'OPTIONS',
      headers: { Origin: extOrigin }
    });
    assert.equal(goodPreflight.status, 204);
    assert.equal(goodPreflight.headers.get('access-control-allow-origin'), extOrigin);
    assert.notEqual(goodPreflight.headers.get('access-control-allow-origin'), '*');

    // 6. Oversized payload (> 8192 bytes) -> 413 Payload Too Large
    const hugeBody = JSON.stringify({
      page: { url: 'https://app.acme.test' },
      notes: 'X'.repeat(12_000)
    });
    const tooLarge = await fetch(`${url}/api/v1/snaps`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`
      },
      body: hugeBody
    });
    assert.equal(tooLarge.status, 413);

    // 7. Non-JSON Content-Type -> 415
    const badMime = await fetch(`${url}/api/v1/snaps`, {
      method: 'POST',
      headers: {
        'Content-Type': 'text/plain',
        Authorization: `Bearer ${token}`
      },
      body: 'hello'
    });
    assert.equal(badMime.status, 415);

    // 8. Push dirty bundle containing secrets -> 201 Created, redacted on disk in SQLite!
    const rawSecretBearer = 'secret_collector_bearer_99887766';
    const rawSecretGhp = ['ghp', 'CollectorTestToken1234567890abcdef12'].join('_');
    const rawSecretPass = 'CollectorRawPass#2026';
    const postRes = await fetch(`${url}/api/v1/snaps`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
        Origin: extOrigin
      },
      body: JSON.stringify({
        id: 'snap_collector_e2e',
        page: { url: `https://staging.acme.test/app?token=${rawSecretGhp}` },
        consoleEntries: [
          { timestamp: '2026-12-26T02:10:00.000Z', level: 'error', message: `Authorization: Bearer ${rawSecretBearer}` }
        ],
        networkFailures: [
          {
            timestamp: '2026-12-26T02:10:01.000Z',
            method: 'POST',
            url: 'https://staging.acme.test/api/login',
            status: 500,
            requestBody: JSON.stringify({ email: 'qa@acme.test', password: rawSecretPass })
          }
        ]
      })
    });

    assert.equal(postRes.status, 201);
    assert.equal(postRes.headers.get('access-control-allow-origin'), extOrigin);
    const created = await postRes.json();
    assert.equal(created.ok, true);
    assert.equal(created.id, 'snap_collector_e2e');
    assert.equal(created.uri, 'bugsnap://snap/snap_collector_e2e');
    assert.equal(created.redactionReport.zeroLeakVerified, true);
    assert.ok(created.redactionReport.totalRedactions >= 4);

    // Verify retrieved snap & raw SQLite bytes contain ZERO secrets
    const getRes = await fetch(`${url}/api/v1/snaps/snap_collector_e2e`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    assert.equal(getRes.status, 200);
    const fetched = await getRes.json();
    const fetchedText = JSON.stringify(fetched);
    assert.equal(verifyZeroLeak(fetchedText).clean, true);
    for (const s of [rawSecretBearer, rawSecretGhp, rawSecretPass, 'qa@acme.test']) {
      assert.equal(fetchedText.includes(s), false, `Collector API leaked: ${s}`);
    }

    // Check raw SQLite file buffer on disk too!
    const rawDiskText = fs.readFileSync(dbPath).toString('latin1');
    for (const s of [rawSecretBearer, rawSecretGhp, rawSecretPass, 'qa@acme.test']) {
      assert.equal(rawDiskText.includes(s), false, `SQLite file on disk leaked: ${s}`);
    }

    // Check markdown prompt endpoint
    const promptRes = await fetch(`${url}/api/v1/snaps/snap_collector_e2e/prompt`, {
      headers: { Authorization: `Bearer ${token}` }
    });
    assert.equal(promptRes.status, 200);
    const promptMd = await promptRes.text();
    assert.match(promptMd, /# Bug Fix Context/);
    assert.equal(verifyZeroLeak(promptMd).clean, true);
  } finally {
    await collector.close();
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
