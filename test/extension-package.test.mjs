import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { validateCollectorUrl } from '../core/schema.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const EXT_DIR = path.join(ROOT, 'extension');
const CORE_DIR = path.join(ROOT, 'core');
const ZIP_PATH = path.join(ROOT, 'dist', 'bugsnap-mcp-v1.0.0.zip');

/**
 * Parses ZIP central directory entry filenames without external deps.
 * @param {Buffer} buf
 * @returns {string[]}
 */
function readZipEntryNames(buf) {
  // Locate End of Central Directory (0x06054b50)
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  assert.ok(eocdOffset >= 0, 'Valid ZIP EOCD signature not found');
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  let cdOffset = buf.readUInt32LE(eocdOffset + 16);

  const names = [];
  for (let n = 0; n < totalEntries; n += 1) {
    assert.equal(buf.readUInt32LE(cdOffset), 0x02014b50, 'Invalid ZIP central directory header');
    const nameLen = buf.readUInt16LE(cdOffset + 28);
    const extraLen = buf.readUInt16LE(cdOffset + 30);
    const commentLen = buf.readUInt16LE(cdOffset + 32);
    const name = buf.subarray(cdOffset + 46, cdOffset + 46 + nameLen).toString('utf8');
    names.push(name);
    cdOffset += 46 + nameLen + extraLen + commentLen;
  }
  return names;
}

test('Extension manifest.json strictly adheres to CWS minimal MV3 permissions', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT_DIR, 'manifest.json'), 'utf8'));
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.version, '1.0.0');
  assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'scripting', 'storage']);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(JSON.stringify(manifest).includes('<all_urls>'), false);
  assert.equal(manifest.permissions.includes('cookies'), false);
});

test('extension/vendor/ modules stay 100% in sync with canonical core/ modules', () => {
  for (const file of ['schema.mjs', 'redactor.mjs', 'formatter.mjs']) {
    const coreBuf = fs.readFileSync(path.join(CORE_DIR, file));
    const vendorBuf = fs.readFileSync(path.join(EXT_DIR, 'vendor', file));
    assert.equal(Buffer.compare(coreBuf, vendorBuf), 0, `extension/vendor/${file} drifted from core/${file}`);
  }
});

test('PNG icons 16/32/48/128 have valid PNG signature and exact IHDR dimensions', () => {
  const pngSig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  for (const size of [16, 32, 48, 128]) {
    const buf = fs.readFileSync(path.join(EXT_DIR, 'icons', `icon-${size}.png`));
    assert.equal(Buffer.compare(buf.subarray(0, 8), pngSig), 0, `icon-${size}.png invalid PNG header`);
    assert.equal(buf.readUInt32BE(16), size, `icon-${size}.png width mismatch`);
    assert.equal(buf.readUInt32BE(20), size, `icon-${size}.png height mismatch`);
  }
});

test('dist/bugsnap-mcp-v1.0.0.zip exists, uses POSIX paths, and contains all CWS assets', () => {
  assert.equal(fs.existsSync(ZIP_PATH), true, 'Missing dist/bugsnap-mcp-v1.0.0.zip');
  const buf = fs.readFileSync(ZIP_PATH);
  const names = readZipEntryNames(buf);

  for (const name of names) {
    assert.equal(name.includes('\\'), false, `ZIP entry contains Windows backslash: ${name}`);
  }

  for (const required of [
    'manifest.json',
    'background.js',
    'page-hook.js',
    'popup.html',
    'popup.css',
    'popup.js',
    'vendor/schema.mjs',
    'vendor/redactor.mjs',
    'vendor/formatter.mjs',
    'icons/icon-16.png',
    'icons/icon-32.png',
    'icons/icon-48.png',
    'icons/icon-128.png'
  ]) {
    assert.equal(names.includes(required), true, `Missing required entry in ZIP: ${required}`);
  }
});

test('GitHub Pages docs & Chrome Web Store legal pages exist and are non-empty', () => {
  assert.equal(fs.existsSync(path.join(ROOT, 'docs', '.nojekyll')), true, 'Missing docs/.nojekyll');
  for (const file of ['index.html', 'privacy.html', 'terms.html', 'refund.html', 'styles.css', 'PRIVACY_POLICY.md']) {
    const full = path.join(ROOT, 'docs', file);
    assert.equal(fs.existsSync(full), true, `Missing docs/${file}`);
    assert.ok(fs.statSync(full).size > 500, `docs/${file} looks unexpectedly small`);
  }
});

test('validateCollectorUrl allows loopback http and remote https, rejects cleartext remote http & unsafe schemes', () => {
  assert.equal(validateCollectorUrl('http://127.0.0.1:4747/api/v1/snaps'), 'http://127.0.0.1:4747/api/v1/snaps');
  assert.equal(validateCollectorUrl('http://localhost:4747/api/v1/snaps'), 'http://localhost:4747/api/v1/snaps');
  assert.equal(validateCollectorUrl('http://[::1]:4747/api/v1/snaps'), 'http://[::1]:4747/api/v1/snaps');
  assert.equal(validateCollectorUrl('https://collector.acme.test/api/v1/snaps'), 'https://collector.acme.test/api/v1/snaps');

  assert.throws(() => validateCollectorUrl('http://collector.acme.test/api/v1/snaps'), /insecure http:\/\//);
  assert.throws(() => validateCollectorUrl('http://192.168.1.50:4747/api/v1/snaps'), /insecure http:\/\//);
  assert.throws(() => validateCollectorUrl('ftp://127.0.0.1/snaps'), /Disallowed Collector URL scheme/);
  assert.throws(() => validateCollectorUrl('javascript:alert(1)'), /Disallowed Collector URL scheme/);
  assert.throws(() => validateCollectorUrl('https://user:pass@collector.acme.test/api/v1/snaps'), /credentials/);
  assert.throws(() => validateCollectorUrl(''), /empty/);
});
