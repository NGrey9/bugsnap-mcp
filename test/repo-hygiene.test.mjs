import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(ROOT, 'docs');
const HTML_FILES = ['index.html', 'privacy.html', 'terms.html', 'refund.html'];

const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input',
  'link', 'meta', 'param', 'source', 'track', 'wbr'
]);

/**
 * Strict stack-based HTML document validator (zero external dependencies).
 * @param {string} html
 * @param {string} label
 */
function inspectHtmlDocument(html, label) {
  assert.match(html, /^<!DOCTYPE html>/i, `${label}: missing <!DOCTYPE html>`);
  assert.match(html, /<html\b[^>]*\blang="en"/i, `${label}: missing <html lang="en">`);
  assert.match(html, /<meta\b[^>]*charset="UTF-8"/i, `${label}: missing UTF-8 charset`);
  assert.match(html, /<meta\b[^>]*name="viewport"/i, `${label}: missing viewport meta`);
  assert.match(html, /<title>[^<]+<\/title>/i, `${label}: missing <title>`);

  const cleaned = html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, '<pre></pre>')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script></script>')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '<style></style>');

  const stack = [];
  const tagRegex = /<\/?([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^<>]*?)?\/?>/g;
  let match;
  while ((match = tagRegex.exec(cleaned)) !== null) {
    const full = match[0];
    const tag = match[1].toLowerCase();
    if (VOID_TAGS.has(tag) || full.endsWith('/>')) continue;
    if (full.startsWith('</')) {
      assert.ok(stack.length > 0, `${label}: unexpected closing tag </${tag}>`);
      const popped = stack.pop();
      assert.equal(popped, tag, `${label}: mismatched closing tag </${tag}>, expected </${popped}>`);
    } else {
      stack.push(tag);
    }
  }
  assert.deepEqual(stack, [], `${label}: unclosed HTML tags: ${stack.join(', ')}`);

  const h1Count = (cleaned.match(/<h1\b/gi) || []).length;
  assert.equal(h1Count, 1, `${label}: expected exactly one <h1>, found ${h1Count}`);

  const ids = new Set();
  const idRegex = /\bid="([^"]+)"/g;
  while ((match = idRegex.exec(cleaned)) !== null) {
    assert.ok(!ids.has(match[1]), `${label}: duplicate id="${match[1]}"`);
    ids.add(match[1]);
  }

  const refs = [];
  const refRegex = /\b(href|src)="([^"]+)"/g;
  while ((match = refRegex.exec(cleaned)) !== null) {
    refs.push({ attr: match[1], value: match[2] });
  }

  return { ids, refs };
}

function collectTextFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'dist') continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectTextFiles(abs, out);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (['.png', '.zip', '.ico', '.sqlite', '.db'].includes(ext)) continue;
      out.push(abs);
    }
  }
  return out;
}

test('Required MIT open-source governance, Glama, CI & GitHub Pages files exist', () => {
  for (const rel of [
    'LICENSE',
    'README.md',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'CHANGELOG.md',
    '.gitignore',
    '.github/workflows/ci.yml',
    'glama.json',
    'package.json',
    'dist/bugsnap-mcp-v1.0.0.zip',
    'docs/.nojekyll',
    'docs/PRIVACY_POLICY.md',
    'docs/index.html',
    'docs/privacy.html',
    'docs/terms.html',
    'docs/refund.html',
    'docs/styles.css'
  ]) {
    assert.equal(fs.existsSync(path.join(ROOT, rel)), true, `Missing required file: ${rel}`);
  }

  assert.equal(fs.statSync(path.join(DOCS_DIR, '.nojekyll')).size, 0, 'docs/.nojekyll must be 0 bytes');

  const glama = JSON.parse(fs.readFileSync(path.join(ROOT, 'glama.json'), 'utf8'));
  assert.equal(glama.$schema, 'https://glama.ai/mcp/schemas/server.json');
  assert.ok(Array.isArray(glama.maintainers) && glama.maintainers.includes('NGrey9'));
});

test('dist/bugsnap-mcp-v1.0.0.zip SHA-256 matches README.md, CHANGELOG.md, and docs/index.html', () => {
  const zipBuf = fs.readFileSync(path.join(ROOT, 'dist', 'bugsnap-mcp-v1.0.0.zip'));
  const sha256 = crypto.createHash('sha256').update(zipBuf).digest('hex');

  for (const rel of ['README.md', 'CHANGELOG.md', 'docs/index.html']) {
    const content = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.ok(content.includes(sha256), `${rel} does not contain verified ZIP SHA-256 (${sha256})`);
  }
});

test('All docs/ HTML pages have balanced tags, subpath-safe links, zero CDNs, zero inline JS/styles', () => {
  const parsedByFile = new Map();
  for (const file of HTML_FILES) {
    const html = fs.readFileSync(path.join(DOCS_DIR, file), 'utf8');
    parsedByFile.set(file, inspectHtmlDocument(html, `docs/${file}`));

    assert.doesNotMatch(html, /\bon[a-z]+\s*=/i, `docs/${file}: inline event handler forbidden`);
    assert.doesNotMatch(html, /\bstyle\s*=/i, `docs/${file}: inline style attribute forbidden`);
    assert.doesNotMatch(html, /\binnerHTML\b/i, `docs/${file}: innerHTML forbidden`);
    assert.doesNotMatch(html, /<script\b[^>]*src="https?:/i, `docs/${file}: external script forbidden`);
    assert.doesNotMatch(html, /<link\b[^>]*href="https?:/i, `docs/${file}: external stylesheet/font forbidden`);
    assert.doesNotMatch(html, /fonts\.googleapis\.com|cdn\.jsdelivr\.net|unpkg\.com|googletagmanager\.com|google-analytics\.com/i, `docs/${file}: external CDN or tracker forbidden`);
  }

  for (const [file, { ids, refs }] of parsedByFile.entries()) {
    for (const { attr, value } of refs) {
      assert.ok(!value.startsWith('http://'), `docs/${file}: insecure http:// link ${value}`);
      assert.ok(!value.startsWith('javascript:'), `docs/${file}: forbidden javascript: link ${value}`);
      assert.ok(!value.startsWith('/'), `docs/${file}: root-absolute path breaks GitHub Pages subpath: ${attr}="${value}"`);

      if (value.startsWith('mailto:')) {
        assert.match(value, /^mailto:nguyennhanqng123@gmail\.com(\?.*)?$/, `docs/${file}: unexpected mailto ${value}`);
        continue;
      }
      if (value.startsWith('https://')) {
        const u = new URL(value);
        const bannedHosts = [
          ['buy', '.polar.sh'].join(''),
          ['exam', 'ple.com'].join(''),
          ['bugsnapmcp', '.dev'].join('')
        ];
        assert.ok(!bannedHosts.includes(u.hostname), `docs/${file}: disallowed external host ${u.hostname}`);
        continue;
      }
      if (value.startsWith('#')) {
        assert.ok(ids.has(value.slice(1)), `docs/${file}: broken in-page anchor ${value}`);
        continue;
      }
      assert.ok(value.startsWith('./'), `docs/${file}: local link must start with ./: ${attr}="${value}"`);
      const [targetRelWithDot, hash] = value.split('#');
      const targetRel = targetRelWithDot.slice(2);
      assert.equal(fs.existsSync(path.join(DOCS_DIR, targetRel)), true, `docs/${file}: broken local link ${value}`);
      if (hash && parsedByFile.has(targetRel)) {
        assert.ok(parsedByFile.get(targetRel).ids.has(hash), `docs/${file}: broken cross-page anchor ${value}`);
      }
    }
  }
});

test('extension/popup.js has zero innerHTML usage and repository has zero local paths, placeholders, or fake Polar URLs', () => {
  const popupJs = fs.readFileSync(path.join(ROOT, 'extension', 'popup.js'), 'utf8');
  assert.doesNotMatch(popupJs, /\binnerHTML\b/i, 'extension/popup.js must not use innerHTML');

  const forbiddenPatterns = [
    new RegExp(['Make', 'Moneyv2'].join(''), 'i'),
    new RegExp(['C:', '\\\\Users'].join(''), 'i'),
    new RegExp(['d:', '\\\\projects'].join(''), 'i'),
    new RegExp(['\\bYO', 'UR_[A-Z0-9_]+'].join('')),
    new RegExp(['\\bTO', 'DO\\b'].join('')),
    new RegExp(['\\bFIX', 'ME\\b'].join('')),
    new RegExp(['bugsnapmcp', '\\.dev'].join(''), 'i'),
    new RegExp(['buy\\.po', 'lar\\.sh'].join(''), 'i'),
    new RegExp(['exam', 'ple\\.com'].join(''), 'i')
  ];

  for (const absPath of collectTextFiles(ROOT)) {
    const rel = path.relative(ROOT, absPath);
    const text = fs.readFileSync(absPath, 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.doesNotMatch(text, pat, `${rel} matched forbidden public-repo pattern ${pat}`);
    }
  }

  // Verify real maintainer & CWS local-first privacy identity
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const privacy = fs.readFileSync(path.join(DOCS_DIR, 'privacy.html'), 'utf8');
  for (const expected of [
    'Nguyen Thanh Nhan',
    'NGrey9',
    'VeriStack Studio',
    'nguyennhanqng123@gmail.com',
    'https://github.com/NGrey9/bugsnap-mcp',
    'https://ngrey9.github.io/veristack-studio/#contact'
  ]) {
    assert.ok(readme.includes(expected), `README.md missing real identity string: ${expected}`);
    assert.ok(privacy.includes(expected), `docs/privacy.html missing real identity string: ${expected}`);
  }
  assert.ok(privacy.includes('Chrome Web Store User Data Policy'), 'docs/privacy.html missing CWS User Data Policy statement');
  assert.ok(privacy.includes('Limited Use'), 'docs/privacy.html missing Limited Use statement');
});

test('Zero contiguous secret literals that could trigger GitHub Push Protection (GH013) across all tracked files', () => {
  const pushProtectionPatterns = [
    { name: 'Stripe Live Key', re: new RegExp(['sk', '_live_[A-Za-z0-9]{20,}'].join('')) },
    { name: 'Slack Bot Token', re: new RegExp(['xox', 'b-\\d{10,}-\\d{10,}-[A-Za-z0-9]{16,}'].join('')) },
    { name: 'OpenAI Project Key', re: new RegExp(['sk', '-proj-[A-Za-z0-9]{20,}'].join('')) },
    { name: 'GitHub Classic PAT', re: new RegExp(['gh', 'p_[A-Za-z0-9]{36}'].join('')) },
    { name: 'GitHub Fine-Grained PAT', re: new RegExp(['github', '_pat_[A-Za-z0-9_]{20,}'].join('')) },
    { name: 'Google API Key', re: new RegExp(['AI', 'za[A-Za-z0-9_-]{35}'].join('')) },
    { name: 'AWS Access Key ID', re: new RegExp(['AK', 'IA[0-9A-Z]{16}'].join('')) }
  ];

  for (const absPath of collectTextFiles(ROOT)) {
    const rel = path.relative(ROOT, absPath);
    const text = fs.readFileSync(absPath, 'utf8');
    for (const { name, re } of pushProtectionPatterns) {
      assert.doesNotMatch(text, re, `${rel} contains contiguous ${name} literal that triggers GitHub Push Protection (GH013)`);
    }
  }
});
