import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(ROOT, 'docs');
const HTML_FILES = ['index.html', 'privacy.html', 'terms.html', 'refund.html'];
const STRICT_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none';";
const POLAR_BUGSNAP_INDIE = 'https://buy.polar.sh/polar_cl_R7ydcgNGEYVaz7Nscma25HeWdJer3rkWaJkJS46xwpr';
const POLAR_BUGSNAP_TEAM = 'https://buy.polar.sh/polar_cl_G49aQu90RoCFnpbTjUOqicAmTomKp1UQoyTC33DkfoQ';
const POLAR_ALL_IN_ONE_BUNDLE = 'https://buy.polar.sh/polar_cl_TrhWQPsqLPKw417NECe9P3SpXUyCEUv7LlsAE1LO8fC';
const ALLOWED_POLAR_CHECKOUT_URLS = new Set([POLAR_BUGSNAP_INDIE, POLAR_BUGSNAP_TEAM]);
const ALLOWED_REPO_POLAR_URLS = new Set([POLAR_BUGSNAP_INDIE, POLAR_BUGSNAP_TEAM, POLAR_ALL_IN_ONE_BUNDLE]);
const PRO_ZIP_SHA256 = 'a9984e8b8256f6c390a5a6036307086390d772d6d52e0f56def4d7b113b4844f';

function loadDocsPlayground() {
  const sandbox = { module: { exports: {} }, exports: {}, URL };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync(path.join(DOCS_DIR, 'app.js'), 'utf8'), sandbox, {
    filename: 'docs/app.js'
  });
  return sandbox.module.exports;
}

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
    'docs/favicon.svg',
    'docs/PRIVACY_POLICY.md',
    'docs/index.html',
    'docs/privacy.html',
    'docs/terms.html',
    'docs/refund.html',
    'docs/styles.css',
    'docs/app.js'
  ]) {
    assert.equal(fs.existsSync(path.join(ROOT, rel)), true, `Missing required file: ${rel}`);
  }

  execFileSync(process.execPath, ['--check', path.join(DOCS_DIR, 'app.js')], { stdio: 'pipe' });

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

test('All docs/ HTML pages have balanced tags, Strict CSP, favicon.svg, subpath-safe links, zero CDNs, zero inline JS/styles', () => {
  const parsedByFile = new Map();
  for (const file of HTML_FILES) {
    const html = fs.readFileSync(path.join(DOCS_DIR, file), 'utf8');
    const parsed = inspectHtmlDocument(html, `docs/${file}`);
    parsedByFile.set(file, parsed);

    assert.ok(parsed.ids.has('nav-toggle'), `docs/${file}: missing #nav-toggle`);
    assert.ok(parsed.ids.has('primary-nav'), `docs/${file}: missing #primary-nav`);
    assert.ok(html.includes(STRICT_CSP), `docs/${file}: missing required Strict CSP meta directive`);
    assert.match(html, /<link\b[^>]*rel="icon"[^>]*href="\.\/favicon\.svg"/i, `docs/${file}: missing ./favicon.svg link`);
    assert.doesNotMatch(html, /\bon[a-z]+\s*=/i, `docs/${file}: inline event handler forbidden`);
    assert.doesNotMatch(html, /\bstyle\s*=/i, `docs/${file}: inline style attribute forbidden`);
    assert.doesNotMatch(html, /\binnerHTML\b/i, `docs/${file}: innerHTML forbidden`);
    assert.doesNotMatch(html, /\bouterHTML\b/i, `docs/${file}: outerHTML forbidden`);
    assert.doesNotMatch(html, /<script\b[^>]*src="https?:/i, `docs/${file}: external script forbidden`);
    assert.doesNotMatch(html, /<link\b[^>]*href="https?:/i, `docs/${file}: external stylesheet/font forbidden`);
    assert.doesNotMatch(html, /fonts\.googleapis\.com|cdn\.jsdelivr\.net|unpkg\.com|googletagmanager\.com|google-analytics\.com/i, `docs/${file}: external CDN or tracker forbidden`);
  }

  const docsAppJs = fs.readFileSync(path.join(DOCS_DIR, 'app.js'), 'utf8');
  for (const sink of [/\binnerHTML\b/i, /\bouterHTML\b/i, /\binsertAdjacentHTML\s*\(/i, /\bdocument\.write\s*\(/i, /\beval\s*\(/, /\bnew\s+Function\s*\(/]) {
    assert.doesNotMatch(docsAppJs, sink, `docs/app.js matched forbidden sink ${sink}`);
  }
  assert.doesNotMatch(docsAppJs, /fonts\.googleapis\.com|cdn\.jsdelivr\.net|unpkg\.com|googletagmanager\.com|google-analytics\.com/i, 'docs/app.js must not reference external CDNs/trackers');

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
          ['exam', 'ple.com'].join(''),
          ['bugsnapmcp', '.dev'].join('')
        ];
        assert.ok(!bannedHosts.includes(u.hostname), `docs/${file}: disallowed external host ${u.hostname}`);
        if (u.hostname === 'buy.polar.sh') {
          assert.ok(
            ALLOWED_POLAR_CHECKOUT_URLS.has(value),
            `docs/${file}: unauthorized Polar.sh checkout URL ${value}`
          );
        }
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

test('extension/popup.js has zero innerHTML usage and repository has zero local paths, placeholders, pro-pack leaks, or unauthorized Polar URLs', () => {
  const popupJs = fs.readFileSync(path.join(ROOT, 'extension', 'popup.js'), 'utf8');
  assert.doesNotMatch(popupJs, /\binnerHTML\b/i, 'extension/popup.js must not use innerHTML');

  // Commercial Pro Pack must remain completely separate from the public MIT repository
  assert.equal(fs.existsSync(path.join(ROOT, 'pro-pack')), false, 'pro-pack/ must not exist in public MIT repo');
  const distEntries = fs.readdirSync(path.join(ROOT, 'dist'));
  for (const name of distEntries) {
    assert.equal(/pro/i.test(name), false, `Commercial Pro archive must not exist in dist/: ${name}`);
  }

  const forbiddenPatterns = [
    new RegExp(['Make', 'Moneyv2'].join(''), 'i'),
    new RegExp(['C:', '\\\\Users'].join(''), 'i'),
    new RegExp(['d:', '\\\\projects'].join(''), 'i'),
    new RegExp(['\\bYO', 'UR_[A-Z0-9_]+'].join('')),
    new RegExp(['\\bTO', 'DO\\b'].join('')),
    new RegExp(['\\bFIX', 'ME\\b'].join('')),
    new RegExp(['bugsnapmcp', '\\.dev'].join(''), 'i'),
    new RegExp(['exam', 'ple\\.com'].join(''), 'i')
  ];

  const polarUrlRe = /https:\/\/buy\.polar\.sh\/[^\s"')>`]+/g;
  for (const absPath of collectTextFiles(ROOT)) {
    const rel = path.relative(ROOT, absPath);
    const text = fs.readFileSync(absPath, 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.doesNotMatch(text, pat, `${rel} matched forbidden public-repo pattern ${pat}`);
    }
    for (const match of text.matchAll(polarUrlRe)) {
      assert.ok(
        ALLOWED_REPO_POLAR_URLS.has(match[0]),
        `${rel} contains unauthorized Polar.sh checkout URL ${match[0]}`
      );
    }
  }

  // Verify exact 2/2 live Polar.sh checkout links and Pro SHA-256 metadata across docs/index.html, README.md, CHANGELOG.md
  const indexHtml = fs.readFileSync(path.join(DOCS_DIR, 'index.html'), 'utf8');
  const foundIndexPolar = new Set([...indexHtml.matchAll(polarUrlRe)].map((m) => m[0]));
  assert.deepEqual(foundIndexPolar, ALLOWED_POLAR_CHECKOUT_URLS, 'docs/index.html must expose exact 2 live BugSnap MCP Pro Polar.sh links');
  for (const url of ALLOWED_POLAR_CHECKOUT_URLS) {
    const anchorRe = new RegExp(`<a\\b[^>]*href="${url.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"[^>]*>`, 'g');
    const anchors = [...indexHtml.matchAll(anchorRe)];
    assert.ok(anchors.length >= 1, `docs/index.html missing <a> for ${url}`);
    for (const [tag] of anchors) {
      assert.match(tag, /\btarget="_blank"/, `Polar anchor missing target="_blank": ${tag}`);
      assert.match(tag, /\brel="[^"]*noopener[^"]*noreferrer[^"]*"/, `Polar anchor missing rel="noopener noreferrer": ${tag}`);
    }
  }

  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const changelog = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  const terms = fs.readFileSync(path.join(DOCS_DIR, 'terms.html'), 'utf8');
  const refund = fs.readFileSync(path.join(DOCS_DIR, 'refund.html'), 'utf8');
  const privacy = fs.readFileSync(path.join(DOCS_DIR, 'privacy.html'), 'utf8');

  for (const url of ALLOWED_POLAR_CHECKOUT_URLS) {
    assert.ok(readme.includes(url), `README.md missing verified Polar.sh URL ${url}`);
  }
  for (const [label, content] of [['docs/index.html', indexHtml], ['README.md', readme], ['CHANGELOG.md', changelog], ['docs/terms.html', terms]]) {
    assert.ok(content.includes(PRO_ZIP_SHA256), `${label} missing verified Pro bundle SHA-256 (${PRO_ZIP_SHA256})`);
    assert.ok(content.includes('87,636'), `${label} missing verified Pro bundle size (87,636 B)`);
    assert.ok(content.includes('bugsnap-mcp-pro-v1.0.0.zip'), `${label} missing bugsnap-mcp-pro-v1.0.0.zip reference`);
  }
  assert.ok(terms.includes('Polar.sh') && refund.includes('Polar.sh') && privacy.includes('Polar.sh'), 'Legal pages must document Polar.sh Merchant of Record');

  // Verify real maintainer & CWS local-first privacy identity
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

test('v1.1.0 Live PII-Redacted Bug Bundle & MCP JSON-RPC Inspector: 3 presets, Zero-Leak audit, MCP preview & Release v1.0.0 CTA', () => {
  const pg = loadDocsPlayground();
  assert.equal(pg.PLAYGROUND_VERSION, '1.1.0');
  assert.ok(pg.PRESETS['checkout-500'], 'missing checkout-500 preset');
  assert.ok(pg.PRESETS['react-graphql'], 'missing react-graphql preset');
  assert.ok(pg.PRESETS['clean-bundle'], 'missing clean-bundle preset');

  // Preset 1: Checkout 500 + Leaked Auth/Stripe Token
  const p1 = pg.inspectInputText(JSON.stringify(pg.PRESETS['checkout-500'].bundle));
  assert.equal(p1.zeroLeak.clean, true, `Preset 1 leaked secrets: ${JSON.stringify(p1.zeroLeak.findings)}`);
  assert.ok(p1.report.totalRedactions >= 10, `Expected >= 10 redactions for checkout-500, got ${p1.report.totalRedactions}`);
  const p1Str = JSON.stringify(p1.redacted);
  for (const leaked of ['alice.chen@acme-payments.test', 'CheckoutUserPass2026!', '4532-0151-1283-0366', 'ProdDbPass2026!', 'sess_raw_91827364']) {
    assert.equal(p1Str.includes(leaked), false, `Preset 1 leaked raw secret: ${leaked}`);
  }
  assert.equal(p1Str.includes('9876543210123451'), true, 'Expected safe non-Luhn orderId preserved');

  // Preset 2: React Hydration & GraphQL Failure + Session PII
  const p2 = pg.inspectInputText(JSON.stringify(pg.PRESETS['react-graphql'].bundle));
  assert.equal(p2.zeroLeak.clean, true, `Preset 2 leaked secrets: ${JSON.stringify(p2.zeroLeak.findings)}`);
  assert.ok(p2.report.totalRedactions >= 7, `Expected >= 7 redactions for react-graphql, got ${p2.report.totalRedactions}`);
  assert.equal(p2.redacted.consoleEntries.length, 2);
  assert.equal(p2.redacted.networkFailures.length, 1);
  const p2Str = JSON.stringify(p2.redacted);
  for (const leaked of ['maria.silva@acme-cloud.test', 'raw_gql_sid_4419', 'raw_set_cookie_val_9912', 'rt_raw_8877665544332211']) {
    assert.equal(p2Str.includes(leaked), false, `Preset 2 leaked raw PII: ${leaked}`);
  }

  // Preset 3: Clean Pre-Sanitized Production Bundle
  const p3 = pg.inspectInputText(JSON.stringify(pg.PRESETS['clean-bundle'].bundle));
  assert.equal(p3.zeroLeak.clean, true);
  assert.equal(p3.report.totalRedactions, 0);

  // Live MCP JSON-RPC 2.0 Preview (tools/call -> bugsnap_get_bundle)
  const mcp = pg.buildMcpJsonRpcPreview(p3.redacted, 'bugsnap_get_bundle');
  assert.equal(mcp.request.jsonrpc, '2.0');
  assert.equal(mcp.request.method, 'tools/call');
  assert.equal(mcp.request.params.name, 'bugsnap_get_bundle');
  assert.equal(mcp.response.result._meta.zeroLeakVerified, true);
  assert.equal(pg.verifyZeroLeak(mcp.response).clean, true);

  // XSS raw paste normalization safety
  const xssRes = pg.inspectInputText('<img src=x onerror=window.__xss=1>');
  assert.equal(xssRes.zeroLeak.clean, true);
  assert.equal(xssRes.redacted.consoleEntries.length, 1);

  // Verify direct v1.0.0 release link & VeriStack Studio CTA
  const indexHtml = fs.readFileSync(path.join(DOCS_DIR, 'index.html'), 'utf8');
  assert.ok(indexHtml.includes('https://github.com/NGrey9/bugsnap-mcp/releases/tag/v1.0.0'), 'docs/index.html missing direct Release v1.0.0 link');
  assert.ok(indexHtml.includes('https://ngrey9.github.io/veristack-studio/'), 'docs/index.html missing VeriStack Studio CTA');
});

test('Official MCP Registry server.json (2025-12-11), Glama-ready Dockerfile/.dockerignore & SHA-pinned GHCR/OIDC workflows', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const serverJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'server.json'), 'utf8'));

  assert.equal(serverJson.$schema, 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json');
  assert.equal(serverJson.name, 'io.github.NGrey9/bugsnap-mcp');
  assert.equal(serverJson.version, pkg.version);
  assert.ok(serverJson.description.length >= 1 && serverJson.description.length <= 100);
  assert.equal(serverJson.websiteUrl, 'https://ngrey9.github.io/bugsnap-mcp/');
  assert.deepEqual(serverJson.repository, {
    url: 'https://github.com/NGrey9/bugsnap-mcp',
    source: 'github',
    id: '1512190570'
  });

  const ociPkg = serverJson.packages[0];
  assert.equal(ociPkg.registryType, 'oci');
  assert.equal(ociPkg.identifier, `ghcr.io/ngrey9/bugsnap-mcp:v${pkg.version}`);
  assert.equal(ociPkg.runtimeHint, 'docker');
  assert.deepEqual(ociPkg.transport, { type: 'stdio' });
  assert.equal('registryBaseUrl' in ociPkg, false);
  assert.equal('version' in ociPkg, false);
  assert.equal('fileSha256' in ociPkg, false);

  const dockerfile = fs.readFileSync(path.join(ROOT, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /^FROM node:24-alpine\b/m);
  assert.ok(dockerfile.includes('io.modelcontextprotocol.server.name="io.github.NGrey9/bugsnap-mcp"'));
  assert.match(dockerfile, /^USER bugsnap\b/m);
  assert.match(dockerfile, /^CMD \["node", "--no-warnings=ExperimentalWarning", "mcp-server\/index\.mjs"\]\s*$/m);

  const dockerignore = fs.readFileSync(path.join(ROOT, '.dockerignore'), 'utf8');
  for (const item of ['.git', '.github', 'docs', 'dist', 'test', 'pro-pack', '*.zip', '.env']) {
    assert.ok(dockerignore.split(/\r?\n/).some((line) => line.trim() === item), `.dockerignore missing ${item}`);
  }

  for (const wfName of ['ghcr.yml', 'mcp-registry-publish.yml']) {
    const yml = fs.readFileSync(path.join(ROOT, '.github', 'workflows', wfName), 'utf8');
    assert.equal(yml.includes('\t'), false, `${wfName} must not contain tabs`);
    assert.match(yml, /\bworkflow_dispatch:/);
    const uses = [...yml.matchAll(/^\s*uses:\s*([^\s#]+)/gm)].map((m) => m[1]);
    assert.ok(uses.length >= 3, `${wfName} expected >= 3 pinned actions`);
    for (const ref of uses) {
      assert.match(ref, /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[0-9a-f]{40}$/, `Unpinned action in ${wfName}: ${ref}`);
    }
  }
});

test('1200x630 docs/og-card.png, OG/Twitter meta tags, llms.txt, robots.txt, sitemap.xml & VeriStack 8-server footer bar', () => {
  const pngBuf = fs.readFileSync(path.join(DOCS_DIR, 'og-card.png'));
  assert.equal(pngBuf.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', 'docs/og-card.png missing PNG signature');
  assert.equal(pngBuf.readUInt32BE(16), 1200, 'docs/og-card.png width must be 1200');
  assert.equal(pngBuf.readUInt32BE(20), 630, 'docs/og-card.png height must be 630');

  const indexHtml = fs.readFileSync(path.join(DOCS_DIR, 'index.html'), 'utf8');
  for (const token of [
    '<meta property="og:title"',
    '<meta property="og:description"',
    '<meta property="og:image" content="https://ngrey9.github.io/bugsnap-mcp/og-card.png" />',
    '<meta property="og:url" content="https://ngrey9.github.io/bugsnap-mcp/" />',
    '<meta property="og:type" content="website" />',
    '<meta name="twitter:card" content="summary_large_image" />',
    '<meta name="twitter:image" content="https://ngrey9.github.io/bugsnap-mcp/og-card.png" />',
    'VeriStack Studio &mdash; 8 Active Official MCP Registry Servers',
    'https://ngrey9.github.io/veristack-studio/',
    'https://ngrey9.github.io/veristack-studio/#mcp-bundle',
    'https://ngrey9.github.io/burnclamp/',
    'https://ngrey9.github.io/pinfence/',
    'https://ngrey9.github.io/hookguard/',
    'https://ngrey9.github.io/rowfence/'
  ]) {
    assert.ok(indexHtml.includes(token), `docs/index.html missing ${token}`);
  }
  for (const m of indexHtml.matchAll(/<a\b[^>]*target="_blank"[^>]*>/g)) {
    assert.match(m[0], /\brel="[^"]*noopener[^"]*noreferrer[^"]*"/, `target="_blank" link missing rel="noopener noreferrer": ${m[0]}`);
  }

  const readmeMd = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  for (const token of [
    'VeriStack Studio — 8 Active Official MCP Registry Servers',
    'https://ngrey9.github.io/veristack-studio/',
    'https://ngrey9.github.io/burnclamp/',
    'https://ngrey9.github.io/pinfence/',
    'https://ngrey9.github.io/hookguard/',
    'https://ngrey9.github.io/rowfence/',
    POLAR_ALL_IN_ONE_BUNDLE
  ]) {
    assert.ok(readmeMd.includes(token), `README.md missing ${token}`);
  }

  const robots = fs.readFileSync(path.join(DOCS_DIR, 'robots.txt'), 'utf8');
  assert.match(robots, /Allow:\s*\//);
  assert.ok(robots.includes('Sitemap: https://ngrey9.github.io/bugsnap-mcp/sitemap.xml'));

  const sitemap = fs.readFileSync(path.join(DOCS_DIR, 'sitemap.xml'), 'utf8');
  const locs = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  assert.equal(locs.length, 5);
  for (const loc of locs) {
    assert.ok(loc.startsWith('https://ngrey9.github.io/bugsnap-mcp/'), `Unexpected sitemap loc: ${loc}`);
    const rel = loc.slice('https://ngrey9.github.io/bugsnap-mcp/'.length) || 'index.html';
    assert.ok(fs.existsSync(path.join(DOCS_DIR, rel)), `sitemap.xml references missing docs/${rel}`);
  }

  const llms = fs.readFileSync(path.join(DOCS_DIR, 'llms.txt'), 'utf8');
  for (const token of [
    'io.github.NGrey9/bugsnap-mcp',
    'ghcr.io/ngrey9/bugsnap-mcp:v1.0.0',
    'https://github.com/NGrey9/bugsnap-mcp',
    'https://ngrey9.github.io/bugsnap-mcp/',
    POLAR_BUGSNAP_INDIE,
    POLAR_BUGSNAP_TEAM,
    POLAR_ALL_IN_ONE_BUNDLE
  ]) {
    assert.ok(llms.includes(token), `docs/llms.txt missing ${token}`);
  }
});
