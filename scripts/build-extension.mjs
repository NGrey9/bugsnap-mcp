#!/usr/bin/env node
/**
 * BugSnap MCP — Extension Sync, Manifest Validator & POSIX ZIP Builder
 *
 * 1. Syncs canonical core/{schema,redactor,formatter}.mjs -> extension/vendor/
 * 2. Strictly validates extension/manifest.json for Chrome Web Store MV3 compliance
 * 3. Packages dist/bugsnap-mcp-v1.0.0.zip with POSIX forward-slash paths (CWS-ready)
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const CORE_DIR = path.join(ROOT, 'core');
const EXT_DIR = path.join(ROOT, 'extension');
const VENDOR_DIR = path.join(EXT_DIR, 'vendor');
const DIST_DIR = path.join(ROOT, 'dist');

const CORE_FILES_TO_SYNC = ['schema.mjs', 'redactor.mjs', 'formatter.mjs'];
const ALLOWED_PERMISSIONS = new Set(['activeTab', 'storage', 'scripting']);

// 1. Sync canonical core modules into extension/vendor/
fs.mkdirSync(VENDOR_DIR, { recursive: true });
for (const file of CORE_FILES_TO_SYNC) {
  const src = path.join(CORE_DIR, file);
  const dst = path.join(VENDOR_DIR, file);
  fs.copyFileSync(src, dst);
}
console.log(`Synced ${CORE_FILES_TO_SYNC.length} core modules into extension/vendor/`);

// 2. Validate manifest.json strictly
const manifestPath = path.join(EXT_DIR, 'manifest.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

if (manifest.manifest_version !== 3) {
  throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
}
if (manifest.host_permissions && manifest.host_permissions.length > 0) {
  throw new Error(`host_permissions must be omitted for minimal CWS compliance, found: ${JSON.stringify(manifest.host_permissions)}`);
}
const perms = Array.isArray(manifest.permissions) ? manifest.permissions : [];
for (const p of perms) {
  if (!ALLOWED_PERMISSIONS.has(p)) {
    throw new Error(`Disallowed permission in manifest.json: ${p}`);
  }
}
if (perms.includes('cookies') || JSON.stringify(manifest).includes('<all_urls>')) {
  throw new Error('Manifest violates minimal permission policy (cookies or <all_urls> detected)');
}

for (const iconRel of Object.values(manifest.icons || {})) {
  const full = path.join(EXT_DIR, String(iconRel));
  if (!fs.existsSync(full)) {
    throw new Error(`Missing icon referenced in manifest.json: ${iconRel}`);
  }
}

// 3. Collect all extension files recursively (sorted deterministically)
function walkFiles(dir, baseDir) {
  /** @type {Array<{ relPosix: string, absPath: string }>} */
  const entries = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const absPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      entries.push(...walkFiles(absPath, baseDir));
    } else if (entry.isFile()) {
      const relPosix = path.relative(baseDir, absPath).split(path.sep).join('/');
      entries.push({ relPosix, absPath });
    }
  }
  return entries.sort((a, b) => a.relPosix.localeCompare(b.relPosix));
}

// Pure Node.js standard ZIP archive writer (POSIX paths, Deflate level 9, valid CRC32)
const CRC_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    tbl[n] = c >>> 0;
  }
  return tbl;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function buildZipBuffer(files) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // Fixed DOS timestamp for deterministic reproducible builds (2026-12-26 00:00:00)
  const dosTime = 0;
  const dosDate = ((2026 - 1980) << 9) | (12 << 5) | 26;

  for (const { relPosix, absPath } of files) {
    const nameBuf = Buffer.from(relPosix, 'utf8');
    const rawData = fs.readFileSync(absPath);
    const compressed = zlib.deflateRawSync(rawData, { level: 9 });
    const checksum = crc32(rawData);

    // Local file header (30 bytes + name)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8); // deflate
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(rawData.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    // Central directory header (46 bytes + name)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4); // version made by
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8
    centralHeader.writeUInt16LE(8, 10); // deflate
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(rawData.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

const files = walkFiles(EXT_DIR, EXT_DIR);
fs.mkdirSync(DIST_DIR, { recursive: true });
const zipName = `bugsnap-mcp-v${manifest.version}.zip`;
const zipPath = path.join(DIST_DIR, zipName);
const zipBuffer = buildZipBuffer(files);
fs.writeFileSync(zipPath, zipBuffer);

console.log(`Built ${path.relative(ROOT, zipPath)} (${zipBuffer.length} bytes, ${files.length} files)`);
for (const f of files) {
  console.log(`  - ${f.relPosix}`);
}
