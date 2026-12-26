#!/usr/bin/env node
/**
 * Pure Node.js deterministic PNG icon generator for BugSnap MCP
 * Generates crisp 16x16, 32x32, 48x48, and 128x128 RGBA PNG icons (zero external deps).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ICONS_DIR = path.resolve(__dirname, '..', 'extension', 'icons');
const SIZES = [16, 32, 48, 128];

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

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, 'ascii');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0; // filter None
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0))
  ]);
}

/**
 * Draws the BugSnap MCP icon:
 * - Rounded dark-navy tile (#0b1120 -> #111c33 subtle gradient)
 * - Emerald viewfinder corner brackets (#10b981)
 * - Crisp glowing central bug/MCP node emblem (#34d399 + #818cf8 accent)
 */
function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const radius = size * 0.22;
  const cx = (size - 1) / 2;
  const cy = (size - 1) / 2;

  const setPixel = (x, y, r, g, b, a = 255) => {
    const idx = (y * size + x) * 4;
    rgba[idx] = r;
    rgba[idx + 1] = g;
    rgba[idx + 2] = b;
    rgba[idx + 3] = a;
  };

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      // Signed distance to rounded rectangle
      const dx = Math.max(Math.abs(x - cx) - (size / 2 - radius), 0);
      const dy = Math.max(Math.abs(y - cy) - (size / 2 - radius), 0);
      const distCorner = Math.hypot(dx, dy);

      if (distCorner > radius + 0.5) {
        setPixel(x, y, 0, 0, 0, 0);
        continue;
      }

      const edgeAlpha = distCorner > radius - 0.5 ? Math.round((radius + 0.5 - distCorner) * 255) : 255;

      // Normalized coordinates [-1, 1]
      const nx = (x - cx) / (size / 2);
      const ny = (y - cy) / (size / 2);

      // Base gradient background
      let r = Math.round(11 + (ny + 1) * 7);
      let g = Math.round(18 + (ny + 1) * 10);
      let b = Math.round(34 + (nx + 1) * 14);

      // Outer subtle border
      if (distCorner > radius - Math.max(1.2, size * 0.04)) {
        r = 30;
        g = 48;
        b = 76;
      }

      // Viewfinder corner brackets (emerald #10b981)
      const ax = Math.abs(nx);
      const ay = Math.abs(ny);
      const thickness = size <= 16 ? 0.16 : 0.11;
      const outer = 0.72;
      const innerSpan = 0.36;
      const inHorizBracket = ay >= outer - thickness && ay <= outer && ax >= innerSpan && ax <= outer;
      const inVertBracket = ax >= outer - thickness && ax <= outer && ay >= innerSpan && ay <= outer;
      if (inHorizBracket || inVertBracket) {
        r = 16;
        g = 185;
        b = 129;
      }

      // Central MCP/Bug shield diamond + core dot
      const manhattan = ax + ay;
      const radial = Math.hypot(nx, ny);
      if (radial <= 0.36 && radial >= 0.21) {
        r = 99;
        g = 102;
        b = 241;
      }
      if (radial < 0.21) {
        r = 52;
        g = 211;
        b = 153;
      }
      // Subtle horizontal scan/snap line across bug core on larger icons
      if (size >= 32 && Math.abs(ny) < 0.04 && ax < 0.48 && manhattan < 0.55) {
        r = 236;
        g = 253;
        b = 245;
      }

      setPixel(x, y, r, g, b, Math.max(0, Math.min(255, edgeAlpha)));
    }
  }

  return encodePng(size, size, rgba);
}

fs.mkdirSync(ICONS_DIR, { recursive: true });
for (const size of SIZES) {
  const outPath = path.join(ICONS_DIR, `icon-${size}.png`);
  const png = renderIcon(size);
  fs.writeFileSync(outPath, png);
  console.log(`Generated ${path.relative(process.cwd(), outPath)} (${png.length} bytes)`);
}
