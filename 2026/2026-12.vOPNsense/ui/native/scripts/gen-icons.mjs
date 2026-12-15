// Requirements: GUI-001, DEV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42adbbff-42f0-4c50-8984-58ff253c0e23
// Generates the application icons listed in tauri.conf.json (icons/*.png and
// icons/icon.ico) procedurally: a blue rounded square with a white shield
// outline and a green status dot. Run `node ui/native/scripts/gen-icons.mjs`
// after changing the design; the generated files are committed so builds
// need no image tooling.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';

const out = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'icons');

const CRC_TABLE = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
function png(size, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

/** Signed distance helpers in unit coordinates (0..1). */
function roundedSquare(x, y, r) {
  const dx = Math.max(Math.abs(x - 0.5) - (0.5 - r), 0);
  const dy = Math.max(Math.abs(y - 0.5) - (0.5 - r), 0);
  return Math.hypot(dx, dy) <= r;
}
function inShield(x, y, inset) {
  const top = 0.2 + inset;
  const bottom = 0.84 - inset;
  const half = 0.3 - inset;
  if (y < top || y > bottom) return false;
  const t = (y - top) / (bottom - top);
  const w = t < 0.5 ? half : half * Math.cos(((t - 0.5) / 0.5) * (Math.PI / 2));
  return Math.abs(x - 0.5) <= w;
}

function draw(size) {
  const px = Buffer.alloc(size * size * 4);
  const ss = 4; // supersampling
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let acc = [0, 0, 0, 0];
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const u = (x + (sx + 0.5) / ss) / size;
          const v = (y + (sy + 0.5) / ss) / size;
          let c = null;
          if (roundedSquare(u, v, 0.18)) {
            c = [0x21, 0x6e, 0xd8, 255];
            if (inShield(u, v, 0) && !inShield(u, v, 0.06)) c = [255, 255, 255, 255];
            if (Math.hypot(u - 0.5, v - 0.5) <= 0.1) c = [0x2e, 0xa0, 0x43, 255];
          }
          if (c) acc = acc.map((a, i) => a + c[i]);
        }
      }
      const n = ss * ss;
      const alpha = acc[3] / n;
      const i = (y * size + x) * 4;
      if (alpha > 0) {
        px[i] = Math.round((acc[0] / n) * (255 / alpha));
        px[i + 1] = Math.round((acc[1] / n) * (255 / alpha));
        px[i + 2] = Math.round((acc[2] / n) * (255 / alpha));
      }
      px[i + 3] = Math.round(alpha);
    }
  }
  return png(size, px);
}

function ico(images) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(images.length, 4);
  const dir = Buffer.alloc(16 * images.length);
  let offset = 6 + dir.length;
  images.forEach(({ size, data }, k) => {
    const o = k * 16;
    dir[o] = size >= 256 ? 0 : size;
    dir[o + 1] = size >= 256 ? 0 : size;
    dir.writeUInt16LE(1, o + 4); // planes
    dir.writeUInt16LE(32, o + 6); // bpp
    dir.writeUInt32LE(data.length, o + 8);
    dir.writeUInt32LE(offset, o + 12);
    offset += data.length;
  });
  return Buffer.concat([header, dir, ...images.map((i) => i.data)]);
}

mkdirSync(out, { recursive: true });
const sizes = { '32x32.png': 32, '128x128.png': 128, 'icon.png': 256 };
const made = {};
for (const [name, size] of Object.entries(sizes)) {
  made[size] = draw(size);
  writeFileSync(join(out, name), made[size]);
}
writeFileSync(join(out, 'icon.ico'), ico([16, 32, 48, 256].map((s) => ({ size: s, data: made[s] ?? draw(s) }))));
process.stdout.write(`icons written to ${out}\n`);
