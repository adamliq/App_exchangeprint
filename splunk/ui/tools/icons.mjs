#!/usr/bin/env node
// Draws the app icons (static/appIcon*.png, 36 and 72 px) deterministically: a rounded square
// with an envelope whose flap carries a fingerprint-like arc. Regenerate with `node tools/icons.mjs`.
import { writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(dirname(fileURLToPath(import.meta.url)));
const out = join(here, "..", "app", "exchangeprint", "static");

function crc32(buf) {
  let c, crc = 0xffffffff;
  for (let n = 0; n < buf.length; n++) {
    c = (crc ^ buf[n]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}
export function png(size, pixel) {
  const raw = Buffer.alloc((4 * size + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (4 * size + 1)] = 0;
    for (let x = 0; x < size; x++) raw.set(pixel(x, y, size), y * (4 * size + 1) + 1 + 4 * x);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4); ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw, { level: 9 })), chunk("IEND", Buffer.alloc(0))]);
}

/** Is a point of the unit square on the glyph: an envelope outline, its flap, and two arcs below it. */
function envelope(u, v) {
  const x = Math.abs(u - 0.5), y = v - 0.5, line = 0.03;
  if (x > 0.34 || Math.abs(y) > 0.25) return false;
  if (x > 0.34 - 2 * line || Math.abs(y) > 0.25 - 2 * line) return true;
  const flap = -0.22 + (0.34 - x) * 0.75;                 // the flap's edge, lowest in the middle
  if (Math.abs(y - flap) < line * 1.25) return true;
  const d = Math.hypot(x, y - 0.21);                       // fingerprint-like arcs in the lower half
  return y > flap + 3 * line && [0.05, 0.115].some((r) => Math.abs(d - r) < line * 0.75);
}

function icon(bg, fg) {
  return (x, y, s) => {
    // 4x supersampling for smooth edges
    let cov = 0, ink = 0;
    for (let sy = 0; sy < 4; sy++) for (let sx = 0; sx < 4; sx++) {
      const u = (x + (sx + 0.5) / 4) / s, v = (y + (sy + 0.5) / 4) / s;
      const r = 0.2, dx = Math.max(0, Math.abs(u - 0.5) - (0.5 - r)), dy = Math.max(0, Math.abs(v - 0.5) - (0.5 - r));
      if (dx * dx + dy * dy > r * r) continue;
      cov++;
      if (envelope(u, v)) ink++;
    }
    const a = cov / 16, t = cov ? ink / cov : 0;
    return [0, 1, 2].map((i) => Math.round(bg[i] * (1 - t) + fg[i] * t)).concat([Math.round(255 * a)]);
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const blue = [27, 100, 190], white = [255, 255, 255], dark = [40, 40, 40];
  writeFileSync(join(out, "appIcon.png"), png(36, icon(blue, white)));
  writeFileSync(join(out, "appIcon_2x.png"), png(72, icon(blue, white)));
  writeFileSync(join(out, "appIconAlt.png"), png(36, icon(white, dark)));
  writeFileSync(join(out, "appIconAlt_2x.png"), png(72, icon(white, dark)));
  console.log(`icons written to ${out}`);
}
