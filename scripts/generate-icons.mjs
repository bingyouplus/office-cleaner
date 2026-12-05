import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

// CRC32 helper for PNG chunks
const crcTable = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  crcTable[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(typeStr, dataBuf) {
  const typeBuf = Buffer.from(typeStr, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(dataBuf.length, 0);
  const crcInput = Buffer.concat([typeBuf, dataBuf]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, dataBuf, crcBuf]);
}

function createRgbaPng(size) {
  const raw = Buffer.alloc(size * (size * 4 + 1));
  const radius = size * 0.22;
  const cx = size / 2;
  const cy = size / 2;

  for (let y = 0; y < size; y++) {
    const rowOffset = y * (size * 4 + 1);
    raw[rowOffset] = 0; // filter type None
    for (let x = 0; x < size; x++) {
      const px = rowOffset + 1 + x * 4;
      // Rounded square mask
      const dx = Math.max(Math.abs(x + 0.5 - cx) - (size / 2 - radius), 0);
      const dy = Math.max(Math.abs(y + 0.5 - cy) - (size / 2 - radius), 0);
      const dist = Math.sqrt(dx * dx + dy * dy);

      if (dist > radius) {
        raw[px] = 0;
        raw[px + 1] = 0;
        raw[px + 2] = 0;
        raw[px + 3] = 0;
        continue;
      }

      // Gradient blue (#2563EB -> #0EA5E9)
      const t = (x + y) / (2 * size);
      let r = Math.round(37 * (1 - t) + 14 * t);
      let g = Math.round(99 * (1 - t) + 165 * t);
      let b = Math.round(235 * (1 - t) + 233 * t);

      // Inner white clean ring / C-drive motif
      const rDist = Math.sqrt((x + 0.5 - cx) ** 2 + (y + 0.5 - cy) ** 2);
      const outerR = size * 0.3;
      const innerR = size * 0.18;
      const angle = Math.atan2(y + 0.5 - cy, x + 0.5 - cx);
      if (rDist >= innerR && rDist <= outerR && Math.abs(angle) > 0.55) {
        r = 255;
        g = 255;
        b = 255;
      }

      raw[px] = r;
      raw[px + 1] = g;
      raw[px + 2] = b;
      raw[px + 3] = 255;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth 8
  ihdr[9] = 6; // color type 6 = RGBA (required by Tauri v2)
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const idat = zlib.deflateSync(raw);
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

  return Buffer.concat([
    sig,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", idat),
    makeChunk("IEND", Buffer.alloc(0)),
  ]);
}

function createIcoFromPngs(entries) {
  // ICONDIR (6 bytes) + ICONDIRENTRY (16 bytes * N) + PNG payloads
  const count = entries.length;
  const header = Buffer.alloc(6 + 16 * count);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type 1 = ICO
  header.writeUInt16LE(count, 4);

  let offset = 6 + 16 * count;
  const payloads = [];

  entries.forEach(({ size, pngBuf }, idx) => {
    const base = 6 + idx * 16;
    header[base] = size >= 256 ? 0 : size;
    header[base + 1] = size >= 256 ? 0 : size;
    header[base + 2] = 0; // palette
    header[base + 3] = 0; // reserved
    header.writeUInt16LE(1, base + 4); // color planes
    header.writeUInt16LE(32, base + 6); // 32 bpp RGBA
    header.writeUInt32LE(pngBuf.length, base + 8);
    header.writeUInt32LE(offset, base + 12);
    offset += pngBuf.length;
    payloads.push(pngBuf);
  });

  return Buffer.concat([header, ...payloads]);
}

const outDir = path.resolve(import.meta.dirname, "../src-tauri/icons");
fs.mkdirSync(outDir, { recursive: true });

const png32 = createRgbaPng(32);
const png128 = createRgbaPng(128);
const png256 = createRgbaPng(256);

fs.writeFileSync(path.join(outDir, "32x32.png"), png32);
fs.writeFileSync(path.join(outDir, "128x128.png"), png128);
fs.writeFileSync(path.join(outDir, "128x128@2x.png"), png256);
fs.writeFileSync(
  path.join(outDir, "icon.ico"),
  createIcoFromPngs([
    { size: 32, pngBuf: png32 },
    { size: 256, pngBuf: png256 },
  ])
);

console.log("Generated RGBA PNGs and icon.ico in src-tauri/icons/");
