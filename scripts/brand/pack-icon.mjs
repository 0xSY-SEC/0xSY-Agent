// PNG → ICO / ICNS 封包（零依赖，PNG 直接内嵌：ICO 需要 Vista+，ICNS 需要 10.7+，均满足）。
// 用法：node scripts/brand/pack-icon.mjs ico <out.ico> <png16> <png32> ...   尺寸从文件名解析
//       node scripts/brand/pack-icon.mjs icns <out.icns> <png128> <png256> ...
import fs from "node:fs";

const [, , format, outFile, ...pngFiles] = process.argv;
const sizeOf = (file) => Number(file.match(/(\d+)\.png$/)?.[1] ?? 0);
const entries = pngFiles
  .map((file) => ({ size: sizeOf(file), buf: fs.readFileSync(file) }))
  .filter((e) => e.size > 0 && e.buf.length > 0)
  .sort((a, b) => a.size - b.size);

if (format === "ico") {
  // ICONDIR(6B) + 每图 ICONDIRENTRY(16B) + PNG 数据。256 记 0。
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(entries.length, 4);
  const dir = Buffer.alloc(16 * entries.length);
  let offset = 6 + dir.length;
  entries.forEach((e, i) => {
    const o = i * 16;
    dir.writeUInt8(e.size >= 256 ? 0 : e.size, o);
    dir.writeUInt8(e.size >= 256 ? 0 : e.size, o + 1);
    dir.writeUInt8(0, o + 2);
    dir.writeUInt8(0, o + 3);
    dir.writeUInt16LE(1, o + 4);
    dir.writeUInt16LE(32, o + 6);
    dir.writeUInt32LE(e.buf.length, o + 8);
    dir.writeUInt32LE(offset, o + 12);
    offset += e.buf.length;
  });
  fs.writeFileSync(outFile, Buffer.concat([header, dir, ...entries.map((e) => e.buf)]));
  console.log("ico", outFile, entries.map((e) => e.size).join(","));
} else if (format === "icns") {
  // 'icns' + 总长；条目 = 类型(4B) + 长度(4B) + PNG。icp4=16 icp5=32 ic07=128 ic08=256 ic09=512 ic10=1024
  const typeOf = (size) =>
    ({ 16: "icp4", 32: "icp5", 128: "ic07", 256: "ic08", 512: "ic09", 1024: "ic10" })[size] ?? null;
  const parts = [];
  for (const e of entries) {
    const type = typeOf(e.size);
    if (!type) continue;
    const head = Buffer.alloc(8);
    head.write(type, 0, "ascii");
    head.writeUInt32BE(8 + e.buf.length, 4);
    parts.push(head, e.buf);
  }
  const total = parts.reduce((n, p) => n + p.length, 8);
  const head = Buffer.alloc(8);
  head.write("icns", 0, "ascii");
  head.writeUInt32BE(total, 4);
  fs.writeFileSync(outFile, Buffer.concat([head, ...parts]));
  console.log("icns", outFile, entries.map((e) => `${e.size}:${typeOf(e.size)}`).join(","));
} else {
  console.error("format 必须是 ico 或 icns");
  process.exit(1);
}
