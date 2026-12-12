/** A small zip writer (stored, no compression): enough to hand back a folder of fixed configs. */
const TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(data: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < data.length; i++) c = TABLE[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** A file name safe to put in an archive: no folders that climb out, no drive letters. */
export function safeName(name: string): string {
  const parts = name.replace(/\\/g, "/").split("/").filter((p) => p && p !== "." && p !== ".." && !/^[A-Za-z]:$/.test(p));
  return parts.join("/") || "file";
}

export function makeZip(files: { name: string; text: string }[]): Uint8Array {
  const enc = new TextEncoder();
  const used = new Set<string>();
  const entries = files.map((f) => {
    let name = safeName(f.name);
    for (let i = 2; used.has(name); i++) name = safeName(f.name).replace(/(\.[^./]+)?$/, `-${i}$1`);
    used.add(name);
    return { name: enc.encode(name), data: enc.encode(f.text) };
  });
  const chunks: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  const u16 = (v: number) => [v & 255, (v >>> 8) & 255];
  const u32 = (v: number) => [v & 255, (v >>> 8) & 255, (v >>> 16) & 255, (v >>> 24) & 255];
  // 1980-01-01 00:00: the archive carries no date, so two runs give identical bytes.
  const time = [0, 0];
  const date = u16((0 << 9) | (1 << 5) | 1);
  for (const e of entries) {
    const crc = crc32(e.data);
    const head = Uint8Array.from([0x50, 0x4b, 3, 4, ...u16(20), ...u16(0x0800), ...u16(0), ...time, ...date, ...u32(crc), ...u32(e.data.length), ...u32(e.data.length), ...u16(e.name.length), ...u16(0)]);
    chunks.push(head, e.name, e.data);
    central.push(Uint8Array.from([0x50, 0x4b, 1, 2, ...u16(20), ...u16(20), ...u16(0x0800), ...u16(0), ...time, ...date, ...u32(crc), ...u32(e.data.length), ...u32(e.data.length), ...u16(e.name.length), ...u16(0), ...u16(0), ...u16(0), ...u16(0), ...u32(0), ...u32(offset)]), e.name);
    offset += head.length + e.name.length + e.data.length;
  }
  const cdSize = central.reduce((n, c) => n + c.length, 0);
  const end = Uint8Array.from([0x50, 0x4b, 5, 6, ...u16(0), ...u16(0), ...u16(entries.length), ...u16(entries.length), ...u32(cdSize), ...u32(offset), ...u16(0)]);
  const all = [...chunks, ...central, end];
  const out = new Uint8Array(all.reduce((n, c) => n + c.length, 0));
  let p = 0;
  for (const c of all) {
    out.set(c, p);
    p += c.length;
  }
  return out;
}
