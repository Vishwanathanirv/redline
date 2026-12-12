import { describe, expect, it } from "vitest";
import { crc32, makeZip, safeName } from "../src/zip";

describe("zip writer", () => {
  it("computes the standard CRC-32", () => {
    expect(crc32(new TextEncoder().encode("123456789"))).toBe(0xcbf43926);
  });
  it("writes a readable archive: entries, sizes and names round-trip", () => {
    const z = makeZip([
      { name: "nginx.conf", text: "server_tokens off;\n" },
      { name: "deploy/app.yaml", text: "kind: Pod\n" },
    ]);
    const dv = new DataView(z.buffer, z.byteOffset, z.byteLength);
    const eocd = z.length - 22;
    expect(dv.getUint32(eocd, true)).toBe(0x06054b50);
    expect(dv.getUint16(eocd + 10, true)).toBe(2);
    let p = dv.getUint32(eocd + 16, true);
    const names: string[] = [];
    for (let i = 0; i < 2; i++) {
      expect(dv.getUint32(p, true)).toBe(0x02014b50);
      const size = dv.getUint32(p + 24, true);
      const nameLen = dv.getUint16(p + 28, true);
      const local = dv.getUint32(p + 42, true);
      names.push(new TextDecoder().decode(z.subarray(p + 46, p + 46 + nameLen)));
      const lnLen = dv.getUint16(local + 26, true);
      const body = z.subarray(local + 30 + lnLen, local + 30 + lnLen + size);
      expect(crc32(body)).toBe(dv.getUint32(p + 16, true));
      p += 46 + nameLen;
    }
    expect(names).toEqual(["nginx.conf", "deploy/app.yaml"]);
  });
  it("is the same bytes every time and never lets a name climb out", () => {
    expect(makeZip([{ name: "a", text: "x" }])).toEqual(makeZip([{ name: "a", text: "x" }]));
    expect(safeName("../../etc/passwd")).toBe("etc/passwd");
    expect(safeName("C:\\Windows\\x.conf")).toBe("Windows/x.conf");
    expect(safeName("..")).toBe("file");
  });
  it("keeps two files of the same name apart", () => {
    const z = new TextDecoder().decode(makeZip([{ name: "a.conf", text: "1" }, { name: "a.conf", text: "2" }]));
    expect(z).toContain("a-2.conf");
  });
});
