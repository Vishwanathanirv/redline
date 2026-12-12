import { describe, expect, it } from "vitest";
import { analyzeStack, STACKS } from "../src";

const by = (id: string) => STACKS.find((s) => s.id === id)!;

describe("sample stacks", () => {
  it("the vulnerable stack shows every kind of cross-file chain it was written for", () => {
    const r = analyzeStack(by("vulnerable-saas").files);
    expect(r.chains.map((c) => c.kind).sort()).toEqual(["bastion-pivot", "host-escape", "internet-to-data", "internet-to-data"]);
    expect(r.grade).toBe("F");
    expect(r.cut.length).toBeGreaterThan(0);
    expect(r.cut.length).toBeLessThanOrEqual(3);
  });
  it("the cluster stack shows a host escape and a service account takeover", () => {
    const kinds = analyzeStack(by("k8s-host-escape").files).chains.map((c) => c.kind).sort();
    expect(kinds).toContain("host-escape");
    expect(kinds).toContain("rbac-pivot");
  });
  it("the hardened baseline has no findings and no chains", () => {
    const r = analyzeStack(by("hardened-baseline").files);
    expect(r.reports.flatMap((x) => x.findings.map((f) => `${x.name}:${f.rule}`))).toEqual([]);
    expect(r.reports.flatMap((x) => x.errors)).toEqual([]);
    expect(r.chains).toEqual([]);
    expect(r.score).toBe(100);
  });
});
