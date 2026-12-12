import { RULE } from "./audit";
import { replaceValue, scanSecrets, type SecretHit } from "./credscan";
import type { StackFile, StackReport } from "./stack";
import { toSarif } from "./sarif";
import { verifyCommands } from "./verify";
import { KIND_NAME } from "./audit";
import type { Severity } from "./types";

/** Builds a function that hides every credential found in the given files from any text. */
export function makeScrub(files: StackFile[]): (s: string) => string {
  const hits: SecretHit[] = files.flatMap((f) => scanSecrets(f.text));
  const values = [...new Set(hits.map((h) => h.value))].filter(Boolean).sort((a, b) => b.length - a.length);
  const masked = new Map(hits.map((h) => [h.value, h.kind === "Private key" ? "[private key removed]" : h.masked]));
  return (s) => {
    let out = s;
    for (const v of values) out = replaceValue(out, v, masked.get(v)!);
    return out;
  };
}

const ORDER: Severity[] = ["critical", "high", "medium", "low"];
const esc = (s: string) => s.replace(/\|/g, "\\|");

/** A Markdown audit report. Credentials are masked, so it can be pasted into a ticket or chat. */
export function toMarkdown(stack: StackReport, files: StackFile[], title = "Redline audit"): string {
  const scrub = makeScrub(files);
  const L: string[] = [`# ${title}`, "", `Score ${stack.score}/100, grade ${stack.grade}. ${stack.reports.reduce((n, r) => n + r.findings.length, 0)} findings in ${stack.reports.length} files, ${stack.chains.length} attack chains.`, ""];
  if (stack.chains.length) {
    L.push("## Attack chains", "");
    for (const c of stack.chains) {
      L.push(`### ${c.severity.toUpperCase()}: ${c.title}`, "");
      c.hops.forEach((h, i) => L.push(`${i + 1}. ${h.label} (${h.file}:${h.line})`));
      if (c.pivot !== undefined) L.push("", `Pivot risk: ${c.pivot}/100.`);
      L.push("");
    }
    if (stack.cut.length) {
      L.push("## Fix these first", "");
      stack.cut.forEach((s, i) => L.push(`${i + 1}. ${s.link.what} (${s.link.file}:${s.link.line})${s.link.rule ? ` [${s.link.rule}]` : ""}${s.fixable ? ", Redline can apply it" : ""}`));
      L.push("", `These ${stack.cut.length} changes break ${stack.broken} of ${stack.chains.length} chains.`, "");
    }
  }
  for (const r of stack.reports) {
    L.push(`## ${r.name}`, "", r.kind ? `${KIND_NAME[r.kind]}, score ${r.score}/100, grade ${r.grade}.` : "Not recognised as a config file.", "");
    for (const e of r.errors) L.push(`- Could not read: ${e}`);
    if (r.findings.length) {
      L.push("| Line | Severity | Rule | What |", "| --- | --- | --- | --- |");
      for (const f of [...r.findings].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || a.line - b.line)) L.push(`| ${f.line} | ${f.severity} | ${f.rule} | ${esc(f.message)} Fix: ${esc(RULE[f.rule]?.fix ?? "")} |`);
      L.push("");
    }
    if (r.suppressed?.length) L.push(`${r.suppressed.length} findings accepted: ${r.suppressed.map((s) => `${s.rule} line ${s.line}${s.reason ? ` (${s.reason})` : ""}`).join(", ")}.`, "");
    if (r.kind) L.push("Check a patched copy: " + verifyCommands(r.kind, r.name).map((c) => `\`${c}\``).join(" and "), "");
  }
  const refs = new Map<string, string>();
  for (const r of stack.reports) for (const f of r.findings) for (const x of RULE[f.rule]?.refs ?? []) refs.set(x.label, x.url);
  if (refs.size) {
    L.push("## References", "");
    for (const [label, url] of refs) L.push(`- [${label}](${url})`);
    L.push("");
  }
  return scrub(L.join("\n"));
}

/** SARIF for GitHub code scanning, with chains as extra results and every credential masked. */
export function sarifFor(stack: StackReport, files: StackFile[], version = "1.0.0") {
  const scrub = makeScrub(files);
  const sarif = toSarif(stack.reports, version);
  const run = sarif.runs[0] as { tool: { driver: { rules: unknown[] } }; results: unknown[] };
  const used = new Set(stack.chains.map((c) => c.kind));
  const TITLE = { "host-escape": "Host escape chain", "internet-to-data": "Internet to data chain", "bastion-pivot": "Bastion pivot chain", "rbac-pivot": "Service account takeover chain" } as const;
  for (const k of used) run.tool.driver.rules.push({ id: `RL-CHAIN-${k.toUpperCase()}`, name: TITLE[k].replace(/\W+/g, ""), shortDescription: { text: TITLE[k] }, defaultConfiguration: { level: "error" }, properties: { "security-severity": "9.5", tags: ["security", "chain"] } });
  for (const c of stack.chains) {
    const loc = (h: { file: string; line: number }) => ({ physicalLocation: { artifactLocation: { uri: h.file.replace(/\\/g, "/").replace(/^\.\//, "") }, region: { startLine: Math.max(1, h.line) } } });
    run.results.push({
      ruleId: `RL-CHAIN-${c.kind.toUpperCase()}`, level: "error",
      message: { text: `${c.title}: ${c.hops.map((h) => h.label).join(" > ")}` },
      locations: [loc(c.hops[0])],
      relatedLocations: c.hops.slice(1).map((h, i) => ({ id: i + 1, message: { text: h.label }, ...loc(h) })),
      properties: { severity: c.severity },
    });
  }
  // Scrub the string values, not the JSON text: a short secret must not rewrite keys or escapes.
  const walk = (v: unknown): unknown => (typeof v === "string" ? scrub(v) : Array.isArray(v) ? v.map(walk) : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)])) : v);
  return walk(sarif) as typeof sarif;
}

/** One cell of a CSV, safe for a spreadsheet: a value that starts like a formula is made plain text. */
export function csvCell(v: string | number): string {
  let s = String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Findings as CSV, with every credential masked and every cell safe to open in a spreadsheet. */
export function toCsv(stack: StackReport, files: StackFile[]): string {
  const scrub = makeScrub(files);
  const rows = [["file", "line", "severity", "rule", "message"]];
  for (const r of stack.reports) for (const f of r.findings) rows.push([r.name, String(f.line), f.severity, f.rule, f.message]);
  for (const c of stack.chains) rows.push([c.hops[0]?.file ?? "", String(c.hops[0]?.line ?? 0), c.severity, c.id.split(":")[0], c.title]);
  return scrub(rows.map((r) => r.map(csvCell).join(",")).join("\n")) + "\n";
}
