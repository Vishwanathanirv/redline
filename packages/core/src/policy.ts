import { parse } from "yaml";
import { grade } from "./audit";
import { SEVERITY_RANK, type FileReport, type Severity, type Suppressed } from "./types";

export type Policy = {
  /** Rules that are off everywhere. */
  disable: string[];
  /** Accepted risks: a rule, optionally limited to files whose name ends with or matches \`file\`. */
  ignore: { rule: string; file?: string; reason?: string }[];
  /** Change a rule's severity. */
  severity: Record<string, Severity>;
  /** The lowest severity that fails a CI run. */
  failOn?: Severity;
  /** Ignores without a reason are not honoured. */
  requireReason: boolean;
};

export const EMPTY_POLICY: Policy = { disable: [], ignore: [], severity: {}, requireReason: false };
const SEVS = new Set(["low", "medium", "high", "critical"]);
const ID = /^(?:[A-Z][A-Z0-9]{1,4}\d{3}|CH-[A-Z]+)$/;

/** Reads a \`.redline.yaml\`. Anything unclear is reported, never guessed at. */
export function parsePolicy(text: string): { policy: Policy; errors: string[] } {
  const policy: Policy = { disable: [], ignore: [], severity: {}, requireReason: false };
  const errors: string[] = [];
  let doc: unknown;
  try {
    doc = parse(text);
  } catch (e) {
    return { policy, errors: [`Not valid YAML: ${(e as Error).message.split("\n")[0]}`] };
  }
  if (doc === null || doc === undefined) return { policy, errors };
  if (typeof doc !== "object" || Array.isArray(doc)) return { policy, errors: ["The policy must be a map."] };
  const d = doc as Record<string, unknown>;
  for (const k of Object.keys(d)) if (!["version", "disable", "ignore", "severity", "failOn", "requireReason"].includes(k)) errors.push(`Unknown key \`${k}\`.`);
  if (d.disable !== undefined) {
    if (!Array.isArray(d.disable)) errors.push("`disable` must be a list of rule ids.");
    else for (const r of d.disable) {
      if (typeof r === "string" && ID.test(r)) policy.disable.push(r);
      else errors.push(`\`${String(r)}\` is not a rule id.`);
    }
  }
  if (d.ignore !== undefined) {
    if (!Array.isArray(d.ignore)) errors.push("`ignore` must be a list.");
    else for (const it of d.ignore) {
      const o = it as { rule?: unknown; file?: unknown; reason?: unknown };
      if (typeof o?.rule !== "string" || !ID.test(o.rule)) errors.push(`An ignore entry needs a rule id (got \`${String(o?.rule)}\`).`);
      else policy.ignore.push({ rule: o.rule, file: typeof o.file === "string" ? o.file : undefined, reason: typeof o.reason === "string" ? o.reason : undefined });
    }
  }
  if (d.severity !== undefined) {
    if (typeof d.severity !== "object" || d.severity === null || Array.isArray(d.severity)) errors.push("`severity` must map rule ids to a level.");
    else for (const [r, v] of Object.entries(d.severity)) {
      if (ID.test(r) && SEVS.has(String(v))) policy.severity[r] = v as Severity;
      else errors.push(`\`${r}: ${String(v)}\` is not a rule id with low, medium, high or critical.`);
    }
  }
  if (d.failOn !== undefined) {
    if (SEVS.has(String(d.failOn))) policy.failOn = d.failOn as Severity;
    else errors.push("`failOn` must be low, medium, high or critical.");
  }
  if (d.requireReason !== undefined) policy.requireReason = d.requireReason === true;
  return { policy, errors };
}

export const DEFAULT_POLICY_TEXT = `# .redline.yaml
version: 1
# Turn a rule off everywhere.
disable: []
# Accept a risk, with the reason it is accepted.
ignore:
  - rule: K8S012
    file: legacy-sidecar.yaml
    reason: "vendor sidecar needs the API token"
# Change how serious a rule is for your team.
severity:
  DC010: medium
# The lowest level that fails a CI run.
failOn: high
requireReason: true
`;

export type Ignore = { rules: Set<string> | "all"; reason?: string; line: number; target: number; wholeFile: boolean };

/**
 * Inline suppressions: \`# redline-ignore: K8S014 reason="legacy vendor sidecar"\`. On a line of its
 * own it covers the next line; after code it covers that line. \`redline-ignore-file\` covers all.
 */
export function inlineIgnores(text: string): Ignore[] {
  const out: Ignore[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    // Linear: find the marker, then split what follows with plain string operations.
    if (raw.length > 2000) return;
    const at = raw.search(/(?:#|\/\/)[ \t]*redline-ignore/i);
    if (at < 0) return;
    const head = /^(?:#|\/\/)[ \t]*redline-ignore(-file)?(?![A-Za-z0-9_-])/i.exec(raw.slice(at));
    if (!head) return;
    let rest = raw.slice(at + head[0].length);
    let reason: string | undefined;
    const r = rest.search(/reason[ \t]*=/i);
    if (r >= 0) {
      const q = /^reason[ \t]*=[ \t]*"([^"]*)"[ \t]*$/i.exec(rest.slice(r));
      if (!q) return;
      reason = q[1];
      rest = rest.slice(0, r);
    }
    rest = rest.replace(/^[ \t]*:?/, "");
    if (!/^[A-Za-z0-9,\- \t]*$/.test(rest)) return;
    const m = [raw, head[1], rest, reason];
    const ids = (m[2] ?? "").split(/[\s,]+/).filter((x) => ID.test(x.toUpperCase())).map((x) => x.toUpperCase());
    const standalone = /^\s*(#|\/\/)/.test(raw);
    let target = i + 1;
    if (standalone) {
      target = i + 2;
      while (target <= lines.length && (/^\s*$/.test(lines[target - 1]) || /^\s*(#|\/\/)/.test(lines[target - 1]))) target++;
    }
    out.push({ rules: ids.length ? new Set(ids) : "all", reason: m[3], line: i + 1, target, wholeFile: !!m[1] });
  });
  return out;
}

export const fileMatches = (pattern: string | undefined, name: string) => {
  if (!pattern) return true;
  const n = name.replace(/\\/g, "/");
  if (!pattern.includes("*")) return n === pattern || n.endsWith("/" + pattern);
  const body = pattern
    .replace(/[.+?^${}()|[\]\\]/g, (c) => "\\" + c)
    .replace(/\*\*/g, "<<any>>")
    .replace(/\*/g, "[^/]*")
    .replace(/<<any>>/g, ".*");
  try {
    return new RegExp("^(?:.*/)?" + body + "$").test(n);
  } catch {
    return false;
  }
};

/** Applies the policy and inline ignores to one file's report: hidden findings are listed, not lost. */
export function applyPolicy(report: FileReport, text: string, policy: Policy = EMPTY_POLICY): FileReport {
  const inline = inlineIgnores(text);
  const kept: FileReport["findings"] = [];
  const suppressed: Suppressed[] = [];
  for (const f0 of report.findings) {
    const f = policy.severity[f0.rule] ? { ...f0, severity: policy.severity[f0.rule] } : f0;
    if (policy.disable.includes(f.rule)) {
      suppressed.push({ rule: f.rule, line: f.line, by: "policy", reason: "disabled in the policy" });
      continue;
    }
    const pol = policy.ignore.find((i) => i.rule === f.rule && fileMatches(i.file, report.name) && (!policy.requireReason || i.reason));
    if (pol) {
      suppressed.push({ rule: f.rule, line: f.line, by: "policy", reason: pol.reason });
      continue;
    }
    const inl = inline.find((i) => (i.rules === "all" || i.rules.has(f.rule)) && (i.wholeFile || (f.line <= i.target && (f.endLine ?? f.line) >= i.target)) && (!policy.requireReason || i.reason));
    if (inl) {
      suppressed.push({ rule: f.rule, line: f.line, by: "inline", reason: inl.reason });
      continue;
    }
    kept.push(f);
  }
  return { ...report, findings: kept, suppressed: [...(report.suppressed ?? []), ...suppressed], ...grade(kept) };
}

/** Does any finding reach the policy's failOn level? Defaults to high. */
export function failing(reports: FileReport[], policy: Policy = EMPTY_POLICY): boolean {
  const at = SEVERITY_RANK[policy.failOn ?? "high"];
  return reports.some((r) => r.findings.some((f) => SEVERITY_RANK[f.severity] >= at));
}
