import { minimalCut, type StackFile, type StackReport } from "./stack";

/** A snapshot of what is already known, so a check can fail only on what is new. */
export type Baseline = { version: 1; items: string[] };

const norm = (s: string) => s.replace(/\s+/g, " ").trim();

/**
 * One fingerprint per finding: the file, the rule and the text of the line, not its number, so
 * moving code around does not make an old finding look new. The same text twice gets a count.
 */
function prints(stack: StackReport, files: StackFile[]): { finding?: [string, number]; chain?: string; key: string }[] {
  const seen = new Map<string, number>();
  const out: { finding?: [string, number]; chain?: string; key: string }[] = [];
  for (const r of stack.reports) {
    const lines = (files.find((f) => f.name === r.name)?.text ?? "").split(/\r?\n/);
    r.findings.forEach((f, i) => {
      const base = `${r.name.replace(/\\/g, "/")}|${f.rule}|${norm(lines[f.line - 1] ?? "")}`;
      const n = (seen.get(base) ?? 0) + 1;
      seen.set(base, n);
      out.push({ finding: [r.name, i], key: `${base}|${n}` });
    });
  }
  for (const c of stack.chains) out.push({ chain: c.id, key: `chain|${c.kind}|${c.hops.map((h) => norm(h.label)).join(">")}` });
  return out;
}

export function makeBaseline(stack: StackReport, files: StackFile[]): Baseline {
  return { version: 1, items: [...new Set(prints(stack, files).map((p) => p.key))].sort() };
}

export function parseBaseline(text: string): Baseline {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error("The baseline is not valid JSON.");
  }
  const b = v as Partial<Baseline>;
  if (b?.version !== 1 || !Array.isArray(b.items) || b.items.some((x) => typeof x !== "string")) throw new Error("The baseline is not a Redline baseline (version 1).");
  return b as Baseline;
}

/** Removes what the baseline already knows. Returns the rest and how many were left out. */
export function applyBaseline(stack: StackReport, files: StackFile[], baseline: Baseline): { stack: StackReport; known: number } {
  const known = new Set(baseline.items);
  const drop = new Set<string>();
  const dropChain = new Set<string>();
  for (const p of prints(stack, files)) {
    if (!known.has(p.key)) continue;
    if (p.finding) drop.add(`${p.finding[0]}#${p.finding[1]}`);
    else dropChain.add(p.chain!);
  }
  const reports = stack.reports.map((r) => ({ ...r, findings: r.findings.filter((_, i) => !drop.has(`${r.name}#${i}`)) }));
  const chains = stack.chains.filter((c) => !dropChain.has(c.id));
  const { cut, broken } = minimalCut(chains, reports);
  return { stack: { ...stack, reports, chains, cut, broken }, known: drop.size + dropChain.size };
}
