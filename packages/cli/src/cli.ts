import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { analyzeStack, applyBaseline, applyEdits, makeBaseline, parseBaseline, detect, EMPTY_POLICY, fix, KIND_NAME, NOT_CONFIG, parsePolicy, RULE, SEVERITY_RANK, sarifFor, toMarkdown, unifiedDiff, type FileReport, type Policy, type Severity, type StackFile, type StackReport } from "@redline/core";

const HELP = `Redline: audits Dockerfiles, Docker Compose, Kubernetes, nginx and sshd configs.

Usage: redline [paths...] [options]

Paths can be files or folders (default: the current folder). Folders are searched for
files Redline understands; node_modules, .git and build folders are skipped.

Options:
  --format <text|json|sarif|markdown>   Output format (default: text)
  --policy <file>              A .redline.yaml (default: .redline.yaml in the current folder, if any)
  --output <file>              Write the report to a file instead of the terminal
  --fail-on <severity>         Exit with code 1 if anything this severe or worse is found:
                               low, medium, high (default; or the policy's failOn), critical, or never
  --write-baseline <file>      Save what is found now as known, then exit 0
  --baseline <file>            Report and fail only on what is not in that file
  --fix                        Apply the safe automatic fixes to the files in place
  --diff                       Print the fixes as a patch instead of applying them
  -h, --help                   Show this help
`;

const SKIP = new Set(["node_modules", ".git", "dist", "build", ".next", "vendor", ".venv", "venv", "target", "coverage"]);

function collect(p: string, out: string[]) {
  const st = statSync(p);
  if (st.isFile()) return void out.push(p);
  for (const e of readdirSync(p, { withFileTypes: true })) {
    if (e.isDirectory()) {
      if (!SKIP.has(e.name)) collect(path.join(p, e.name), out);
    } else if (e.isFile()) {
      const f = path.join(p, e.name);
      const n = e.name.toLowerCase();
      const config = /\.ya?ml$|\.conf$|sshd_config/.test(n) || (/dockerfile|containerfile/.test(n) && !NOT_CONFIG.test(n));
      if (config && statSync(f).size < 1_000_000) out.push(f);
    }
  }
}

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code: string, s: string) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const SEV_COLOR: Record<Severity, string> = { critical: "1;31", high: "31", medium: "33", low: "2" };

function text(stack: StackReport) {
  const reports = stack.reports;
  const lines: string[] = [];
  for (const r of reports) {
    lines.push("", `${c("1", r.name)}  ${c("2", KIND_NAME[r.kind!])}  grade ${c("1", r.grade)} (${r.score}/100)`);
    for (const e of r.errors) lines.push(`  ${c("31", "could not read:")} ${e}`);
    if (!r.findings.length && !r.errors.length) lines.push(`  ${c("32", "no problems found")}`);
    for (const f of r.findings) {
      lines.push(`  ${c("2", `${String(f.line).padStart(4)}`)}  ${c(SEV_COLOR[f.severity], f.severity.padEnd(8))} ${c("1", f.rule)} ${RULE[f.rule].title}${f.edits?.length ? c("36", "  [fixable]") : ""}`);
      lines.push(`        ${f.message.replace(/`/g, "")}`);
    }
  }
  if (stack.chains.length) {
    lines.push("", c("1", "Attack chains"));
    for (const ch of stack.chains) {
      lines.push(`  ${c(SEV_COLOR[ch.severity], ch.severity.padEnd(8))} ${ch.title}${ch.pivot !== undefined ? `  pivot risk ${ch.pivot}/100` : ""}`);
      ch.hops.forEach((h, i) => lines.push(`        ${i + 1}. ${h.label}  ${c("2", `${h.file}:${h.line}`)}`));
    }
    if (stack.cut.length) {
      lines.push("", c("1", `Fix these first: ${stack.cut.length} change${stack.cut.length === 1 ? "" : "s"} break ${stack.broken} of ${stack.chains.length} chains`));
      stack.cut.forEach((s, i) => lines.push(`  ${i + 1}. ${s.link.what}  ${c("2", `${s.link.file}:${s.link.line}`)}${s.fixable ? c("36", "  [fixable]") : ""}`));
    }
  }
  const hidden = reports.reduce((n, r) => n + (r.suppressed?.length ?? 0), 0);
  const all = reports.flatMap((r) => r.findings);
  const count = (s: Severity) => all.filter((f) => f.severity === s).length;
  lines.push("", `${reports.length} file${reports.length === 1 ? "" : "s"}, ${all.length} finding${all.length === 1 ? "" : "s"}: ${count("critical")} critical, ${count("high")} high, ${count("medium")} medium, ${count("low")} low. ${all.filter((f) => f.edits?.length).length} can be fixed with --fix.${hidden ? ` ${hidden} accepted by the policy or an inline ignore.` : ""}`);
  return lines.join("\n") + "\n";
}

export function main(argv = process.argv.slice(2)): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: { format: { type: "string", default: "text" }, output: { type: "string" }, policy: { type: "string" }, "fail-on": { type: "string" }, baseline: { type: "string" }, "write-baseline": { type: "string" }, fix: { type: "boolean" }, diff: { type: "boolean" }, help: { type: "boolean", short: "h" } },
  });
  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  let policy: Policy = EMPTY_POLICY;
  const policyPath = values.policy ?? (existsSync(".redline.yaml") ? ".redline.yaml" : undefined);
  if (policyPath) {
    const parsed = parsePolicy(readFileSync(policyPath, "utf8"));
    if (parsed.errors.length) throw new Error(`${policyPath}: ${parsed.errors.join(" ")}`);
    policy = parsed.policy;
  }
  const failOn = values["fail-on"] ?? policy.failOn ?? "high";
  if (!["low", "medium", "high", "critical", "never"].includes(failOn)) throw new Error(`--fail-on must be low, medium, high, critical or never, not "${failOn}".`);
  if (!["text", "json", "sarif", "markdown"].includes(values.format!)) throw new Error(`--format must be text, json, sarif or markdown, not "${values.format}".`);
  if (values.fix && values.diff) throw new Error("Use --fix or --diff, not both.");

  const files: string[] = [];
  for (const p of positionals.length ? positionals : ["."]) collect(p, files);
  const stackFiles: StackFile[] = [];
  const patches: string[] = [];
  for (const f of files) {
    const body = readFileSync(f, "utf8");
    const name = path.relative(process.cwd(), f) || f;
    if (!detect(name, body)) continue;
    let text = body;
    if (values.fix || values.diff) {
      // Fix only what the policy leaves in force, so an accepted risk is never rewritten.
      const live = analyzeStack([{ name, text: body }], { policy }).reports[0];
      const fx = live.suppressed?.length ? { text: applyEdits(body, live.findings.filter((x) => x.edits?.length)).text } : fix(name, body);
      if (fx.text !== body) {
        if (values.diff) patches.push(unifiedDiff(name, body, fx.text));
        else {
          writeFileSync(f, fx.text);
          text = fx.text;
        }
      }
    }
    stackFiles.push({ name, text });
  }
  let stack = analyzeStack(stackFiles, { policy });
  if (values["write-baseline"]) {
    writeFileSync(values["write-baseline"], JSON.stringify(makeBaseline(stack, stackFiles), null, 2) + "\n");
    process.stderr.write(`redline: saved ${makeBaseline(stack, stackFiles).items.length} known items to ${values["write-baseline"]}\n`);
    return 0;
  }
  if (values.baseline) {
    const b = applyBaseline(stack, stackFiles, parseBaseline(readFileSync(values.baseline, "utf8")));
    stack = b.stack;
    process.stderr.write(`redline: ${b.known} known item${b.known === 1 ? "" : "s"} left out (${values.baseline})\n`);
  }
  const reports: FileReport[] = stack.reports;

  const out = values.diff ? patches.join("") : values.format === "json" ? JSON.stringify({ score: stack.score, grade: stack.grade, files: reports.map(({ name, kind, grade, score, errors, findings, suppressed }) => ({ name, kind, grade, score, errors, accepted: suppressed ?? [], findings: findings.map(({ edits, ...f }) => ({ ...f, title: RULE[f.rule].title, fixable: !!edits?.length })) })), chains: stack.chains.map(({ breakSets: _b, ...ch }) => ch), fixFirst: stack.cut }, null, 2) + "\n" : values.format === "sarif" ? JSON.stringify(sarifFor(stack, stackFiles), null, 2) + "\n" : values.format === "markdown" ? toMarkdown(stack, stackFiles) : text(stack);
  if (values.output) writeFileSync(values.output, out);
  else process.stdout.write(out);

  if (failOn === "never") return 0;
  const worst = Math.max(0, ...reports.flatMap((r) => r.findings.map((f) => SEVERITY_RANK[f.severity])), ...stack.chains.map((ch) => SEVERITY_RANK[ch.severity]));
  return worst >= SEVERITY_RANK[failOn as Severity] || reports.some((r) => r.errors.length) ? 1 : 0;
}

try {
  process.exitCode = main();
} catch (e) {
  process.stderr.write(`redline: ${(e as Error).message}\n`);
  process.exitCode = 2;
}
