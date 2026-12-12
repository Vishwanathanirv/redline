import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { applyEdits, DEFAULT_POLICY_TEXT, fix, KIND_NAME, sarifFor, STACKS, toCsv, toMarkdown, unifiedDiff, verifyCommands, type Chain, type CutStep, type GNode, type StackFile, type StackReport } from "@redline/core";
import { SEV_COLOR, download, downloadBytes, type WorkFile } from "../lib";
import { makeZip } from "../zip";
import type { WorkerIn, WorkerOut } from "../stack.worker";

const SOFT = 1_500_000;
const HARD = 4_000_000;
const POLICY_KEY = "redline-policy-v1";
const COLS: Record<GNode["type"], number> = { entry: 0, ssh: 0, proxy: 1, workload: 1, role: 2, data: 2, host: 3 };
const TYPE_NAME: Record<GNode["type"], string> = { entry: "Entry point", ssh: "SSH server", proxy: "Proxy", workload: "Workload", role: "Role", data: "Data store", host: "The host" };

type Run = { status: "idle" | "running" | "done" | "error" | "cancelled" | "toolarge"; progress: number; result?: StackReport; policyErrors: string[]; error?: string; ms?: number; key?: string };

/** Runs the audit in a Web Worker: progress as files finish, and a cancel that really stops it. */
function useAnalysis(files: StackFile[], policy: string) {
  const [run, setRun] = useState<Run>({ status: "idle", progress: 0, policyErrors: [] });
  const worker = useRef<Worker | null>(null);
  const seq = useRef(0);
  const size = files.reduce((n, f) => n + f.text.length, 0);
  const key = useMemo(() => JSON.stringify([files.map((f) => [f.name, f.text, f.kind]), policy]), [files, policy]);

  const stop = useCallback(() => {
    worker.current?.terminate();
    worker.current = null;
  }, []);
  const cancel = useCallback(() => {
    stop();
    seq.current++;
    setRun((r) => ({ ...r, status: "cancelled" }));
  }, [stop]);

  useEffect(() => {
    if (size > HARD) {
      stop();
      setRun({ status: "toolarge", progress: 0, policyErrors: [] });
      return;
    }
    if (!files.length) {
      setRun({ status: "idle", progress: 0, policyErrors: [] });
      return;
    }
    const t = setTimeout(() => {
      stop();
      const id = ++seq.current;
      const started = performance.now();
      const w = new Worker(new URL("../stack.worker.ts", import.meta.url), { type: "module" });
      worker.current = w;
      setRun((r) => ({ ...r, status: "running", progress: 0 }));
      w.onmessage = (e: MessageEvent<WorkerOut>) => {
        const m = e.data;
        if (m.id !== seq.current) return;
        if ("progress" in m) setRun((r) => ({ ...r, progress: m.progress }));
        else if ("error" in m) setRun({ status: "error", progress: 0, policyErrors: [], error: m.error });
        else {
          setRun({ status: "done", progress: 1, result: m.result, policyErrors: m.policyErrors, ms: Math.round(performance.now() - started), key });
          w.terminate();
          if (worker.current === w) worker.current = null;
        }
      };
      w.onerror = () => setRun({ status: "error", progress: 0, policyErrors: [], error: "The analysis stopped unexpectedly." });
      w.postMessage({ id, files: files.map((f) => ({ name: f.name, text: f.text, kind: f.kind })), policy } satisfies WorkerIn);
    }, 150);
    return () => clearTimeout(t);
  }, [key]);
  useEffect(() => stop, [stop]);
  // A result is only safe to patch with while it describes the text on screen: its edits are line numbers.
  return { run, cancel, size, fresh: run.status === "done" && run.key === key };
}

function Graph({ stack, picked, onPick, closed }: { stack: StackReport; picked: string | null; onPick: (id: string | null) => void; closed: string[][] }) {
  const W = 760;
  const colX = [90, 290, 490, 680];
  const rows: Record<number, GNode[]> = {};
  for (const n of stack.nodes) (rows[COLS[n.type]] ??= []).push(n);
  const pos = new Map<string, { x: number; y: number }>();
  const H = Math.max(180, ...Object.values(rows).map((r) => r.length * 74 + 40));
  for (const [c, list] of Object.entries(rows)) list.forEach((n, i) => pos.set(n.id, { x: colX[+c], y: ((i + 1) * H) / (list.length + 1) }));
  const hot = new Set<string>();
  const hotEdge = new Set<string>();
  const hopOf = new Map<string, number>();
  for (const c of stack.chains) {
    if (!picked || !c.path.includes(picked)) continue;
    c.path.forEach((p, i) => {
      hot.add(p);
      if (i) {
        hotEdge.add(`${c.path[i - 1]}>${p}`);
        hopOf.set(`${c.path[i - 1]}>${p}`, Math.min(hopOf.get(`${c.path[i - 1]}>${p}`) ?? 99, i - 1));
      }
    });
  }
  const shutNode = new Set<string>();
  const shutEdge = new Set<string>();
  for (const path of closed)
    path.forEach((p, i) => {
      shutNode.add(p);
      if (i) shutEdge.add(`${path[i - 1]}>${p}`);
    });
  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="group" aria-label="Attack paths: entry points, workloads, data stores and the host">
      <defs>
        <marker id="ah" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0 0 L8 4 L0 8 z" fill="currentColor" />
        </marker>
      </defs>
      {stack.edges.map((e) => {
        const a = pos.get(e.from);
        const b = pos.get(e.to);
        if (!a || !b) return null;
        const k = `${e.from}>${e.to}`;
        const on = hotEdge.has(k);
        const shut = shutEdge.has(k);
        const tone = shut ? "var(--ok)" : on ? "var(--crit)" : "var(--line-strong)";
        return (
          <line
            key={k + (on ? "-hot" : "") + (shut ? "-shut" : "")}
            x1={a.x + 52} y1={a.y} x2={b.x - 54} y2={b.y}
            stroke={tone} color={tone}
            strokeWidth={on || shut ? 2.5 : 1.3}
            strokeDasharray={on || shut ? undefined : "4 4"}
            markerEnd="url(#ah)"
            pathLength={on || shut ? 1 : undefined}
            className={shut ? "edge-shut" : on ? "edge-hot" : undefined}
            style={on && !shut ? { animationDelay: `${(hopOf.get(k) ?? 0) * 0.35}s` } : undefined}
          />
        );
      })}
      {stack.nodes.map((n) => {
        const p = pos.get(n.id)!;
        const on = hot.has(n.id);
        const shut = shutNode.has(n.id);
        const sel = picked === n.id;
        return (
          <g key={n.id} transform={`translate(${p.x - 52} ${p.y - 24})`} role="button" tabIndex={0} aria-pressed={sel} aria-label={`${TYPE_NAME[n.type]} ${n.label}`} onClick={() => onPick(sel ? null : n.id)} onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), onPick(sel ? null : n.id))} className="cursor-pointer outline-none focus-visible:[&>rect]:stroke-[var(--ink)]">
            <rect width="104" height="48" rx="6" fill={sel ? "var(--accent-soft)" : "var(--panel)"} stroke={shut ? "var(--ok)" : on ? "var(--crit)" : "var(--line-strong)"} strokeWidth={on || shut ? 2 : 1} />
            <text x="52" y="20" textAnchor="middle" fontSize="11" fill="var(--ink)" className="mono">
              {n.label.length > 15 ? n.label.slice(0, 14) + "…" : n.label}
            </text>
            <text x="52" y="36" textAnchor="middle" fontSize="9.5" fill="var(--faint)">
              {TYPE_NAME[n.type]}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

const sevStyle = (s: string) => ({ color: SEV_COLOR[s as keyof typeof SEV_COLOR] });

export function StackView({ workspace, save, jump }: { workspace: WorkFile[]; save: (id: string, text: string) => boolean; jump: (id: string, line: number) => void }) {
  const [source, setSource] = useState<string>(() => (location.hash.startsWith("#s=") && STACKS.some((s) => s.id === location.hash.slice(3)) ? location.hash.slice(3) : "workspace"));
  const sample = STACKS.find((s) => s.id === source);
  const [edited, setEdited] = useState<Record<string, string>>({});
  const [policy, setPolicy] = useState(() => {
    try {
      return localStorage.getItem(POLICY_KEY) ?? "";
    } catch {
      return "";
    }
  });
  const [picked, setPicked] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const before = useRef<number | null>(null);
  const beforeChains = useRef<{ id: string; path: string[] }[]>([]);
  const [closed, setClosed] = useState<string[][]>([]);
  const [undo, setUndo] = useState<{ name: string; id?: string; before: string; after: string }[] | null>(null);
  const [delta, setDelta] = useState<[number, number] | null>(null);

  useEffect(() => {
    setEdited({});
    setUndo(null);
    setPicked(null);
    setDelta(null);
    if (sample) history.replaceState(null, "", `#s=${sample.id}`);
    else if (location.hash.startsWith("#s=")) history.replaceState(null, "", location.pathname + location.search);
  }, [source, sample]);
  useEffect(() => {
    try {
      localStorage.setItem(POLICY_KEY, policy);
    } catch {
      /* private mode */
    }
  }, [policy]);

  const files: (StackFile & { id?: string })[] = useMemo(() => (sample ? sample.files.map((f) => ({ ...f, text: edited[f.name] ?? f.text })) : workspace.map((f) => ({ id: f.id, name: f.name, text: f.text, kind: f.kind }))), [sample, edited, workspace]);
  const { run, cancel, size, fresh } = useAnalysis(files, policy);
  const stack = run.result;

  useEffect(() => {
    if (run.status === "done" && stack && before.current !== null) {
      setDelta([before.current, stack.score]);
      before.current = null;
      // Paths that existed before the fix and are gone now snap shut for a moment.
      const still = new Set(stack.chains.map((c) => c.id));
      const shut = beforeChains.current.filter((c) => !still.has(c.id)).map((c) => c.path);
      beforeChains.current = [];
      if (shut.length) {
        setClosed(shut);
        setTimeout(() => setClosed([]), 2600);
      }
    }
  }, [run.status, stack]);

  const linksOf = (step: CutStep) => step.link;
  const patchFor = (steps: CutStep[]) => {
    if (!stack || !fresh) return [];
    const out: { name: string; id?: string; before: string; after: string }[] = [];
    for (const f of files) {
      const rep = stack.reports.find((r) => r.name === f.name);
      const hit = steps.filter((s) => s.link.file === f.name && s.fixable).map((s) => rep?.findings.find((x) => x.rule === s.link.rule && x.line === s.link.line)).filter((x): x is NonNullable<typeof x> => !!x);
      if (!hit.length) continue;
      const after = applyEdits(f.text, hit).text;
      if (after !== f.text) out.push({ name: f.name, id: f.id, before: f.text, after });
    }
    return out;
  };
  const apply = (steps: CutStep[], label: string) => {
    const patches = patchFor(steps);
    if (!patches.length || !stack) return;
    before.current = stack.score;
    beforeChains.current = stack.chains.map((c) => ({ id: c.id, path: c.path }));
    for (const p of patches) {
      if (sample) setEdited((e) => ({ ...e, [p.name]: p.after }));
      else if (p.id && !save(p.id, p.after)) {
        before.current = null;
        setNote(`Could not save ${p.name}: browser storage is full.`);
        return;
      }
    }
    setUndo(patches);
    setNote(`Applied ${label}.`);
  };
  /** Puts the files back, but only those still exactly as the fix left them. */
  const revert = () => {
    if (!undo) return;
    let kept = 0;
    for (const p of undo) {
      const now = files.find((f) => f.name === p.name)?.text;
      if (now !== p.after) {
        kept++;
        continue;
      }
      if (sample) setEdited((e) => ({ ...e, [p.name]: p.before }));
      else if (p.id) save(p.id, p.before);
    }
    setUndo(null);
    setNote(kept ? `Undone, except ${kept} file${kept === 1 ? "" : "s"} you changed since.` : "Undone.");
  };

  const ownedBy = (name: string) => files.find((f) => f.name === name)?.id;
  const chainsAt = stack && picked ? stack.chains.filter((c) => c.path.includes(picked)) : [];
  const stepsFor = (c: Chain): CutStep[] =>
    c.breakSets
      .filter((s) => s.length === 1)
      .map((s) => ({ link: s[0], fixable: !!stack?.reports.find((r) => r.name === s[0].file)?.findings.some((f) => f.rule === s[0].rule && f.line === s[0].line && f.edits?.length), breaks: [c.id] }));

  const bundle = () => {
    // Same rule as the CLI: a risk the policy accepts is never rewritten.
    const fixed = files.map((f) => {
      const rep = stack?.reports.find((r) => r.name === f.name);
      const text = rep?.suppressed?.length ? applyEdits(f.text, rep.findings.filter((x) => x.edits?.length)).text : fix(f.name, f.text, undefined, rep?.kind ?? undefined).text;
      return { name: f.name, text };
    });
    const note = "\n\nThe other files in this zip are your own files with the fixes applied. Credentials that were in them are still there: only this report is masked.\n";
    return { fixed, report: stack ? toMarkdown(stack, files, "Redline audit, before the fixes") + note : "" };
  };

  const link = sample ? `${location.origin}${location.pathname}#s=${sample.id}` : "";
  const toFiles = stack ? files : [];

  return (
    <div className="max-w-5xl">
      <div className="eyebrow">Attack paths</div>
      <h1 className="mt-1 text-[1.7rem] font-semibold leading-tight">Findings that combine into a way in</h1>
      <p className="mt-3 max-w-2xl text-[1.02rem] leading-relaxed text-muted">Each file is checked on its own. Here they are read together: which entry point reaches which service, which service reaches which data, and where a container gives up the host.</p>

      <div className="mt-5 flex flex-wrap items-center gap-2" role="group" aria-label="What to analyse">
        <button className="btn btn-sm" aria-pressed={source === "workspace"} onClick={() => setSource("workspace")}>
          Your files ({workspace.length})
        </button>
        {STACKS.map((s) => (
          <button key={s.id} className="btn btn-sm" aria-pressed={source === s.id} onClick={() => setSource(s.id)} title={s.note}>
            {s.name}
          </button>
        ))}
      </div>
      <p className="mt-2 text-[13px] text-faint">{sample ? `Example: ${sample.note}. Nothing here is real.` : "Your files stay in this browser. Nothing is uploaded and no link includes them."}</p>

      {run.status === "toolarge" && (
        <p className="mt-4 rounded-[6px] border border-[var(--crit)] px-3 py-2 text-[13px] text-[var(--crit)]" role="alert">
          These files total {(size / 1e6).toFixed(1)} MB, over the {HARD / 1e6} MB limit for this page. Use the command-line tool for a stack this large.
        </p>
      )}
      {run.status === "running" && (
        <div className="mt-4 flex items-center gap-3 text-[13px]" role="status">
          <progress className="h-2 w-48" max={1} value={run.progress} aria-label="Analysis progress" />
          <span className="text-muted">{size > SOFT ? "A large stack: this takes a moment. " : ""}Checking files</span>
          <button className="btn btn-sm" onClick={cancel}>
            Cancel
          </button>
        </div>
      )}
      {run.status === "cancelled" && <p className="mt-4 text-[13px] text-muted">Cancelled. Change a file to run it again.</p>}
      {run.status === "error" && (
        <p className="mt-4 text-[13px] text-[var(--crit)]" role="alert">
          {run.error}
        </p>
      )}

      {stack && (
        <>
          <div className="mt-6 flex flex-wrap items-baseline gap-x-8 gap-y-2 border-y border-line py-4">
            <div>
              <div className="text-[12px] uppercase tracking-wide text-faint">Hardening score</div>
              <div className="mono text-[2rem] font-semibold" data-testid="score">
                {stack.score}
                <span className="text-base text-muted"> / 100 · grade {stack.grade}</span>
              </div>
            </div>
            <div className="text-[13px] text-muted">
              <div>{stack.reports.reduce((n, r) => n + r.findings.length, 0)} findings in {stack.reports.length} files</div>
              <div>{stack.chains.length} attack chain{stack.chains.length === 1 ? "" : "s"}</div>
              {run.ms !== undefined && <div className="mono text-faint">analysed in {run.ms} ms</div>}
            </div>
            {delta && (
              <div className="text-[13px]" role="status">
                Score {delta[0]} to {delta[1]}
              </div>
            )}
          </div>

          {stack.chains.length === 0 && stack.nodes.length === 0 && <p className="mt-6 text-muted">No chains to show. Add a proxy config with a Compose or Kubernetes file, or an sshd_config beside containers, and they are linked here.</p>}
          {stack.chains.length === 0 && stack.nodes.length > 0 && <p className="mt-6 text-[var(--ok)]">No path found among the links Redline can see. Includes, templates and names that only resolve outside these files are not followed.</p>}

          {stack.nodes.length > 0 && (
            <div className="mt-6 rounded-[8px] border border-line bg-panel p-3">
              <Graph stack={stack} picked={picked} onPick={setPicked} closed={closed} />
              <p className="mt-1 text-[12.5px] text-faint">Choose a box to follow every path through it.</p>
            </div>
          )}

          {picked && (
            <section className="mt-4 rounded-[8px] border border-line p-4" aria-live="polite">
              <h2 className="text-[15px] font-semibold">{stack.nodes.find((n) => n.id === picked)?.label}</h2>
              {chainsAt.length === 0 && <p className="mt-1 text-[13.5px] text-muted">No attack chain passes through this.</p>}
              {chainsAt.map((c) => (
                <div key={c.id} className="mt-3 text-[13.5px]">
                  <div className="font-medium">{c.title}</div>
                  <div className="mt-1 text-muted">One change that breaks it:</div>
                  <ul className="mt-1 space-y-1">
                    {stepsFor(c).map((s) => (
                      <li key={`${s.link.file}:${s.link.line}:${s.link.rule}`} className="flex flex-wrap items-center gap-2">
                        <span>{s.link.what}</span>
                        <span className="mono text-faint">
                          {s.link.file}:{s.link.line}
                        </span>
                        {s.fixable ? (
                          <button className="btn btn-sm" onClick={() => apply([s], s.link.what)} disabled={!fresh}>
                            Apply this fix
                          </button>
                        ) : (
                          <span className="text-faint">edit by hand</span>
                        )}
                      </li>
                    ))}
                    {stepsFor(c).length === 0 && <li className="text-faint">This one needs two changes; see the list below.</li>}
                  </ul>
                </div>
              ))}
            </section>
          )}

          {stack.cut.length > 0 && (
            <section className="mt-8" aria-labelledby="fixfirst">
              <h2 id="fixfirst" className="text-[1.1rem] font-semibold">
                Fix these first
              </h2>
              <p className="mt-1 text-[13.5px] text-muted">
                {stack.cut.length} change{stack.cut.length === 1 ? "" : "s"} break {stack.broken} of {stack.chains.length} chains.
              </p>
              <ol className="mt-3 space-y-2">
                {stack.cut.map((s, i) => (
                  <li key={i} className="text-[14px]">
                    <span className="mono mr-2 text-faint">{i + 1}</span>
                    {linksOf(s).what}{" "}
                    <button className="mono text-[12.5px] text-muted underline underline-offset-2" onClick={() => ownedBy(s.link.file) && jump(ownedBy(s.link.file)!, s.link.line)} disabled={!ownedBy(s.link.file) || !!sample}>
                      {s.link.file}:{s.link.line}
                    </button>
                    <span className="ml-2 text-faint">{s.fixable ? "Redline can apply it" : "edit by hand"}</span>
                  </li>
                ))}
              </ol>
              {stack.cut.some((s) => s.fixable) && (
                <>
                  <button className="btn btn-accent mt-3" onClick={() => apply(stack.cut, "the fixes above")} disabled={!fresh}>
                    Apply {stack.cut.filter((s) => s.fixable).length} fix{stack.cut.filter((s) => s.fixable).length === 1 ? "" : "es"} and check again
                  </button>
                  <details className="mt-3">
                    <summary className="cursor-pointer text-[13px] text-muted">Preview the changes</summary>
                    {patchFor(stack.cut).map((p) => (
                      <pre key={p.name} className="mono mt-2 overflow-x-auto rounded-[6px] bg-editor p-3 text-[12px] leading-5">
                        {unifiedDiff(p.name, p.before, p.after)}
                      </pre>
                    ))}
                  </details>
                </>
              )}
            </section>
          )}

          {stack.chains.length > 0 && (
            <section className="mt-8" aria-labelledby="chains">
              <h2 id="chains" className="text-[1.1rem] font-semibold">
                The paths
              </h2>
              <ul className="mt-3 space-y-5">
                {stack.chains.map((c) => (
                  <li key={c.id}>
                    <div className="flex flex-wrap items-baseline gap-3">
                      <span className="mono text-[12px] font-semibold uppercase" style={sevStyle(c.severity)}>
                        {c.severity}
                      </span>
                      <span className="font-medium">{c.title}</span>
                      {c.pivot !== undefined && <span className="mono text-[12px] text-muted" title="Weak login 35, forwarding 20, gateway ports 15, tunnelling 15, unhardened container 25, capped at 100. A sum of settings, not a probability.">pivot risk {c.pivot}/100</span>}
                    </div>
                    <ol className="mt-2 border-l border-line pl-4 text-[13.5px]">
                      {c.hops.map((h, i) => (
                        <li key={i} className="py-0.5">
                          {h.label} <span className="mono text-faint">{h.file}:{h.line}</span>
                        </li>
                      ))}
                    </ol>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section className="mt-8" aria-labelledby="verify">
            <h2 id="verify" className="text-[1.1rem] font-semibold">
              Check a patched copy with the real tools
            </h2>
            <ul className="mono mt-2 space-y-1 text-[12.5px] text-muted">
              {stack.reports.filter((r) => r.kind).flatMap((r) => verifyCommands(r.kind!, r.name).map((c) => <li key={r.name + c}>{c}</li>))}
            </ul>
          </section>

          <section className="mt-8" aria-labelledby="exp">
            <h2 id="exp" className="text-[1.1rem] font-semibold">
              Export
            </h2>
            <p className="mt-1 text-[13px] text-faint">Credentials are masked in every export.</p>
            <div className="mt-2 flex flex-wrap gap-2">
              <button className="btn btn-sm" onClick={() => download("redline-report.md", toMarkdown(stack, toFiles))}>
                Markdown report
              </button>
              <button className="btn btn-sm" onClick={() => download("redline.sarif.json", JSON.stringify(sarifFor(stack, toFiles), null, 2))}>
                SARIF for GitHub
              </button>
              <button className="btn btn-sm" onClick={() => download("redline-findings.csv", toCsv(stack, toFiles))}>
                CSV
              </button>
              <button
                className="btn btn-sm"
                onClick={() => {
                  const b = bundle();
                  downloadBytes("redline-hardened.zip", makeZip([...b.fixed, { name: "REDLINE-REPORT.md", text: b.report }]));
                }}
              >
                Hardened bundle (.zip)
              </button>
              {sample && (
                <button className="btn btn-sm" onClick={() => navigator.clipboard?.writeText(link).then(() => setNote("Link copied."))}>
                  Copy link to this example
                </button>
              )}
            </div>
          </section>

          <section className="mt-8" aria-labelledby="pol">
            <h2 id="pol" className="text-[1.1rem] font-semibold">
              Policy
            </h2>
            <p className="mt-1 text-[13px] text-muted">
              A <span className="mono">.redline.yaml</span> turns rules off, accepts a risk with a reason, or changes a severity. In a file, <span className="mono"># redline-ignore: K8S014 reason="…"</span> does the same for one line. Kept in this browser.
            </p>
            <textarea className="field mono mt-2 h-40 w-full text-[12.5px]" value={policy} onChange={(e) => setPolicy(e.target.value)} placeholder={DEFAULT_POLICY_TEXT} aria-label=".redline.yaml" spellCheck={false} />
            {run.policyErrors.map((e) => (
              <p key={e} className="text-[13px] text-[var(--crit)]" role="alert">
                {e}
              </p>
            ))}
            <button className="btn btn-sm mt-2" onClick={() => download(".redline.yaml", policy || DEFAULT_POLICY_TEXT)}>
              Download .redline.yaml
            </button>
          </section>

          <section className="mt-8 text-[13px] text-faint">
            {stack.reports.map((r) => (
              <div key={r.name} className="mono">
                {r.name}: {r.kind ? KIND_NAME[r.kind] : "not recognised"}, grade {r.grade}
                {r.suppressed?.length ? `, ${r.suppressed.length} accepted` : ""}
              </div>
            ))}
          </section>
        </>
      )}
      {note && (
        <p className="mt-4 text-[13px] text-muted" role="status">
          {note}
          {undo && (
            <button className="ml-3 font-semibold text-accent underline-offset-2 hover:underline" onClick={revert}>
              Undo
            </button>
          )}
        </p>
      )}
    </div>
  );
}
