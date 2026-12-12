import { useEffect, useState } from "react";
import { KIND_NAME, type Kind } from "@redline/core";

type Rigor = {
  generatedAt: string;
  speed: { kind: Kind; files: number; lines: number; msPer1000Lines: number }[];
  synthetic: { lines: number; ms: number };
  stacks: { stack: string; files: number; ms: number }[];
  multiStage: { variants: number; withoutFalseAlarm: number; controls: number; controlsCaught: number };
  credentials: { positives: number; found: number; missed: number; lookalikes: number; falseAlarms: number; byKind: { kind: string; found: number; total: number }[] };
  fixes: { offered: number; removed: number; readable: number; files: number };
  chains: { cases: number; byKind: { kind: string; tp: number; fp: number; fn: number }[] };
  deterministic: boolean;
  limits: { text: string; probed?: string }[];
};

const pct = (a: number, b: number) => (b ? `${((100 * a) / b).toFixed(1)}%` : "n/a");
const Heading = ({ n, children }: { n: number; children: string }) => (
  <h2 className="mt-12 flex items-baseline gap-3 text-[15px] font-semibold">
    <span className="mono text-[13px] text-accent">{String(n).padStart(2, "0")}</span>
    {children}
  </h2>
);
const Row = ({ k, v, note }: { k: string; v: string; note?: string }) => (
  <tr className="border-b border-line align-baseline">
    <th scope="row" className="py-2 pr-4 text-left font-normal">
      {k}
      {note && <span className="block text-[12.5px] text-faint">{note}</span>}
    </th>
    <td className="mono py-2 text-right tabular-nums">{v}</td>
  </tr>
);

export function RigorPage() {
  const [r, setR] = useState<Rigor | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    fetch("/rigor.json")
      .then((x) => (x.ok ? x.json() : Promise.reject()))
      .then(setR, () => setFailed(true));
  }, []);
  if (failed) return <p className="text-[14px] text-muted" role="alert">The measurements could not be loaded.</p>;
  if (!r) return <div aria-busy="true" aria-label="Loading the measurements" className="h-32 animate-pulse rounded bg-panel-2" />;
  const c = r.credentials;
  return (
    <div className="max-w-4xl">
      <div className="eyebrow">Rigor · {new Date(r.generatedAt).toLocaleDateString()}</div>
      <h1 className="mt-1 text-[1.7rem] font-semibold leading-tight">What was measured, and where it stops</h1>
      <p className="mt-3 max-w-3xl text-[1.02rem] leading-relaxed text-muted">Every number here comes from one run of <span className="mono">npm run rigor</span> on the code you are using. Inputs made by the script are marked synthetic. Public files are the KICS and gixy test files from the Benchmark page.</p>

      <Heading n={1}>Speed</Heading>
      <p className="mt-3 text-[14px] text-muted">Median of 7 runs per file, in a Node process. In the browser the same code runs in a Web Worker.</p>
      <table className="mt-3 w-full max-w-2xl text-[13.5px]">
        <caption className="sr-only">Milliseconds to audit 1,000 lines, by file type</caption>
        <thead>
          <tr className="border-b border-[var(--line-strong)] text-left text-[11px] uppercase tracking-[0.12em]">
            <th className="py-1.5 pr-3 font-bold">File type</th>
            <th className="py-1.5 pr-3 text-right font-bold">Files</th>
            <th className="py-1.5 pr-3 text-right font-bold">Lines</th>
            <th className="py-1.5 text-right font-bold">ms per 1,000 lines</th>
          </tr>
        </thead>
        <tbody>
          {r.speed.map((s) => (
            <tr key={s.kind} className="mono border-b border-line">
              <td className="py-1.5 pr-3">{KIND_NAME[s.kind]}</td>
              <td className="py-1.5 pr-3 text-right tabular-nums">{s.files}</td>
              <td className="py-1.5 pr-3 text-right tabular-nums">{s.lines}</td>
              <td className="py-1.5 text-right tabular-nums">{s.msPer1000Lines}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-3 text-[14px]">
        Synthetic: one Kubernetes Deployment repeated to {r.synthetic.lines.toLocaleString()} lines takes {r.synthetic.ms} ms. Linking a whole example stack takes {r.stacks.map((s) => `${s.ms} ms (${s.stack.toLowerCase()})`).join(", ")}.
      </p>

      <Heading n={2}>Build stages that are not shipped</Heading>
      <table className="mt-3 w-full max-w-2xl text-[14px]">
        <tbody>
          <Row k={`${r.multiStage.withoutFalseAlarm} of ${r.multiStage.variants} multi-stage Dockerfiles raise no root or package finding`} v={pct(r.multiStage.withoutFalseAlarm, r.multiStage.variants)} note="Synthetic: four build images, with and without USER root and apt or apk installs, under three non-root final stages." />
          <Row k={`${r.multiStage.controlsCaught} of ${r.multiStage.controls} of the same files are flagged once the final stage is root`} v={pct(r.multiStage.controlsCaught, r.multiStage.controls)} note="The control: suppressing the builder must not hide a real root image." />
        </tbody>
      </table>

      <Heading n={3}>Credentials</Heading>
      <p className="mt-3 max-w-3xl text-[14px] leading-relaxed text-muted">Synthetic canaries: random values in the real formats, made from a fixed seed, and look-alikes that are not secrets (image digests, commit hashes, UUIDs, placeholders, file paths, plain words). The scanner was written against these formats, so this shows it does what it was built to do, not how it fares on formats it has never seen.</p>
      <table className="mt-3 w-full max-w-2xl text-[14px]">
        <tbody>
          <Row k="Recall" v={pct(c.found, c.positives)} note={`${c.found} of ${c.positives} canaries found`} />
          <Row k="Precision" v={pct(c.found, c.found + c.falseAlarms)} note={`${c.falseAlarms} false alarms on ${c.lookalikes} look-alikes`} />
        </tbody>
      </table>
      <details className="mt-2 text-[13.5px]">
        <summary className="cursor-pointer text-muted">By kind</summary>
        <ul className="mono mt-2 space-y-0.5 text-[12.5px]">
          {c.byKind.map((k) => (
            <li key={k.kind}>
              {k.kind}: {k.found} of {k.total}
            </li>
          ))}
        </ul>
      </details>

      <Heading n={4}>Fixes</Heading>
      <table className="mt-3 w-full max-w-2xl text-[14px]">
        <tbody>
          <Row k={`${r.fixes.removed} of ${r.fixes.offered} automatic fixes remove their own finding`} v={pct(r.fixes.removed, r.fixes.offered)} note={`Each fix applied alone to its file, then the file is audited again. ${r.fixes.files} files: the labelled test files, the example project and the example stacks.`} />
          <Row k={`${r.fixes.readable} of ${r.fixes.offered} leave the file readable`} v={pct(r.fixes.readable, r.fixes.offered)} note="No new parse errors after the fix." />
          <Row k="The same stack gives the same chains twice" v={r.deterministic ? "yes" : "no"} />
        </tbody>
      </table>

      <Heading n={5}>Attack chains</Heading>
      <p className="mt-3 max-w-3xl text-[14px] leading-relaxed text-muted">{r.chains.cases} small stacks, labelled by hand from the written definition of each chain, with look-alikes that must not link: a database password from a file, nginx on localhost only, a database on another network, a hardened SSH server. The set is small and written by the author of the linker.</p>
      <table className="mono mt-3 w-full max-w-2xl text-[13.5px]">
        <caption className="sr-only">Chain results by kind</caption>
        <thead>
          <tr className="border-b border-[var(--line-strong)] text-left text-[11px] uppercase tracking-[0.12em]">
            <th className="py-1.5 pr-3 font-bold">Chain</th>
            <th className="py-1.5 pr-3 text-right font-bold">Found</th>
            <th className="py-1.5 pr-3 text-right font-bold">Missed</th>
            <th className="py-1.5 text-right font-bold">Wrongly raised</th>
          </tr>
        </thead>
        <tbody>
          {r.chains.byKind.map((k) => (
            <tr key={k.kind} className="border-b border-line">
              <td className="py-1.5 pr-3">{k.kind}</td>
              <td className="py-1.5 pr-3 text-right tabular-nums">{k.tp}</td>
              <td className="py-1.5 pr-3 text-right tabular-nums">{k.fn}</td>
              <td className="py-1.5 text-right tabular-nums">{k.fp}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <Heading n={6}>Where it stops</Heading>
      <ul className="mt-3 space-y-3 text-[14.5px] leading-relaxed">
        {r.limits.map((l) => (
          <li key={l.text}>
            {l.text}
            {l.probed && <span className="mono block text-[12.5px] text-faint">Checked on this run: {l.probed}</span>}
          </li>
        ))}
      </ul>
    </div>
  );
}
