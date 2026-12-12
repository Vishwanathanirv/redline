/**
 * `npm run rigor`: measures the engine and writes apps/web/public/rigor.json for the /rigor page.
 * Every number is taken from a run of this script. Synthetic inputs (canary credentials, generated
 * multi-stage Dockerfiles, a repeated manifest) are made here from a fixed seed and labelled as
 * synthetic on the page; the speed measurements use the public KICS and gixy files.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { analyzeStack, applyEdits, audit, SAMPLES, scanSecrets, STACKS, type Kind } from "../packages/core/src/index";
import { PLATFORM_KIND, type KicsQuery } from "../bench/sources";
import { FIXTURES } from "../packages/core/test/fixtures";
import { CHAIN_CASES } from "../packages/core/test/chains-corpus";

const ROOT = join(import.meta.dirname, "..", "bench");
const manifest = JSON.parse(readFileSync(join(ROOT, "fixtures", "manifest.json"), "utf8")) as { cases: { source: "kics" | "gixy"; file: string; platform?: KicsQuery["platform"] }[] };

/** A fixed pseudo-random sequence, so the same inputs are made on every run. */
function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const R = rng(20261212);
const pick = (s: string, n: number) => Array.from({ length: n }, () => s[Math.floor(R() * s.length)]).join("");
const UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const AN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const URL64 = AN + "_-";
const HEX = "0123456789abcdef";
const b64 = (s: string) => Buffer.from(s).toString("base64url");
const withDigit = (g: () => string) => {
  for (;;) {
    const v = g();
    if (/\d/.test(v) && /[A-Za-z]/.test(v)) return v;
  }
};
const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];

const lines = (t: string) => t.split("\n").length;
const timeOnce = (name: string, text: string, kind?: Kind) => {
  const runs: number[] = [];
  for (let i = 0; i < 7; i++) {
    const t0 = performance.now();
    audit(name, text, kind);
    runs.push(performance.now() - t0);
  }
  return median(runs);
};

// 1. Speed on public files, per kind, as milliseconds per 1,000 lines.
const speedKinds: Kind[] = ["dockerfile", "compose", "kubernetes", "nginx", "sshd"];
const acc = Object.fromEntries(speedKinds.map((k) => [k, { files: 0, lines: 0, ms: 0 }])) as Record<Kind, { files: number; lines: number; ms: number }>;
for (const c of manifest.cases) {
  const kind: Kind = c.source === "kics" ? PLATFORM_KIND[c.platform!] : "nginx";
  const text = readFileSync(join(ROOT, "fixtures", c.file), "utf8");
  const a = acc[kind];
  a.files++;
  a.lines += lines(text);
  a.ms += timeOnce(c.file, text, kind);
}
const speed = speedKinds.filter((k) => acc[k].files).map((k) => ({ kind: k, files: acc[k].files, lines: acc[k].lines, msPer1000Lines: +((acc[k].ms / acc[k].lines) * 1000).toFixed(3) }));

// Larger than any real file in the set: one Kubernetes Deployment repeated, labelled synthetic.
const unit = FIXTURES.find((f) => f.name === "Restricted-profile Deployment")!.text;
const big = Array.from({ length: 250 }, (_, i) => unit.replace("name: web", `name: web${i}`)).join("---\n");
const bigMs = median(Array.from({ length: 5 }, () => { const t0 = performance.now(); audit("big.yaml", big); return performance.now() - t0; }));
const stackMs = STACKS.map((s) => {
  const t0 = performance.now();
  analyzeStack(s.files);
  return { stack: s.name, files: s.files.length, ms: +(performance.now() - t0).toFixed(2) };
});

// 2. Multi-stage Dockerfiles: build-only stages must not be reported as the shipped image.
const BUILDERS = [
  ["node:20.11-alpine", "RUN apk add --no-cache curl git python3\nRUN npm ci && npm run build"],
  ["golang:1.22.5", "RUN apt-get update && apt-get install -y build-essential\nRUN go build -o /out/app ."],
  ["python:3.12.4-slim", "RUN apt-get update && apt-get install -y gcc libpq-dev\nRUN pip install --no-cache-dir -r requirements.txt"],
  ["maven:3.9.8-eclipse-temurin-21", "RUN apt-get update && apt-get install -y git\nRUN mvn -q package"],
];
const FINALS = [
  ["gcr.io/distroless/nodejs20-debian12:nonroot", "USER nonroot"],
  ["alpine:3.20.1", "RUN adduser -D app\nUSER app"],
  ["gcr.io/distroless/static-debian12:nonroot", "USER 65532:65532"],
];
/** The same file with the last USER (the final stage's) set to root. */
const asRoot = (t: string) => {
  const i = t.lastIndexOf("\nUSER ");
  return t.slice(0, i) + "\nUSER root" + t.slice(t.indexOf("\n", i + 1));
};
let multi = 0;
let multiClean = 0;
let controls = 0;
let controlsCaught = 0;
const noise = new Set(["DF002", "DF006", "DF007", "DF014"]);
for (const [bi, bl] of BUILDERS) for (const [fi, fl] of FINALS) for (const root of [true, false]) {
  const text = `FROM ${bi} AS build\n${root ? "USER root\n" : ""}WORKDIR /src\nCOPY . .\n${bl}\n\nFROM ${fi}\nCOPY --from=build /src/out /app\n${fl}\nCMD ["/app/main"]\n`;
  multi++;
  if (!audit("Dockerfile", text).findings.some((f) => noise.has(f.rule))) multiClean++;
  controls++;
  if (audit("Dockerfile", asRoot(text)).findings.some((f) => f.rule === "DF002")) controlsCaught++;
}

// 3. Credentials: synthetic canary tokens against look-alikes that are not secrets.
const mk: [string, () => string][] = [
  ["AWS access key", () => "AKIA" + pick(UP, 16)],
  ["GitHub token", () => "ghp_" + pick(AN, 36)],
  ["Google API key", () => "AIza" + pick(URL64, 35)],
  ["Slack token", () => `xoxb-${pick("0123456789", 11)}-${pick("0123456789", 12)}-${pick(AN, 24)}`],
  ["JSON web token", () => `${b64('{"alg":"HS256","typ":"JWT"}')}.${b64(`{"sub":"${pick(AN, 8)}","iat":${Math.floor(R() * 2e9)}}`)}.${pick(URL64, 43)}`],
  ["npm token", () => "npm_" + pick(AN, 36)],
  ["Private key", () => `-----BEGIN PRIVATE KEY-----\n${Array.from({ length: 3 }, () => pick(AN + "+/", 64)).join("\n")}\n-----END PRIVATE KEY-----`],
  ["Password in a connection string", () => `postgres://app:${withDigit(() => pick(AN, 14))}@db.internal:5432/app`],
  ["High-entropy secret", () => withDigit(() => pick(AN, 32))],
];
const PER = 25;
let tp = 0;
let fn = 0;
const byKind: { kind: string; found: number; total: number }[] = [];
for (const [kind, gen] of mk) {
  let found = 0;
  for (let i = 0; i < PER; i++) {
    const v = gen();
    const name = kind === "High-entropy secret" ? "API_TOKEN" : "VALUE";
    const text = v.includes("\n") ? `services:\n  a:\n    image: x:1\n    environment:\n      NOTE: |\n${v.split("\n").map((l) => "        " + l).join("\n")}\n` : `services:\n  a:\n    image: x:1\n    environment:\n      - ${name}=${v}\n`;
    const hits = scanSecrets(text);
    const hit = kind === "Private key" ? hits.some((h) => h.kind === "Private key") : hits.some((h) => h.value === (v.startsWith("postgres") ? v.split(":")[2].split("@")[0] : v));
    if (hit) {
      found++;
      tp++;
    } else fn++;
  }
  byKind.push({ kind, found, total: PER });
}
const lookalikes: (() => string)[] = [
  () => `image: ghcr.io/example/app@sha256:${pick(HEX, 64)}`,
  () => `GIT_COMMIT=${pick(HEX, 40)}`,
  () => `REQUEST_ID=${pick(HEX, 8)}-${pick(HEX, 4)}-4${pick(HEX, 3)}-a${pick(HEX, 3)}-${pick(HEX, 12)}`,
  () => `API_TOKEN=\${API_TOKEN}`,
  () => `DB_PASSWORD=$(cat /run/secrets/db_password)`,
  () => `TOKEN_FILE=/run/secrets/${pick("abcdefghijklmnop", 12)}`,
  () => `PASSWORD=${pick("abcdefghijklmnopqrstuvwxyz", 22)}`,
  () => `CALLBACK=https://example.com/${pick("abcdefghij", 6)}/${pick("abcdefghij", 6)}/${pick("abcdefghij", 6)}`,
  () => `VERSION=${Math.floor(R() * 20)}.${Math.floor(R() * 20)}.${Math.floor(R() * 20)}-alpine`,
];
const NEG = 25;
let fp = 0;
let tn = 0;
for (const g of lookalikes) for (let i = 0; i < NEG; i++) {
  const l = g();
  const text = l.startsWith("image:") ? `services:\n  a:\n    ${l}\n` : `services:\n  a:\n    image: x:1\n    environment:\n      - ${l}\n`;
  if (scanSecrets(text).length) fp++;
  else tn++;
}

// 4. Fixes: every automatic fix, applied alone, must remove its finding and keep the file readable.
const corpus = [...FIXTURES.map((f) => ({ name: f.file, text: f.text })), ...SAMPLES.map((s) => ({ name: s.name, text: s.text })), ...STACKS.flatMap((s) => s.files)];
let offered = 0;
let removed = 0;
let readable = 0;
for (const f of corpus) {
  const before = audit(f.name, f.text);
  for (const fnd of before.findings.filter((x) => x.edits?.length)) {
    offered++;
    const after = audit(f.name, applyEdits(f.text, [fnd]).text, before.kind ?? undefined);
    const n = (r: typeof before) => r.findings.filter((x) => x.rule === fnd.rule).length;
    if (n(after) < n(before)) removed++;
    if (after.errors.length <= before.errors.length) readable++;
  }
}

// 4b. Chains: hand-labelled stacks, labels written from the definitions before the engine was run.
const kinds = ["host-escape", "internet-to-data", "bastion-pivot", "rbac-pivot"] as const;
const chainStats = kinds.map((k) => {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  for (const c of CHAIN_CASES) {
    const got = new Set(analyzeStack(c.files).chains.map((x) => x.kind));
    const want = c.expect.includes(k);
    if (got.has(k) && want) tp++;
    else if (got.has(k)) fp++;
    else if (want) fn++;
  }
  return { kind: k, tp, fp, fn };
});

// 5. The same input gives the same chains.
const stable = STACKS.every((s) => JSON.stringify(analyzeStack(s.files)) === JSON.stringify(analyzeStack(s.files)));

// 6. Where the parsers stop: probed, not assumed.
const helm = audit("pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  containers: []\n");
const lua = audit("nginx.conf", 'http {\n  server {\n    listen 8080;\n    location / {\n      content_by_lua_block {\n        ngx.say("hello")\n      }\n    }\n  }\n}\n');
const limits = [
  { text: "Helm templates and Kustomize overlays are not rendered. Render first (helm template, kubectl kustomize) and audit the output.", probed: `a Helm value in a manifest is reported as unreadable: ${helm.errors.length > 0 ? "yes" : "no"}` },
  { text: "nginx Lua blocks are read as blocks but their code is not checked.", probed: `a content_by_lua_block parses without errors: ${lua.errors.length === 0 ? "yes" : "no"}` },
  { text: "Compose files are read one at a time: extends, include, profiles and env_file contents are not merged in." },
  { text: "sshd Match blocks are listed, but the effective setting for one user or address is not computed." },
  { text: "Chains follow names: proxy_pass hosts against service names, shared Compose networks, Kubernetes selectors. A hostname that only resolves through DNS outside the files is not followed." },
  { text: "Kubernetes: one NetworkPolicy anywhere in the files is taken to limit traffic in every namespace, so data-store chains are not raised. That is generous and can hide a real path." },
  { text: "The chain test set is small and was written by the author of the linker, from the written definition of each chain. It shows the linker does what it was built to do on clear cases, not how often it is right on a real company's files." },
  { text: "Credentials are found by shape and by randomness next to a secret-like name. A secret with a plain-word value or an unusual format is not found." },
];

const out = {
  generatedAt: new Date().toISOString(),
  speed,
  synthetic: { lines: lines(big), ms: +bigMs.toFixed(2) },
  stacks: stackMs,
  multiStage: { variants: multi, withoutFalseAlarm: multiClean, controls, controlsCaught },
  credentials: { positives: tp + fn, found: tp, missed: fn, lookalikes: fp + tn, falseAlarms: fp, byKind, seeded: true },
  fixes: { offered, removed, readable, files: corpus.length },
  chains: { cases: CHAIN_CASES.length, byKind: chainStats },
  deterministic: stable,
  limits,
};
writeFileSync(join(import.meta.dirname, "..", "apps", "web", "public", "rigor.json"), JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify({ speed, synthetic: out.synthetic, multiStage: out.multiStage, credentials: { tp, fn, fp, tn }, fixes: out.fixes, deterministic: stable }, null, 1));
