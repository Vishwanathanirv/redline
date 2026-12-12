import type { Node, Pair, YAMLMap } from "yaml";
import { audit, detect, stackGrade } from "./audit";
import { SECRET_KEY, looksLiteral } from "./compose";
import { commandOf, envOf, escalates, openStore, rbacRules, sensitive, storeOf, STORE_NAME, type RbacRule, type Store } from "./more";
import { parseNginx, walk, type Directive } from "./nginx";
import { applyPolicy, EMPTY_POLICY, fileMatches, type Policy } from "./policy";
import { parseSshd } from "./sshd";
import { SEVERITY_RANK, type FileReport, type Finding, type Kind, type Severity } from "./types";
import { get, isMap, isScalar, isSeq, pairOf, scalar, truthy, Yaml } from "./yamlkit";

export type StackFile = { name: string; text: string; kind?: Kind };
export type Hop = { file: string; line: number; label: string };
/** A finding a chain depends on. `rule` is set when a check exists for it, so a fix can be looked up. */
export type Link = { file: string; line: number; rule?: string; what: string };
export type ChainKind = "host-escape" | "internet-to-data" | "bastion-pivot" | "rbac-pivot";
export type Chain = {
  id: string;
  kind: ChainKind;
  title: string;
  severity: Severity;
  /** The path an attacker takes, hop by hop. */
  hops: Hop[];
  /** Node ids on the path, for the graph. */
  path: string[];
  /** Ways to break the chain: each is a set of links that must ALL be fixed. */
  breakSets: Link[][];
  /** 0 to 100, for bastion chains: how useful the server is as a relay. */
  pivot?: number;
};
export type GNode = { id: string; label: string; type: "entry" | "proxy" | "workload" | "data" | "host" | "ssh" | "role"; file: string; line: number };
export type GEdge = { from: string; to: string; label: string };
export type CutStep = { link: Link; fixable: boolean; breaks: string[] };
export type StackReport = {
  reports: FileReport[];
  chains: Chain[];
  nodes: GNode[];
  edges: GEdge[];
  /** The few fixes that break the most chains. */
  cut: CutStep[];
  /** How many chains the cut set breaks, of how many. */
  broken: number;
  score: number;
  grade: FileReport["grade"];
};

const CRITICAL_PATH = /^\/(|etc|root|proc|sys|boot|dev|var\/run\/docker\.sock|var\/run|run\/docker\.sock|run\/containerd.*|var\/lib\/kubelet.*|var\/lib\/docker.*|home)\/?$/;
const SOCKET = /docker\.sock$|containerd\.sock$/;
const DANGEROUS_CAPS = /^(ALL|SYS_ADMIN)$/i;
const hostPath = (p: string) => SOCKET.test(p) || CRITICAL_PATH.test(p);

type Svc = {
  id: string;
  file: string;
  line: number;
  name: string;
  ns: string;
  from: "compose" | "kubernetes";
  image: string;
  store?: Store;
  open?: string;
  env: Map<string, string>;
  /** A literal credential in the environment. */
  secret?: { key: string; line: number };
  nets: string[];
  privileged?: number;
  cap?: number;
  mounts: { path: string; line: number }[];
  root?: number;
  labels: Record<string, string>;
  sa: string;
  /** Services (k8s) or names this workload answers to. */
  answers: string[];
  hostNs?: number;
};
type Entry = { id: string; file: string; line: number; label: string; port: string; tls: boolean; limited: boolean; targets: { host: string; line: number }[]; kind: "nginx" | "ingress" };
type K8sService = { name: string; ns: string; selector: Record<string, string>; file: string; line: number };
type Binding = { name: string; subjects: { name: string; ns: string }[]; role: { kind: string; name: string }; file: string; line: number };
type Role = { kind: string; name: string; ns: string; rules: RbacRule[]; file: string };
type Ssh = { file: string; auth: Link[]; authWeak: boolean; forwardOn: boolean; gateway: boolean; tunnel: boolean; line: number; port: string; forwardLine: number };

const rootUser = (u: unknown) => u === undefined || u === null || u === "" || /^(root|0)(:.*)?$/.test(String(u));

function composeModel(f: StackFile, y: Yaml, out: Svc[]) {
  for (const doc of y.docs) {
    const services = get(doc.contents, "services");
    if (!isMap(services)) continue;
    const topNets = get(doc.contents, "networks");
    void topNets;
    for (const svc of services.items as Pair<Node, YAMLMap>[]) {
      const s = svc.value;
      if (!isMap(s)) continue;
      const name = String(scalar(svc.key));
      const env = envOf(s);
      const image = String(scalar(get(s, "image")) ?? "");
      const nets = isMap(get(s, "networks")) ? ((get(s, "networks") as YAMLMap).items as Pair[]).map((p) => String(scalar(p.key))) : isSeq(get(s, "networks")) ? (get(s, "networks") as { items: unknown[] }).items.filter(isScalar).map((x) => String((x as { value: unknown }).value)) : ["default"];
      const store = image ? storeOf(image) : undefined;
      const mounts: Svc["mounts"] = [];
      const vols = get(s, "volumes");
      if (isSeq(vols)) {
        for (const v of vols.items) {
          const src = isScalar(v) ? String(v.value).split(":")[0] : String(scalar(get(v, "source")) ?? "");
          if (src.startsWith("/") && hostPath(src)) mounts.push({ path: src, line: y.line(v as Node) });
        }
      }
      let cap: number | undefined;
      const caps = get(s, "cap_add");
      if (isSeq(caps)) for (const c of caps.items) if (isScalar(c) && DANGEROUS_CAPS.test(String(c.value).replace(/^CAP_/, ""))) cap = y.line(c as Node);
      let secret: Svc["secret"];
      for (const [k, v] of env) if (SECRET_KEY.test(k) && !/_FILE$/i.test(k) && looksLiteral(v)) secret = { key: k, line: envLine(y, s, k) ?? (y.lines.findIndex((l) => l.includes(k)) + 1 || y.line(svc)) };
      const priv = pairOf(s, "privileged");
      out.push({
        id: `compose:${f.name}:${name}`, file: f.name, line: y.line(svc), name, ns: "", from: "compose", image, store,
        open: store ? openStore(store, env, commandOf(s)) : undefined, env, secret, nets,
        privileged: truthy(priv?.value) ? y.line(priv) : undefined, cap, mounts,
        root: rootUser(scalar(get(s, "user"))) ? y.line(svc) : undefined, labels: {}, sa: "", answers: [name],
        hostNs: ["network_mode", "pid", "ipc"].some((k) => scalar(get(s, k)) === "host") ? y.line(svc) : undefined,
      });
    }
  }
}

const WORKLOADS = new Set(["Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"]);

function k8sModel(f: StackFile, y: Yaml, svcs: Svc[], ksvc: K8sService[], entries: Entry[], roles: Role[], binds: Binding[]) {
  for (const doc of y.docs) {
    const root = doc.contents;
    if (!isMap(root)) continue;
    const kind = String(scalar(get(root, "kind")) ?? "");
    const name = String(scalar(get(root, "metadata", "name")) ?? kind);
    const ns = String(scalar(get(root, "metadata", "namespace")) ?? "default");
    const line = y.line(root);
    if (kind === "Service") {
      const sel = get(root, "spec", "selector");
      const selector: Record<string, string> = {};
      if (isMap(sel)) for (const p of sel.items as Pair<Node, Node>[]) selector[String(scalar(p.key))] = String(scalar(p.value));
      ksvc.push({ name, ns, selector, file: f.name, line });
    }
    if (kind === "Ingress") {
      const tls = isSeq(get(root, "spec", "tls")) && (get(root, "spec", "tls") as { items: unknown[] }).items.length > 0;
      const targets: Entry["targets"] = [];
      const rules = get(root, "spec", "rules");
      if (isSeq(rules)) for (const r of rules.items) {
        const paths = get(r, "http", "paths");
        if (isSeq(paths)) for (const p of paths.items) {
          const b = scalar(get(p, "backend", "service", "name")) ?? scalar(get(p, "backend", "serviceName"));
          if (typeof b === "string") targets.push({ host: b, line: y.line(p as Node) });
        }
      }
      const dflt = scalar(get(root, "spec", "defaultBackend", "service", "name"));
      if (typeof dflt === "string") targets.push({ host: dflt, line });
      const limited = /nginx\.ingress\.kubernetes\.io\/limit-(rps|rpm|connections)/.test(f.text);
      entries.push({ id: `ingress:${f.name}:${name}`, file: f.name, line, label: `Ingress ${name}`, port: tls ? "443" : "80", tls, limited, targets, kind: "ingress" });
    }
    if (kind === "Role" || kind === "ClusterRole") roles.push({ kind, name, ns: kind === "Role" ? ns : "", rules: rbacRules(y, root), file: f.name });
    if (kind === "RoleBinding" || kind === "ClusterRoleBinding") {
      const subs = get(root, "subjects");
      const subjects: Binding["subjects"] = [];
      if (isSeq(subs)) for (const s of subs.items) if (scalar(get(s, "kind")) === "ServiceAccount") subjects.push({ name: String(scalar(get(s, "name"))), ns: String(scalar(get(s, "namespace")) ?? ns) });
      binds.push({ name, subjects, role: { kind: String(scalar(get(root, "roleRef", "kind")) ?? "Role"), name: String(scalar(get(root, "roleRef", "name"))) }, file: f.name, line });
    }
    const podPath = kind === "Pod" ? ["spec"] : kind === "CronJob" ? ["spec", "jobTemplate", "spec", "template", "spec"] : ["spec", "template", "spec"];
    if (!WORKLOADS.has(kind)) continue;
    const pod = get(root, ...podPath);
    if (!isMap(pod)) continue;
    const meta = kind === "Pod" ? get(root, "metadata", "labels") : get(root, ...podPath.slice(0, -1), "metadata", "labels");
    const labels: Record<string, string> = {};
    if (isMap(meta)) for (const p of meta.items as Pair<Node, Node>[]) labels[String(scalar(p.key))] = String(scalar(p.value));
    const podSc = get(pod, "securityContext");
    const podNonRoot = truthy(get(podSc, "runAsNonRoot")) || Number(scalar(get(podSc, "runAsUser"))) > 0;
    const env = new Map<string, string>();
    let image = "";
    let privileged: number | undefined;
    let cap: number | undefined;
    let root0: number | undefined;
    let secret: Svc["secret"];
    const containers = get(pod, "containers");
    if (isSeq(containers)) {
      for (const c of containers.items) {
        if (!isMap(c)) continue;
        image ||= String(scalar(get(c, "image")) ?? "");
        const sc = get(c, "securityContext");
        if (truthy(get(sc, "privileged"))) privileged = y.line(pairOf(sc, "privileged"));
        const adds = get(sc, "capabilities", "add");
        if (isSeq(adds)) for (const a of adds.items) if (isScalar(a) && DANGEROUS_CAPS.test(String(a.value))) cap = y.line(a as Node);
        const nonRoot = podNonRoot || truthy(get(sc, "runAsNonRoot")) || Number(scalar(get(sc, "runAsUser"))) > 0;
        if (!nonRoot) root0 ??= y.line(pairOf(c, "image") ?? c);
        const e = get(c, "env");
        if (isSeq(e)) for (const it of e.items) {
          const k = String(scalar(get(it, "name")) ?? "");
          const v = scalar(get(it, "value"));
          env.set(k, typeof v === "string" ? v : get(it, "valueFrom") ? "${from-secret}" : "");
          if (SECRET_KEY.test(k) && typeof v === "string" && looksLiteral(v)) secret = { key: k, line: y.line(pairOf(it, "value")) };
        }
      }
    }
    const mounts: Svc["mounts"] = [];
    const vols = get(pod, "volumes");
    if (isSeq(vols)) for (const v of vols.items) {
      const p = scalar(get(v, "hostPath", "path"));
      if (typeof p === "string" && hostPath(p)) mounts.push({ path: p, line: y.line(pairOf(get(v, "hostPath"), "path") ?? (v as Node)) });
    }
    const store = image ? storeOf(image) : undefined;
    const hostNs = ["hostNetwork", "hostPID", "hostIPC"].find((k) => truthy(get(pod, k)));
    svcs.push({
      id: `k8s:${f.name}:${name}`, file: f.name, line, name, ns, from: "kubernetes", image, store,
      open: store ? openStore(store, env, "") : undefined, env, secret, nets: [ns], privileged, cap, mounts, root: root0,
      labels, sa: String(scalar(get(pod, "serviceAccountName")) ?? "default"), answers: [name],
      hostNs: hostNs ? y.line(pairOf(pod, hostNs)) : undefined,
    });
  }
}

function nginxModel(f: StackFile, entries: Entry[]) {
  const { root } = parseNginx(f.text);
  const upstreams = new Map<string, string[]>();
  walk(root, (d) => {
    if (d.name === "upstream" && d.block) upstreams.set(d.args[0], d.block.filter((s) => s.name === "server").map((s) => s.args[0]?.split(":")[0] ?? ""));
  });
  const httpLimit = !!root.find((d) => d.name === "http")?.block?.some((c) => c.name === "limit_req");
  walk(root, (d) => {
    if (d.name !== "server" || !d.block || d.parent?.name === "upstream") return;
    const listens = d.block.filter((c) => c.name === "listen");
    const tls = listens.some((l) => l.args.includes("ssl")) || d.block.some((c) => c.name === "ssl_certificate");
    const targets: Entry["targets"] = [];
    let limited = httpLimit || d.block.some((c) => c.name === "limit_req");
    walk(d.block, (c) => {
      if (c.name === "limit_req") limited = true;
      if (c.name !== "proxy_pass") return;
      const hostPart = (c.args[0] ?? "").replace(/^[a-z]+:\/\//i, "").split("/")[0];
      if (hostPart.includes("$")) return;
      const h = hostPart.split(":")[0];
      for (const real of upstreams.get(h) ?? [h]) if (real) targets.push({ host: real, line: c.line });
    });
    if (!targets.length) return;
    // One entry per server: the TLS listener when there is one, so 80 and 443 are not two chains.
    const all = listens.length ? listens : [{ args: ["80"], line: d.line } as Directive];
    for (const l of [all.find((x) => x.args.includes("ssl")) ?? all[0]]) {
      const addr = l.args.find((a) => /^(\[?[\d.:a-f]*\]?:)?\d+$/i.test(a)) ?? "80";
      const local = /^(127\.0\.0\.1|\[?::1\]?|localhost):/.test(addr);
      if (local) continue;
      const port = addr.split(":").pop()!;
      entries.push({ id: `nginx:${f.name}:${port}:${d.line}`, file: f.name, line: l.line, label: `nginx:${port}`, port, tls: tls && (l.args.includes("ssl") || port === "443"), limited, targets, kind: "nginx" });
    }
  });
}

/** The line of one environment entry inside this service, not the first line of the file that mentions the name. */
function envLine(y: { line: (n: Node) => number }, s: unknown, key: string): number | undefined {
  const env = get(s, "environment");
  if (isMap(env)) for (const it of env.items as Pair<Node, Node>[]) if (String(scalar(it.key)) === key) return y.line(it.key);
  if (isSeq(env)) for (const it of env.items) if (isScalar(it) && String(it.value).split("=")[0] === key) return y.line(it as Node);
  return undefined;
}

function sshModel(f: StackFile): Ssh {
  const all = parseSshd(f.text).filter((l) => !l.match);
  const first = (k: string) => all.find((l) => l.key === k);
  const pw = first("passwordauthentication");
  const rootLogin = first("permitrootlogin");
  const fwd = first("allowtcpforwarding");
  const gw = first("gatewayports");
  const tun = first("permittunnel");
  const authLinks: Link[] = [];
  const pwWeak = !pw || /^yes$/i.test(pw.value);
  if (pwWeak) authLinks.push({ file: f.name, line: pw?.line ?? 1, rule: "SSH002", what: "Password logins are allowed" });
  if (rootLogin && /^yes$/i.test(rootLogin.value)) authLinks.push({ file: f.name, line: rootLogin.line, rule: "SSH001", what: "Root can log in" });
  return {
    file: f.name, auth: authLinks, authWeak: authLinks.length > 0,
    forwardOn: !fwd || /^(yes|all|remote)$/i.test(fwd.value),
    gateway: !!gw && /^(yes|clientspecified)$/i.test(gw.value),
    tunnel: !!tun && /^(yes|point-to-point|ethernet)$/i.test(tun.value),
    line: first("port")?.line ?? 1, port: first("port")?.value ?? "22", forwardLine: fwd?.line ?? 1,
  };
}

/** How useful the SSH server is as a relay into the network behind it, 0 to 100. */
export function pivotScore(s: { authWeak: boolean; rootLogin?: boolean; forwardOn: boolean; gateway: boolean; tunnel: boolean }, unhardened: boolean): number {
  return Math.min(100, (s.authWeak ? 35 : 0) + (s.forwardOn ? 20 : 0) + (s.gateway ? 15 : 0) + (s.tunnel ? 15 : 0) + (unhardened ? 25 : 0));
}

const hostName = (h: string) => h.split(".")[0].toLowerCase();

export function analyzeStack(files: StackFile[], opts: { reports?: FileReport[]; policy?: Policy } = {}): StackReport {
  const policy = opts.policy ?? EMPTY_POLICY;
  const base = opts.reports ?? files.map((f) => audit(f.name, f.text, f.kind));
  const reports = base.map((r, i) => applyPolicy(r, files[i].text, policy));
  const svcs: Svc[] = [];
  const ksvc: K8sService[] = [];
  const entries: Entry[] = [];
  const roles: Role[] = [];
  const binds: Binding[] = [];
  const ssh: Ssh[] = [];
  let netpol = false;
  files.forEach((f, i) => {
    const kind = reports[i]?.kind ?? f.kind ?? detect(f.name, f.text);
    if (reports[i]?.errors.length) return;
    if (kind === "compose" || kind === "kubernetes") {
      const y = new Yaml(f.text);
      if (kind === "compose") composeModel(f, y, svcs);
      else {
        k8sModel(f, y, svcs, ksvc, entries, roles, binds);
        if (/^kind:\s*NetworkPolicy\b/m.test(f.text)) netpol = true;
      }
    } else if (kind === "nginx") nginxModel(f, entries);
    else if (kind === "sshd") ssh.push(sshModel(f));
  });

  const nodes = new Map<string, GNode>();
  const edges: GEdge[] = [];
  const node = (n: GNode) => nodes.set(n.id, nodes.get(n.id) ?? n);
  const edge = (from: string, to: string, label: string) => {
    if (!edges.some((e) => e.from === from && e.to === to)) edges.push({ from, to, label });
  };
  const findingAt = (file: string, rule: string, line: number): Finding | undefined => reports.find((r) => r.name === file)?.findings.find((x) => x.rule === rule && x.line === line);
  const link = (file: string, line: number, rule: string | undefined, what: string): Link => ({ file, line, rule: rule && (findingAt(file, rule, line) ? rule : undefined), what });
  const chains: Chain[] = [];
  const hostNode = (): string => {
    node({ id: "host", label: "The host", type: "host", file: "", line: 0 });
    return "host";
  };
  const svcNode = (s: Svc) => {
    node({ id: s.id, label: s.name, type: s.store ? "data" : "workload", file: s.file, line: s.line });
    return s.id;
  };

  // 1. Host escape: a way out of the container, a path to the host, and root to use it.
  for (const s of svcs) {
    const out = s.privileged ?? s.cap;
    if (!out || !s.mounts.length || s.root === undefined) continue;
    const m = s.mounts[0];
    const privRule = s.from === "compose" ? (s.privileged ? "DC001" : "DC006") : s.privileged ? "K8S001" : "K8S006";
    const mountRule = s.from === "compose" ? "DC002" : "K8S008";
    const links: Link[] = [link(s.file, out, privRule, s.privileged ? "Runs privileged" : "Has a dangerous capability"), link(s.file, m.line, mountRule, `Mounts ${m.path}`), link(s.file, s.root, s.from === "kubernetes" ? "K8S002" : undefined, "Runs as root")];
    const id = svcNode(s);
    chains.push({
      id: `CH-HOST:${s.id}`, kind: "host-escape", title: `Host escape through ${s.name}`, severity: "critical",
      hops: [
        { file: s.file, line: s.line, label: `${s.name} runs as root` },
        { file: s.file, line: out, label: s.privileged ? "privileged: true removes isolation" : "a dangerous capability is added" },
        { file: s.file, line: m.line, label: `${m.path} from the host is mounted` },
        { file: s.file, line: m.line, label: "Full control of the host" },
      ],
      path: [id, hostNode()],
      breakSets: links.map((l) => [l]),
    });
    edge(id, "host", `mounts ${m.path}`);
  }

  // 2. Internet to data: an exposed entry, a service behind it, and a data store that is open or whose credentials sit in the file.
  const byName = (host: string): Svc[] => {
    const h = hostName(host);
    const direct = svcs.filter((s) => s.answers.includes(h) || s.name.toLowerCase() === h);
    const viaK8s = ksvc.filter((k) => k.name.toLowerCase() === h).flatMap((k) => svcs.filter((s) => s.from === "kubernetes" && s.ns === k.ns && Object.entries(k.selector).length > 0 && Object.entries(k.selector).every(([a, b]) => s.labels[a] === b)));
    return [...new Set([...direct, ...viaK8s])];
  };
  for (const e of entries) {
    node({ id: e.id, label: e.label, type: "entry", file: e.file, line: e.line });
    for (const t of e.targets) {
      for (const app of byName(t.host)) {
        edge(e.id, svcNode(app), "forwards to");
        if (app.store) continue;
        const stores = svcs.filter((d) => d.store && d !== app && (app.from === "compose" ? d.from === "compose" && d.nets.some((n) => app.nets.includes(n)) : d.from === "kubernetes" && d.ns === app.ns && !netpol));
        for (const d of stores) {
          const weakD = d.open;
          const weakApp = app.secret;
          if (!weakD && !weakApp) continue;
          const breakSet: Link[] = [];
          if (weakD) breakSet.push(link(d.file, d.line, d.from === "compose" ? "DC011" : undefined, `${STORE_NAME[d.store!]} ${weakD}`));
          if (weakApp) breakSet.push(link(app.file, weakApp.line, app.from === "compose" ? "DC005" : "K8S011", `\`${weakApp.key}\` is written in the file`));
          // The store's own line for DC011 is its image line.
          if (weakD && d.from === "compose") breakSet[0] = { ...breakSet[0], line: reports.find((r) => r.name === d.file)?.findings.find((x) => x.rule === "DC011" && x.message.startsWith(`\`${d.name}\``))?.line ?? d.line, rule: "DC011" };
          const weakEdge = !e.limited || !e.tls;
          const hops: Hop[] = [
            { file: e.file, line: e.line, label: `${e.label} is open to the internet${e.limited ? "" : " with no rate limit"}${e.tls ? "" : " and no TLS"}` },
            { file: e.file, line: t.line, label: `proxy_pass reaches ${app.name}` },
            ...(weakApp ? [{ file: app.file, line: weakApp.line, label: `${app.name} has \`${weakApp.key}\` written in its config` }] : []),
            { file: d.file, line: d.line, label: `${d.name} (${STORE_NAME[d.store!]}) is on the same network${weakD ? `, and ${weakD}` : ""}` },
          ];
          const dn = svcNode(d);
          edge(svcNode(app), dn, d.from === "compose" ? "shared network" : "same namespace");
          chains.push({
            id: `CH-DATA:${e.id}:${app.id}:${d.id}`, kind: "internet-to-data", title: `Internet to ${STORE_NAME[d.store!]} through ${app.name}`,
            severity: weakEdge ? "critical" : "high", hops, path: [e.id, app.id, dn], breakSets: [breakSet],
          });
        }
      }
    }
  }

  // 3. Bastion pivot: an SSH server that lets people in weakly, relays traffic, and sits beside containers that give the host away.
  const unhardened = svcs.filter((s) => s.privileged || s.cap || s.mounts.length || s.hostNs);
  for (const s of ssh) {
    const score = pivotScore(s, unhardened.length > 0);
    const id = `ssh:${s.file}`;
    node({ id, label: `sshd:${s.port}`, type: "ssh", file: s.file, line: s.line });
    if (!(s.authWeak && s.forwardOn && unhardened.length)) continue;
    const u = unhardened[0];
    const uOut = u.privileged ?? u.cap ?? u.mounts[0]?.line ?? u.hostNs ?? u.line;
    const uRule = u.privileged ? (u.from === "compose" ? "DC001" : "K8S001") : u.mounts.length ? (u.from === "compose" ? "DC002" : "K8S008") : undefined;
    const un = svcNode(u);
    edge(id, un, "tunnel into the network");
    edge(un, hostNode(), "container to host");
    chains.push({
      id: `CH-SSH:${s.file}`, kind: "bastion-pivot", title: "Bastion pivot through SSH", severity: "critical", pivot: score,
      hops: [
        { file: s.file, line: s.auth[0].line, label: s.auth[0].what },
        { file: s.file, line: s.forwardLine, label: `Forwarding is allowed${s.gateway ? ", and ports are open to the network" : ""}${s.tunnel ? ", with tunnel devices" : ""}` },
        { file: u.file, line: uOut, label: `${u.name} can be used to reach the host` },
      ],
      path: [id, un, "host"],
      breakSets: [...s.auth.map((a) => [a]), [link(u.file, uOut, uRule, `${u.name} can be used to reach the host`)]],
    });
  }

  // 4. A workload whose service account carries more power than its pod spec shows.
  const roleOf = (b: Binding): Role | undefined => roles.find((r) => r.kind === b.role.kind && r.name === b.role.name);
  for (const s of svcs.filter((x) => x.from === "kubernetes")) {
    for (const b of binds) {
      if (!b.subjects.some((x) => x.name === s.sa && x.ns === s.ns)) continue;
      const r = roleOf(b);
      if (!r) continue;
      const esc = r.rules.find(escalates);
      const sens = r.rules.find(sensitive);
      const star = r.rules.find((x) => x.verbs.includes("*") && x.resources.includes("*"));
      const pick = esc ?? star ?? sens;
      if (!pick) continue;
      const rule = esc ? "K8S016" : star ? "K8S013" : "K8S017";
      const id = svcNode(s);
      const rn = `role:${r.name}`;
      node({ id: rn, label: `${r.kind} ${r.name}`, type: "role", file: r.file, line: pick.line });
      edge(id, rn, `service account ${s.sa}`);
      chains.push({
        id: `CH-RBAC:${s.id}:${r.name}`, kind: "rbac-pivot", title: `${s.name} can use ${r.name} to take over the cluster`, severity: esc || star ? "critical" : "high",
        hops: [
          { file: s.file, line: s.line, label: `${s.name} runs as service account ${s.sa}` },
          { file: b.file, line: b.line, label: `${b.name} binds it to ${r.kind} ${r.name}` },
          { file: r.file, line: pick.line, label: esc ? "The role can escalate, bind or impersonate" : star ? "The role allows every action on every resource" : "The role can read secrets or open shells in pods" },
        ],
        path: [id, rn],
        breakSets: [[link(r.file, pick.line, rule, "Role grants too much")]],
      });
    }
  }

  // A chain can be accepted like any finding: `ignore: [{ rule: CH-HOST }]` or `disable: [CH-DATA]`.
  const tag = (c: Chain) => c.id.split(":")[0];
  const hidden = (c: Chain) => policy.disable.includes(tag(c)) || policy.ignore.some((i) => i.rule === tag(c) && (!i.file || c.hops.some((h) => fileMatches(i.file, h.file))) && (!policy.requireReason || i.reason));
  chains.splice(0, chains.length, ...chains.filter((c) => !hidden(c)));
  const { cut, broken } = minimalCut(chains, reports);
  const all: Finding[] = [...reports.flatMap((r) => r.findings), ...chains.map((c) => ({ rule: c.id, severity: c.severity, line: 0, message: c.title }))];
  return { reports, chains, nodes: [...nodes.values()], edges, cut, broken, ...stackGrade(all) };
}

/** True when `f` has a fix Redline can apply. */
const fixable = (reports: FileReport[], l: Link) => !!l.rule && !!reports.find((r) => r.name === l.file)?.findings.find((f) => f.rule === l.rule && f.line === l.line && f.edits?.length);
const key = (l: Link) => `${l.file}:${l.line}:${l.rule ?? l.what}`;

/**
 * The fewest edits that break the most chains: greedy, because a chain breaks once all links of
 * any one of its break sets are fixed. Ties go to fixes Redline can apply, then to higher severity.
 */
export function minimalCut(chains: Chain[], reports: FileReport[], max = 3): { cut: CutStep[]; broken: number } {
  const fixed = new Set<string>();
  const done = new Set<string>();
  const cut: CutStep[] = [];
  const isBroken = (c: Chain) => c.breakSets.some((set) => set.every((l) => fixed.has(key(l))));
  const candidates = new Map<string, Link>();
  for (const c of chains) for (const set of c.breakSets) for (const l of set) candidates.set(key(l), l);
  while (cut.length < max && done.size < chains.length) {
    let best: { l: Link; gain: string[]; score: number } | undefined;
    for (const l of candidates.values()) {
      if (fixed.has(key(l))) continue;
      fixed.add(key(l));
      const gain = chains.filter((c) => !done.has(c.id) && isBroken(c)).map((c) => c.id);
      fixed.delete(key(l));
      const sev = gain.reduce((s, id) => s + SEVERITY_RANK[chains.find((c) => c.id === id)!.severity], 0);
      const score = gain.length * 100 + (fixable(reports, l) ? 10 : 0) + sev;
      if (gain.length && (!best || score > best.score)) best = { l, gain, score };
    }
    if (!best) {
      // A chain that needs two fixes: pick the first link of its smallest set.
      const c = chains.find((x) => !done.has(x.id));
      const set = c?.breakSets.slice().sort((a, b) => a.length - b.length)[0];
      const l = set?.find((x) => !fixed.has(key(x)));
      if (!c || !l) break;
      fixed.add(key(l));
      cut.push({ link: l, fixable: fixable(reports, l), breaks: [] });
      for (const x of chains) if (isBroken(x) && !done.has(x.id)) {
        done.add(x.id);
        cut[cut.length - 1].breaks.push(x.id);
      }
      continue;
    }
    fixed.add(key(best.l));
    for (const id of best.gain) done.add(id);
    cut.push({ link: best.l, fixable: fixable(reports, best.l), breaks: best.gain });
  }
  return { cut, broken: done.size };
}

