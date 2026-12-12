import type { Node, Pair, YAMLMap } from "yaml";
import { scanSecrets } from "./credscan";
import { parseNginx, walk, type Directive } from "./nginx";
import { parseSshd } from "./sshd";
import type { Edit, Finding, Kind, Rule } from "./types";
import { get, isMap, isScalar, isSeq, pairOf, scalar, Yaml } from "./yamlkit";

const ref = (label: string, url: string) => ({ label, url });
const CIS = ref("CIS Docker Benchmark", "https://www.cisecurity.org/benchmark/docker");
const NSA = ref("NSA/CISA Kubernetes Hardening Guide", "https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF");
const RBAC = ref("Kubernetes RBAC good practices", "https://kubernetes.io/docs/concepts/security/rbac-good-practices/");
const OWASP_A10 = ref("OWASP Top 10: Server-Side Request Forgery", "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/");
const OWASP_A07 = ref("OWASP Top 10: Identification and Authentication Failures", "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/");
const MAN = ref("sshd_config manual", "https://man.openbsd.org/sshd_config");

export const MORE_RULES: Rule[] = [
  { id: "SEC001", kind: "any", title: "Credential written into the file", severity: "high", autofix: false, why: "A key, token, private key or password sits in plain text. Config files go into Git, images and CI logs, and anything that can read them can use the credential.", fix: "Revoke it, then load it from a secret store or an environment variable that is not committed.", refs: [OWASP_A07] },
  { id: "DC009", kind: "compose", title: "Privilege gain not blocked", severity: "low", autofix: true, why: "Without `no-new-privileges`, a setuid program inside the container can raise the process above the user it started as.", fix: "Add `security_opt: [\"no-new-privileges:true\"]`.", refs: [CIS] },
  { id: "DC010", kind: "compose", title: "No memory or CPU limit", severity: "low", autofix: false, why: "One runaway or attacked container can take all the memory of the host and stop every other service on it.", fix: "Set `mem_limit` and `cpus`, or `deploy.resources.limits`.", refs: [CIS] },
  { id: "DC011", kind: "compose", title: "Data store without a password", severity: "high", autofix: false, why: "Anything that can reach the container's port can read and change the data. On a shared network that includes every other service, so one compromised web container is enough.", fix: "Set the image's password variable from a secret, and keep the port off the host.", refs: [OWASP_A07] },
  { id: "K8S016", kind: "kubernetes", title: "Role can grant itself more power", severity: "high", autofix: false, why: "`escalate`, `bind` and `impersonate` let a subject get permissions it was never given. A workload holding them can become cluster admin.", fix: "Remove the verb. Only a small, audited admin role should have it.", refs: [RBAC] },
  { id: "K8S017", kind: "kubernetes", title: "Role can read secrets or open shells in pods", severity: "medium", autofix: false, why: "`get` or `list` on secrets exposes every credential in the namespace. `pods/exec` and `pods/attach` run commands inside other workloads.", fix: "Name the exact secrets with `resourceNames`, and keep exec for people, not service accounts.", refs: [RBAC, NSA] },
  { id: "K8S018", kind: "kubernetes", title: "Moving image tag may not be pulled", severity: "low", autofix: false, why: "With a tag that moves (or no tag) and `imagePullPolicy` other than `Always`, each node keeps whichever copy it pulled first, so nodes run different code.", fix: "Pin a version tag or digest.", refs: [NSA] },
  { id: "NG012", kind: "nginx", title: "No request rate limit", severity: "medium", autofix: false, why: "A server that forwards requests to an application with no `limit_req` lets one client send as many as the connection allows. That is brute force on logins and cheap denial of service.", fix: "Define `limit_req_zone` in `http` and apply `limit_req` in the server or location.", refs: [ref("nginx limit_req", "https://nginx.org/en/docs/http/ngx_http_limit_req_module.html")] },
  { id: "NG013", kind: "nginx", title: "Upstream chosen by the request", severity: "high", autofix: false, why: "When `proxy_pass` takes its host from `$arg_*`, `$http_*` or the Host header, a visitor decides where nginx connects. That is server-side request forgery: it can reach internal services and cloud metadata.", fix: "Use a fixed upstream, or map the visitor's value to a short list of allowed hosts.", refs: [OWASP_A10] },
  { id: "SSH013", kind: "sshd", title: "Server can be used as a tunnel", severity: "medium", autofix: false, why: "`AllowTcpForwarding`, `GatewayPorts` and `PermitTunnel` together turn the server into a relay into the network behind it for anyone who can log in.", fix: "Set `AllowTcpForwarding no`, `GatewayPorts no` and `PermitTunnel no`, and allow forwarding only inside a `Match` block for the users who need it.", refs: [MAN] },
];

const sev = (id: string) => MORE_RULES.find((r) => r.id === id)!.severity;
const base = (image: string) => image.split("@")[0].split("/").pop()!.split(":")[0].toLowerCase();

export type Store = "postgres" | "mysql" | "redis" | "mongo";
export function storeOf(image: string): Store | undefined {
  const b = base(image);
  if (/^(postgres|postgresql|postgis|timescaledb|pgvector)$/.test(b)) return "postgres";
  if (/^(mysql|mariadb|percona|mysql-server)$/.test(b)) return "mysql";
  if (/^(redis|redis-stack|redis-stack-server|valkey|keydb)$/.test(b)) return "redis";
  if (/^(mongo|mongodb|mongodb-community-server)$/.test(b)) return "mongo";
  return undefined;
}
export const STORE_PORT: Record<Store, number> = { postgres: 5432, mysql: 3306, redis: 6379, mongo: 27017 };
export const STORE_NAME: Record<Store, string> = { postgres: "PostgreSQL", mysql: "MySQL", redis: "Redis", mongo: "MongoDB" };

/** Why this data store accepts anyone, or undefined when a password is set. */
export function openStore(store: Store, env: Map<string, string>, command: string): string | undefined {
  const has = (...ks: string[]) => ks.some((k) => (env.get(k) ?? "") !== "");
  const yes = (k: string) => /^(yes|true|1)$/i.test(env.get(k) ?? "");
  if (store === "postgres") {
    if (/^trust$/i.test(env.get("POSTGRES_HOST_AUTH_METHOD") ?? "")) return "it trusts every connection (`POSTGRES_HOST_AUTH_METHOD=trust`)";
    if (yes("ALLOW_EMPTY_PASSWORD")) return "it allows an empty password";
    if (!has("POSTGRES_PASSWORD", "POSTGRES_PASSWORD_FILE", "POSTGRESQL_PASSWORD", "POSTGRESQL_POSTGRES_PASSWORD")) return "no `POSTGRES_PASSWORD` is set";
  }
  if (store === "mysql") {
    if (yes("MYSQL_ALLOW_EMPTY_PASSWORD") || yes("MARIADB_ALLOW_EMPTY_ROOT_PASSWORD") || yes("ALLOW_EMPTY_PASSWORD")) return "it allows an empty root password";
    if (!has("MYSQL_ROOT_PASSWORD", "MYSQL_ROOT_PASSWORD_FILE", "MYSQL_RANDOM_ROOT_PASSWORD", "MARIADB_ROOT_PASSWORD", "MARIADB_ROOT_PASSWORD_FILE", "MARIADB_RANDOM_ROOT_PASSWORD", "MYSQL_PASSWORD")) return "no root password is set";
  }
  if (store === "redis") {
    if (yes("ALLOW_EMPTY_PASSWORD")) return "it allows an empty password";
    if (!/requirepass|--aclfile|ACL/i.test(command) && !has("REDIS_PASSWORD", "REDIS_PASSWORD_FILE") && !/requirepass/i.test(env.get("REDIS_ARGS") ?? "")) return "it has no `requirepass`";
  }
  if (store === "mongo") {
    if (!/--auth\b/.test(command) && !has("MONGO_INITDB_ROOT_PASSWORD", "MONGO_INITDB_ROOT_PASSWORD_FILE", "MONGODB_ROOT_PASSWORD", "MONGODB_ROOT_PASSWORD_FILE")) return "authentication is not turned on";
  }
  return undefined;
}

export function envOf(s: unknown): Map<string, string> {
  const m = new Map<string, string>();
  const env = get(s, "environment");
  if (isMap(env)) for (const it of env.items as Pair<Node, Node>[]) m.set(String(scalar(it.key)), String(scalar(it.value) ?? ""));
  if (isSeq(env)) for (const it of env.items) if (isScalar(it)) m.set(String(it.value).split("=")[0], String(it.value).split("=").slice(1).join("="));
  return m;
}
export function commandOf(s: unknown): string {
  const parts: string[] = [];
  for (const k of ["command", "entrypoint"]) {
    const v = get(s, k);
    if (isScalar(v)) parts.push(String(v.value));
    if (isSeq(v)) for (const x of v.items) if (isScalar(x)) parts.push(String(x.value));
  }
  return parts.join(" ");
}

function composeMore(y: Yaml): Finding[] {
  const out: Finding[] = [];
  const add = (rule: string, line: number, message: string, edits?: Edit[]) => out.push({ rule, severity: sev(rule), line, message, edits });
  for (const doc of y.docs) {
    const services = get(doc.contents, "services");
    if (!isMap(services)) continue;
    for (const svc of services.items as Pair<Node, YAMLMap>[]) {
      const name = String(scalar(svc.key));
      const s = svc.value;
      if (!isMap(s)) continue;
      const at = y.line(svc);

      const sec = get(s, "security_opt");
      const hasNnp = isSeq(sec) && sec.items.some((o) => isScalar(o) && /^no-new-privileges(:|=)?(true)?$/.test(String(o.value)));
      if (!hasNnp) {
        const ind = y.indent(s);
        let edits: Edit[] | undefined;
        if (!sec && !s.flow) edits = [{ start: y.lastLine(s) + 1, end: y.lastLine(s) + 1, lines: [`${ind}security_opt:`, `${ind}  - no-new-privileges:true`] }];
        else if (isSeq(sec) && !sec.flow && sec.items.length) {
          const last = sec.items[sec.items.length - 1] as Node;
          const text = y.lines[y.line(last) - 1] ?? "";
          const dash = text.match(/^(\s*-\s+)/);
          if (dash) edits = [{ start: y.line(last) + 1, end: y.line(last) + 1, lines: [`${dash[1]}no-new-privileges:true`] }];
        }
        add("DC009", at, `\`${name}\` can gain privileges through setuid programs.`, edits);
      }

      const limits = get(s, "deploy", "resources", "limits");
      const hasLimit = !!(scalar(get(s, "mem_limit")) || scalar(get(s, "cpus")) || scalar(get(s, "cpu_count")) || scalar(get(s, "memswap_limit")) || (isMap(limits) && (get(limits, "memory") || get(limits, "cpus"))));
      if (!hasLimit) add("DC010", at, `\`${name}\` has no memory or CPU limit.`);

      const image = scalar(get(s, "image"));
      const store = typeof image === "string" ? storeOf(image) : undefined;
      if (store) {
        const why = openStore(store, envOf(s), commandOf(s));
        if (why) add("DC011", y.line(pairOf(s, "image")), `\`${name}\` runs ${STORE_NAME[store]} and ${why}.`);
      }
    }
  }
  return out;
}

const WORKLOADS = new Set(["Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "ReplicationController"]);
const items = (n: unknown): string[] => (isSeq(n) ? n.items.filter(isScalar).map((x) => String(x.value)) : []);

export type RbacRule = { verbs: string[]; resources: string[]; groups: string[]; line: number };
export function rbacRules(y: Yaml, root: unknown): RbacRule[] {
  const rules = get(root, "rules");
  if (!isSeq(rules)) return [];
  return rules.items.map((r) => ({ verbs: items(get(r, "verbs")), resources: items(get(r, "resources")), groups: items(get(r, "apiGroups")), line: y.line(r as Node) }));
}
export const ESCALATING = new Set(["escalate", "bind", "impersonate"]);
const readsSecrets = (r: RbacRule) => r.resources.includes("secrets") && r.verbs.some((v) => ["get", "list", "watch", "*"].includes(v));
const opensShell = (r: RbacRule) => r.resources.some((x) => x === "pods/exec" || x === "pods/attach" || x === "pods/portforward") && r.verbs.some((v) => ["create", "get", "*"].includes(v));
export const escalates = (r: RbacRule) => r.verbs.some((v) => ESCALATING.has(v));
export const sensitive = (r: RbacRule) => readsSecrets(r) || opensShell(r);

function k8sMore(y: Yaml): Finding[] {
  const out: Finding[] = [];
  const add = (rule: string, line: number, message: string, severity = sev(rule)) => out.push({ rule, severity, line, message });
  for (const doc of y.docs) {
    const root = doc.contents;
    if (!isMap(root)) continue;
    const kind = String(scalar(get(root, "kind")) ?? "");
    const name = String(scalar(get(root, "metadata", "name")) ?? kind);
    if (kind === "Role" || kind === "ClusterRole") {
      for (const r of rbacRules(y, root)) {
        const bad = r.verbs.filter((v) => ESCALATING.has(v));
        if (bad.length) add("K8S016", r.line, `\`${kind} ${name}\` allows ${bad.map((b) => `\`${b}\``).join(", ")}.`, kind === "ClusterRole" ? "critical" : "high");
        if (sensitive(r)) add("K8S017", r.line, `\`${kind} ${name}\` ${readsSecrets(r) ? "can read secrets" : "can open a shell in pods"}.`, kind === "ClusterRole" ? "high" : "medium");
      }
    }
    const podPath = kind === "Pod" ? ["spec"] : kind === "CronJob" ? ["spec", "jobTemplate", "spec", "template", "spec"] : ["spec", "template", "spec"];
    if (!WORKLOADS.has(kind)) continue;
    const pod = get(root, ...podPath);
    if (!isMap(pod)) continue;
    for (const group of ["containers", "initContainers"]) {
      const list = get(pod, group);
      if (!isSeq(list)) continue;
      for (const c of list.items) {
        if (!isMap(c)) continue;
        const image = scalar(get(c, "image"));
        const policy = scalar(get(c, "imagePullPolicy"));
        if (typeof image !== "string" || image.includes("@sha256:")) continue;
        const tag = image.split("/").pop()!.split(":")[1];
        if ((!tag || tag === "latest") && policy && policy !== "Always") add("K8S018", y.line(pairOf(c, "imagePullPolicy")), `\`${image}\` can change, but \`imagePullPolicy: ${policy}\` keeps the first copy each node pulled.`);
      }
    }
  }
  return out;
}

/** Variables a visitor controls: query arguments, request headers, the Host and the path. */
const VISITOR = /^(arg_\w+|args|query_string|http_\w+|host|http_host|request_uri|uri|document_uri|cookie_\w+|request)$/;

function nginxMore(text: string): Finding[] {
  const { root } = parseNginx(text);
  const out: Finding[] = [];
  const add = (rule: string, line: number, message: string) => out.push({ rule, severity: sev(rule), line, message });
  const limited = (d: Directive | undefined): boolean => {
    for (let b = d; b; b = b.parent) if ((b.block ?? []).some((c) => c.name === "limit_req")) return true;
    return root.some((c) => c.name === "limit_req");
  };
  const http = root.find((d) => d.name === "http");
  const httpLimited = !!http?.block?.some((c) => c.name === "limit_req");
  const seen = new Set<Directive>();
  walk(root, (d) => {
    if (d.name !== "proxy_pass" && d.name !== "fastcgi_pass" && d.name !== "uwsgi_pass") return;
    const target = d.args[0] ?? "";
    if (d.name === "proxy_pass") {
      const hostPart = target.replace(/^[a-z]+:\/\//i, "").split("/")[0];
      const bad = [...hostPart.matchAll(/\$\{?(\w+)\}?/g)].map((m) => m[1]).find((v) => VISITOR.test(v));
      if (bad) add("NG013", d.line, `\`proxy_pass ${target}\` takes the upstream from \`$${bad}\`, which the visitor controls.`);
    }
    // The nearest server is where rate limits are expected.
    let srv: Directive | undefined = d.parent;
    while (srv && srv.name !== "server") srv = srv.parent;
    if (srv && !seen.has(srv) && !limited(d.parent) && !httpLimited) {
      seen.add(srv);
      add("NG012", srv.line, "This server forwards requests with no `limit_req` anywhere above or inside it.");
    }
  });
  return out;
}

function sshdMore(text: string): Finding[] {
  const all = parseSshd(text).filter((l) => !l.match);
  const first = (k: string) => all.find((l) => l.key === k);
  const fwd = first("allowtcpforwarding");
  const gw = first("gatewayports");
  const tun = first("permittunnel");
  // AllowTcpForwarding defaults to yes; the others default to no.
  const fwdOn = !fwd || /^(yes|all|remote)$/i.test(fwd.value);
  const gwOn = !!gw && /^(yes|clientspecified)$/i.test(gw.value);
  const tunOn = !!tun && /^(yes|point-to-point|ethernet)$/i.test(tun.value);
  if (fwdOn && (gwOn || tunOn)) {
    const l = [gw, tun].filter((x) => x && /^(yes|clientspecified|point-to-point|ethernet)$/i.test(x.value))[0]!;
    return [{ rule: "SSH013", severity: sev("SSH013"), line: l.line, message: `Forwarding is allowed${gwOn ? ", forwarded ports are open to the network" : ""}${tunOn ? ", and tunnel devices are allowed" : ""}.` }];
  }
  return [];
}

/** Per-file checks added on top of each kind's own checker. */
export function checkMore(kind: Kind, text: string, y?: Yaml): Finding[] {
  if (kind === "compose" && y) return composeMore(y);
  if (kind === "kubernetes" && y) return k8sMore(y);
  if (kind === "nginx") return nginxMore(text);
  if (kind === "sshd") return sshdMore(text);
  return [];
}

const SECRET_RULES = new Set(["DC005", "K8S011", "DF003", "DF013"]);
/** Credentials by shape or randomness. A line that a name-based rule already flagged is not reported twice. */
export function checkSecrets(text: string, existing: Finding[]): Finding[] {
  const taken = new Set(existing.filter((f) => SECRET_RULES.has(f.rule)).map((f) => f.line));
  const lines = new Set<number>();
  const out: Finding[] = [];
  for (const h of scanSecrets(text)) {
    if (taken.has(h.line) || lines.has(h.line)) continue;
    lines.add(h.line);
    out.push({ rule: "SEC001", severity: h.severity, line: h.line, message: `Looks like a ${h.kind.toLowerCase()}: \`${h.masked}\`.` });
  }
  return out;
}
