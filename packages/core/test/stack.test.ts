import { describe, expect, it } from "vitest";
import { analyzeStack, applyEdits, applyPolicy, csvCell, toCsv, fix, STACKS, audit, EMPTY_POLICY, inlineIgnores, minimalCut, parsePolicy, sarifFor, scanSecrets, toMarkdown, verifyCommands, type StackFile } from "../src";
import { FIXTURES } from "./fixtures";
import { CHAIN_CASES } from "./chains-corpus";
import { applyBaseline, makeBaseline, parseBaseline } from "../src";

const NGINX = (extra = "", tls = false) => `http {
    server_tokens off;
    ${extra}
    server {
        listen ${tls ? "443 ssl" : "80"};
        ${tls ? "ssl_certificate /c.pem;" : ""}
        server_name site.example.com;
        location / {
            proxy_pass http://api:8000;
        }
    }
}
`;
const HARD = `    mem_limit: 512m
    security_opt: ["no-new-privileges:true"]
`;
const COMPOSE = (db: string, api = "", apiNets = "", dbNets = "") => `services:
  api:
    image: ghcr.io/example/api:1.0.0
${apiNets}${api}${HARD}  db:
    image: postgres:16.4
${dbNets}${db}${HARD}`;
const f = (name: string, text: string): StackFile => ({ name, text });

describe("internet to data chain", () => {
  const stack = analyzeStack([f("nginx.conf", NGINX()), f("compose.yaml", COMPOSE(""))]);
  it("keeps the single findings at their own level", () => {
    const rule = (id: string) => stack.reports.flatMap((r) => r.findings).find((x) => x.rule === id);
    expect(rule("NG012")?.severity).toBe("medium");
    expect(rule("DC011")?.severity).toBe("high");
  });
  it("links them into one critical chain with the exact hops", () => {
    expect(stack.chains).toHaveLength(1);
    const c = stack.chains[0];
    expect(c.kind).toBe("internet-to-data");
    expect(c.severity).toBe("critical");
    expect(c.hops.map((h) => h.file)).toEqual(["nginx.conf", "nginx.conf", "compose.yaml"]);
    expect(c.hops[0].label).toContain("nginx:80");
    expect(c.hops[1].label).toContain("api");
    expect(c.hops[2].label).toContain("db");
    expect(c.path).toHaveLength(3);
  });
  it("does not link a data store with a password", () => {
    const s = analyzeStack([f("nginx.conf", NGINX()), f("compose.yaml", COMPOSE("    environment:\n      POSTGRES_PASSWORD_FILE: /run/secrets/db\n"))]);
    expect(s.chains).toEqual([]);
  });
  it("does not link services on different networks", () => {
    const s = analyzeStack([f("nginx.conf", NGINX()), f("compose.yaml", COMPOSE("", "", "    networks: [front]\n", "    networks: [back]\n"))]);
    expect(s.chains).toEqual([]);
    const shared = analyzeStack([f("nginx.conf", NGINX()), f("compose.yaml", COMPOSE("", "", "    networks: [front, back]\n", "    networks: [back]\n"))]);
    expect(shared.chains).toHaveLength(1);
  });
  it("links through a literal secret even when the store has a password", () => {
    const s = analyzeStack([f("nginx.conf", NGINX()), f("compose.yaml", COMPOSE("    environment:\n      POSTGRES_PASSWORD: \"${PG}\"\n", "    environment:\n      DB_PASSWORD: hunter2hunter2\n"))]);
    expect(s.chains).toHaveLength(1);
    expect(s.chains[0].hops.some((h) => h.label.includes("DB_PASSWORD"))).toBe(true);
  });
  it("drops to high when the edge is rate limited and encrypted", () => {
    const s = analyzeStack([f("nginx.conf", NGINX("limit_req_zone $binary_remote_addr zone=z:10m rate=5r/s;\n    limit_req zone=z;", true)), f("compose.yaml", COMPOSE(""))]);
    expect(s.chains[0].severity).toBe("high");
  });
  it("resolves an upstream block to the service behind it", () => {
    const text = NGINX().replace("http://api:8000", "http://backend").replace("server {", "upstream backend { server api:8000; }\n    server {");
    expect(analyzeStack([f("nginx.conf", text), f("compose.yaml", COMPOSE(""))]).chains).toHaveLength(1);
  });
});

describe("host escape chain", () => {
  const svc = (user: string, mount = "      - /var/run/docker.sock:/var/run/docker.sock\n") => `services:\n  agent:\n    image: example/agent:1.0\n    privileged: true\n${user}    volumes:\n${mount}${HARD}`;
  it("needs a way out, a path to the host and root together", () => {
    const s = analyzeStack([f("compose.yaml", svc(""))]);
    expect(s.chains.map((c) => c.kind)).toEqual(["host-escape"]);
    expect(s.chains[0].breakSets).toHaveLength(3);
    expect(analyzeStack([f("compose.yaml", svc('    user: "1000"\n'))]).chains).toEqual([]);
    expect(analyzeStack([f("compose.yaml", svc("", "      - ./data:/data\n"))]).chains).toEqual([]);
  });
  it("finds the same chain in a Kubernetes pod", () => {
    const y = `apiVersion: v1
kind: Pod
metadata:
  name: node-tool
spec:
  containers:
    - name: t
      image: example/t:1
      securityContext:
        privileged: true
  volumes:
    - name: host
      hostPath:
        path: /
`;
    expect(analyzeStack([f("pod.yaml", y)]).chains.map((c) => c.kind)).toEqual(["host-escape"]);
    expect(analyzeStack([f("pod.yaml", y.replace("privileged: true", "privileged: true\n        runAsNonRoot: true"))]).chains).toEqual([]);
  });
});

describe("bastion pivot chain", () => {
  const agent = f("compose.yaml", `services:\n  agent:\n    image: example/agent:1.0\n    privileged: true\n${HARD}`);
  it("joins weak SSH login, forwarding and a container that gives the host away", () => {
    const s = analyzeStack([f("sshd_config", "PasswordAuthentication yes\nAllowTcpForwarding yes\nGatewayPorts yes\n"), agent]);
    const c = s.chains.find((x) => x.kind === "bastion-pivot")!;
    expect(c.severity).toBe("critical");
    expect(c.pivot).toBeGreaterThanOrEqual(80);
  });
  it("uses the first value sshd reads", () => {
    const hardFirst = analyzeStack([f("sshd_config", "PasswordAuthentication no\nPasswordAuthentication yes\nAllowTcpForwarding yes\n"), agent]);
    expect(hardFirst.chains.some((c) => c.kind === "bastion-pivot")).toBe(false);
    const weakFirst = analyzeStack([f("sshd_config", "PasswordAuthentication yes\nPasswordAuthentication no\nAllowTcpForwarding yes\n"), agent]);
    expect(weakFirst.chains.some((c) => c.kind === "bastion-pivot")).toBe(true);
  });
  it("is not raised when forwarding is off", () => {
    expect(analyzeStack([f("sshd_config", "PasswordAuthentication yes\nAllowTcpForwarding no\n"), agent]).chains.some((c) => c.kind === "bastion-pivot")).toBe(false);
  });
});

describe("service account chain", () => {
  const yaml = (verbs: string) => `apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: team
spec:
  selector:
    matchLabels: { app: worker }
  template:
    metadata:
      labels: { app: worker }
    spec:
      serviceAccountName: worker-sa
      containers:
        - name: w
          image: example/w:1.0.0
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: power
  namespace: team
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["clusterroles"]
    verbs: [${verbs}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: worker-power
  namespace: team
subjects:
  - kind: ServiceAccount
    name: worker-sa
    namespace: team
roleRef:
  kind: Role
  name: power
  apiGroup: rbac.authorization.k8s.io
`;
  it("flags a clean pod whose service account can escalate", () => {
    const s = analyzeStack([f("app.yaml", yaml('"escalate", "get"'))]);
    expect(s.chains.map((c) => c.kind)).toEqual(["rbac-pivot"]);
    expect(s.chains[0].severity).toBe("critical");
  });
  it("is quiet for a harmless role", () => {
    expect(analyzeStack([f("app.yaml", yaml('"get"'))]).chains).toEqual([]);
  });
});

describe("minimal cut set", () => {
  it("breaks every chain with the fewest edits", () => {
    const files = [
      f("nginx.conf", NGINX()),
      f("compose.yaml", `${COMPOSE("")}  agent:\n    image: example/agent:1.0\n    privileged: true\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n${HARD}`),
    ];
    const s = analyzeStack(files);
    expect(s.chains.map((c) => c.kind).sort()).toEqual(["host-escape", "internet-to-data"]);
    expect(s.cut.length).toBeLessThanOrEqual(3);
    expect(s.broken).toBe(2);
  });
  it("prefers the one fix that breaks two chains", () => {
    const rep = analyzeStack([f("compose.yaml", "services: {}\n")]).reports;
    const link = (rule: string) => ({ file: "a", line: 1, rule, what: rule });
    const chains = [
      { id: "1", kind: "host-escape", title: "", severity: "critical", hops: [], path: [], breakSets: [[link("A")], [link("B")]] },
      { id: "2", kind: "host-escape", title: "", severity: "critical", hops: [], path: [], breakSets: [[link("B")], [link("C")]] },
    ] as Parameters<typeof minimalCut>[0];
    const r = minimalCut(chains, rep);
    expect(r.cut).toHaveLength(1);
    expect(r.cut[0].link.rule).toBe("B");
    expect(r.broken).toBe(2);
  });
});

describe("secrets", () => {
  const AWS = "AKIAIOSFODNN7EXAMPLE";
  const PEM = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----";
  const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const files = [f("compose.yaml", `services:\n  a:\n    image: x:1\n    environment:\n      - CLOUD=${AWS}\n      - SESSION=${JWT}\n${HARD}`), f("Dockerfile", `FROM alpine:3.20\nUSER app\nRUN echo '${PEM.replace(/\n/g, "\\n")}'\n`), f("deploy.yaml", `kind: ConfigMap\napiVersion: v1\nmetadata:\n  name: c\ndata:\n  key: |\n    ${PEM.split("\n").join("\n    ")}\n`)];
  it("finds credentials by shape", () => {
    const kinds = files.flatMap((x) => scanSecrets(x.text)).map((h) => h.kind);
    expect(kinds).toEqual(expect.arrayContaining(["AWS access key", "JSON web token", "Private key"]));
  });
  it("does not flag image digests, placeholders or plain words", () => {
    const text = "FROM alpine@sha256:" + "a".repeat(64) + "\nENV TOKEN=${TOKEN}\nENV PASSWORD=changeme\nENV API_KEY=somethingplainwords\n";
    expect(scanSecrets(text)).toEqual([]);
  });
  it("never lets a credential into the Markdown or SARIF export", () => {
    const stack = analyzeStack(files);
    const md = toMarkdown(stack, files);
    const sarif = JSON.stringify(sarifFor(stack, files));
    for (const secret of [AWS, JWT, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"]) {
      expect(md).not.toContain(secret);
      expect(sarif).not.toContain(secret);
    }
    expect(md).toContain("AKIA************");
  });
});

describe("policy and inline ignores", () => {
  const text = "services:\n  a:\n    image: x:1\n    # redline-ignore: DC001 reason=\"batch job, bounded elsewhere\"\n    privileged: true\n";
  it("hides a finding with an inline comment and keeps a record of it", () => {
    const r = applyPolicy(audit("compose.yaml", text), text);
    expect(r.findings.some((x) => x.rule === "DC001")).toBe(false);
    expect(r.suppressed?.[0]).toMatchObject({ rule: "DC001", by: "inline", reason: "batch job, bounded elsewhere" });
    const other = text.replace("DC001 reason", "DC002 reason");
    expect(applyPolicy(audit("compose.yaml", other), other).findings.some((x) => x.rule === "DC001")).toBe(true);
  });
  it("reads .redline.yaml and applies it", () => {
    const { policy, errors } = parsePolicy("disable: [DC009]\nignore:\n  - rule: DC010\n    file: compose.yaml\n    reason: bounded\nseverity:\n  DC001: high\nrequireReason: true\n");
    expect(errors).toEqual([]);
    const plain = text.replace(/.*redline-ignore.*\n/, "");
    const r = applyPolicy(audit("compose.yaml", plain), plain, policy);
    expect(r.findings.some((x) => x.rule === "DC009" || x.rule === "DC010")).toBe(false);
    expect(r.findings.find((x) => x.rule === "DC001")?.severity).toBe("high");
  });
  it("refuses an ignore without a reason when one is required", () => {
    const { policy } = parsePolicy("ignore:\n  - rule: DC010\nrequireReason: true\n");
    expect(applyPolicy(audit("compose.yaml", text), text, policy).findings.some((x) => x.rule === "DC010")).toBe(true);
  });
  it("reports a policy it cannot read instead of guessing", () => {
    expect(parsePolicy("disable: nope\nfailOn: loud\nsurprise: 1\n").errors).toHaveLength(3);
    expect(parsePolicy(": : :").errors.length).toBeGreaterThan(0);
  });
  it("lets a policy accept a whole chain", () => {
    const files = [f("compose.yaml", `services:\n  a:\n    image: x:1\n    privileged: true\n    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]\n${HARD}`)];
    expect(analyzeStack(files).chains).toHaveLength(1);
    expect(analyzeStack(files, { policy: parsePolicy("disable: [CH-HOST]\n").policy }).chains).toEqual([]);
    expect(inlineIgnores("a: 1 # redline-ignore: K8S014 reason=\"x\"\n")[0].target).toBe(1);
    expect(EMPTY_POLICY.disable).toEqual([]);
  });
});

describe("verification commands", () => {
  it("names the real tool for each kind and quotes odd file names", () => {
    expect(verifyCommands("nginx", "nginx.conf")).toEqual(["nginx -t -c nginx.conf"]);
    expect(verifyCommands("kubernetes", "deploy.yaml")[0]).toContain("--dry-run=server");
    expect(verifyCommands("sshd", "sshd_config")).toHaveLength(2);
    expect(verifyCommands("compose", "my file.yml")[0]).toContain("'my file.yml'");
  });
});

describe("round trip: every offered fix removes its finding and keeps the file readable", () => {
  for (const x of FIXTURES) {
    const before = audit(x.file, x.text);
    for (const fnd of before.findings.filter((y) => y.edits?.length)) {
      it(`${x.name}: ${fnd.rule} on line ${fnd.line}`, () => {
        const patched = applyEdits(x.text, [fnd]).text;
        const after = audit(x.file, patched, before.kind ?? undefined);
        expect(after.errors.length).toBeLessThanOrEqual(before.errors.length);
        const count = (r: typeof before) => r.findings.filter((y) => y.rule === fnd.rule).length;
        expect(count(after), `${fnd.rule} still reported after its own fix`).toBeLessThan(count(before));
      });
    }
  }
});

describe("multi-stage Dockerfile", () => {
  it("does not report package bloat in a build-only stage, but does in the shipped one", () => {
    const build = "FROM golang:1.22.5 AS build\nRUN apt-get update && apt-get install -y build-essential\nRUN go build -o /out/app .\n\nFROM gcr.io/distroless/static-debian12:nonroot\nCOPY --from=build /out/app /app\nUSER nonroot\nCMD [\"/app\"]\n";
    expect(audit("Dockerfile", build).findings.map((x) => x.rule)).toEqual([]);
    const shipped = "FROM debian:12.5 AS base\nRUN apt-get update && apt-get install -y curl\nFROM base\nUSER 1000\nCMD [\"sleep\"]\n";
    expect(audit("Dockerfile", shipped).findings.map((x) => x.rule)).toContain("DF006");
  });
  it("ignores root and build tools in a builder stage when the final stage is not root", () => {
    const text = "FROM node:20.11-alpine AS builder\nUSER root\nRUN apk add --no-cache curl\nWORKDIR /app\nCOPY . .\nRUN npm ci && npm run build\n\nFROM gcr.io/distroless/nodejs20-debian12:nonroot\nCOPY --from=builder /app/dist /app\nUSER nonroot\nCMD [\"/app/server.js\"]\n";
    const r = audit("Dockerfile", text);
    expect(r.findings.map((x) => x.rule)).toEqual([]);
  });
});

describe("csv export", () => {
  it("turns formula prefixes into plain text and quotes commas", () => {
    expect(csvCell("=HYPERLINK(\"x\")")).toBe("\"'=HYPERLINK(\"\"x\"\")\"");
    for (const p of ["+1", "-1", "@a", "\tx"]) expect(csvCell(p).replace(/^"/, "")[0]).toBe("'");
    expect(csvCell("a,b")).toBe('"a,b"');
    expect(csvCell("plain")).toBe("plain");
  });
  it("masks credentials in the rows", () => {
    const files = [{ name: "=cmd.yaml", text: "services:\n  a:\n    image: x:1\n    environment:\n      - K=AKIAIOSFODNN7EXAMPLE\n" }];
    const csv = toCsv(analyzeStack(files), files);
    expect(csv).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(csv).toContain("'=cmd.yaml");
  });
});

describe("stack score", () => {
  it("rises with every fix, even on a stack with many findings", () => {
    const files = STACKS.find((s) => s.id === "vulnerable-saas")!.files;
    const before = analyzeStack(files);
    expect(before.score).toBeGreaterThan(0);
    const fixed = files.map((x) => ({ ...x, text: fix(x.name, x.text).text }));
    expect(analyzeStack(fixed).score).toBeGreaterThan(before.score);
  });
});

describe("review fixes", () => {
  it("reads a hostile ignore line in linear time", () => {
    const t0 = performance.now();
    inlineIgnores("# redline-ignore" + " ".repeat(5000) + "!\n# redline-ignore" + " ".repeat(1500) + "!\n");
    expect(performance.now() - t0).toBeLessThan(500);
  });

  it("still reads normal ignore lines", () => {
    const r = inlineIgnores('# redline-ignore: K8S014, DF002 reason="legacy"\nimage: x\n');
    expect([...(r[0].rules as Set<string>)].sort()).toEqual(["DF002", "K8S014"]);
    expect(r[0].reason).toBe("legacy");
  });

  it("does not let a one-letter password rewrite the report or the SARIF", () => {
    const files: StackFile[] = [{ name: "docker-compose.yml", text: "services:\n  db:\n    image: postgres:16\n    environment:\n      - DATABASE_URL=postgres://app:a@db:5432/app\n" }];
    const stack = analyzeStack(files);
    const sarif = sarifFor(stack, files);
    expect(sarif.runs[0].results.every((r: { ruleId: string }) => /^RL-/.test(r.ruleId) || /^[A-Z]+\d+$/.test(r.ruleId))).toBe(true);
    expect(JSON.stringify(sarif)).toContain('"ruleId"');
    expect(toMarkdown(stack, files)).toContain("Redline");
  });

  it("masks a private key in a CRLF file", () => {
    const text = "services:\n  a:\n    image: x:1\n    environment:\n      NOTE: |\n        -----BEGIN PRIVATE KEY-----\n        MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n        -----END PRIVATE KEY-----\n".replace(/\n/g, "\r\n");
    const md = toMarkdown(analyzeStack([{ name: "docker-compose.yml", text }]), [{ name: "docker-compose.yml", text }]);
    expect(md).not.toContain("MIIEvQIBADANBgkq");
  });

  it("shows no part of a password or random value, only a known public prefix", () => {
    const hits = scanSecrets("services:\n  a:\n    image: x:1\n    environment:\n      - DB=postgres://app:Ab3dEf7hIj9kLm@db/app\n      - K=AKIAIOSFODNN7EXAMPLE\n");
    expect(hits.find((h) => h.kind === "Password in a connection string")!.masked).not.toMatch(/Ab3d/);
    expect(hits.find((h) => h.kind === "AWS access key")!.masked.startsWith("AKIA")).toBe(true);
  });

  it("an ignore for one file does not hide the same chain in another", () => {
    const vuln = STACKS.find((s) => s.id === "vulnerable-saas")!.files;
    const all = analyzeStack(vuln).chains.filter((c) => c.kind === "host-escape").length;
    expect(all).toBeGreaterThan(0);
    const other = parsePolicy('ignore:\n  - rule: CH-HOST\n    file: nowhere.yml\n    reason: "x"\n').policy!;
    expect(analyzeStack(vuln, { policy: other }).chains.filter((c) => c.kind === "host-escape").length).toBe(all);
  });

  it("a server listening on 80 and 443 gives one chain, not two", () => {
    const files: StackFile[] = [
      { name: "nginx.conf", text: "server {\n  listen 80;\n  listen 443 ssl;\n  location / { proxy_pass http://db-api:8000; }\n}\n" },
      { name: "docker-compose.yml", text: "services:\n  db-api:\n    image: x:1\n    networks: [n]\n  postgres:\n    image: postgres:16\n    networks: [n]\nnetworks:\n  n: {}\n" },
    ];
    const n = analyzeStack(files).chains.filter((c) => c.kind === "internet-to-data").length;
    expect(n).toBeLessThanOrEqual(1);
  });
});

describe("labelled chain cases", () => {
  for (const c of CHAIN_CASES) {
    it(c.name, () => {
      const got = [...new Set(analyzeStack(c.files).chains.map((x) => x.kind))].sort();
      expect(got).toEqual([...c.expect].sort());
    });
  }
});

describe("baseline", () => {
  const files = STACKS.find((s) => s.id === "vulnerable-saas")!.files;
  it("hides what is known and shows what is new", () => {
    const stack = analyzeStack(files);
    const base = makeBaseline(stack, files);
    const same = applyBaseline(stack, files, base);
    expect(same.stack.chains).toEqual([]);
    expect(same.stack.reports.every((r) => r.findings.length === 0)).toBe(true);
    // A new problem is still reported.
    const more = files.map((f) => (f.name === "docker-compose.yml" ? { ...f, text: f.text + "  extra:\n    image: extra\n    privileged: true\n" } : f));
    const after = applyBaseline(analyzeStack(more), more, base);
    expect(after.stack.reports.flatMap((r) => r.findings).length).toBeGreaterThan(0);
  });
  it("does not mistake an old finding for a new one when lines move", () => {
    const stack = analyzeStack(files);
    const base = makeBaseline(stack, files);
    const shifted = files.map((f) => ({ ...f, text: "# a comment added at the top\n" + f.text }));
    const left = applyBaseline(analyzeStack(shifted), shifted, base).stack;
    expect(left.reports.flatMap((r) => r.findings).length).toBe(0);
  });
  it("rejects a file that is not a baseline", () => {
    expect(() => parseBaseline("{}")).toThrow();
    expect(() => parseBaseline("nope")).toThrow();
  });
});
