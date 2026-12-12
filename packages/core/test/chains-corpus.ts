import type { ChainKind, StackFile } from "../src";

/**
 * Hand-labelled stacks for the chain linker. The labels come from the written definition of each
 * chain (see the README), not from running the engine: `expect` lists the chain kinds that must
 * appear, and nothing else may. Every case is small enough to read in full.
 */
export type ChainCase = { name: string; files: StackFile[]; expect: ChainKind[] };

const compose = (body: string): StackFile => ({ name: "docker-compose.yml", text: body });
const nginx = (body: string): StackFile => ({ name: "nginx.conf", text: body });
const sshd = (body: string): StackFile => ({ name: "sshd_config", text: body });
const k8s = (body: string): StackFile => ({ name: "cluster.yaml", text: body });

const SAFE_HEAD = "    read_only: true\n    mem_limit: 256m\n    security_opt: [no-new-privileges:true]\n";

export const CHAIN_CASES: ChainCase[] = [
  {
    name: "privileged container with the Docker socket, as root",
    expect: ["host-escape"],
    files: [compose(`services:\n  deployer:\n    image: deployer:1.4\n    privileged: true\n    user: "0"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    mem_limit: 256m\n    security_opt: [no-new-privileges:true]\n`)],
  },
  {
    name: "SYS_ADMIN with /etc mounted, as root",
    expect: ["host-escape"],
    files: [compose(`services:\n  agent:\n    image: agent:2.0\n    user: root\n    cap_add: [SYS_ADMIN]\n    volumes:\n      - /etc:/host-etc\n    mem_limit: 256m\n    security_opt: [no-new-privileges:true]\n`)],
  },
  {
    name: "privileged pod with the node filesystem, as root",
    expect: ["host-escape"],
    files: [k8s(`apiVersion: v1\nkind: Pod\nmetadata:\n  name: node-tool\nspec:\n  containers:\n    - name: tool\n      image: tool:1.0\n      securityContext:\n        privileged: true\n        runAsUser: 0\n      volumeMounts:\n        - name: root\n          mountPath: /host\n  volumes:\n    - name: root\n      hostPath:\n        path: /\n`)],
  },
  {
    name: "privileged with no host mount and a normal user",
    expect: [],
    files: [compose(`services:\n  tool:\n    image: tool:1.0\n    privileged: true\n    user: "1000"\n${SAFE_HEAD}`)],
  },
  {
    name: "Docker socket mounted, but unprivileged and non-root",
    expect: [],
    files: [compose(`services:\n  watcher:\n    image: watcher:1.0\n    user: "1000"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock:ro\n${SAFE_HEAD}`)],
  },
  {
    name: "nginx without rate limits in front of an app that shares a network with a password-less Postgres",
    expect: ["internet-to-data"],
    files: [
      nginx(`server {\n  listen 80;\n  location / { proxy_pass http://api:8000; }\n}\n`),
      compose(`services:\n  api:\n    image: api:1.0\n    networks: [app]\n${SAFE_HEAD}  db:\n    image: postgres:16.3\n    environment:\n      - POSTGRES_HOST_AUTH_METHOD=trust\n    networks: [app]\n    mem_limit: 512m\n    security_opt: [no-new-privileges:true]\nnetworks:\n  app: {}\n`),
    ],
  },
  {
    name: "nginx in front of an app that shares a network with an open Redis",
    expect: ["internet-to-data"],
    files: [
      nginx(`server {\n  listen 443 ssl;\n  ssl_certificate /etc/ssl/a.pem;\n  location / { proxy_pass http://web:3000; }\n}\n`),
      compose(`services:\n  web:\n    image: web:1.0\n    networks: [app]\n${SAFE_HEAD}  cache:\n    image: redis:7.2\n    networks: [app]\n    mem_limit: 256m\n    security_opt: [no-new-privileges:true]\nnetworks:\n  app: {}\n`),
    ],
  },
  {
    name: "the database has a password from a file",
    expect: [],
    files: [
      nginx(`server {\n  listen 80;\n  location / { proxy_pass http://api:8000; }\n}\n`),
      compose(`services:\n  api:\n    image: api:1.0\n    networks: [app]\n${SAFE_HEAD}  db:\n    image: postgres:16.3\n    environment:\n      - POSTGRES_PASSWORD_FILE=/run/secrets/db_password\n    networks: [app]\n    mem_limit: 512m\n    security_opt: [no-new-privileges:true]\nnetworks:\n  app: {}\n`),
    ],
  },
  {
    name: "nginx listens on localhost only",
    expect: [],
    files: [
      nginx(`server {\n  listen 127.0.0.1:8080;\n  location / { proxy_pass http://api:8000; }\n}\n`),
      compose(`services:\n  api:\n    image: api:1.0\n    networks: [app]\n${SAFE_HEAD}  db:\n    image: postgres:16.3\n    environment:\n      - POSTGRES_HOST_AUTH_METHOD=trust\n    networks: [app]\n    mem_limit: 512m\n    security_opt: [no-new-privileges:true]\nnetworks:\n  app: {}\n`),
    ],
  },
  {
    name: "the open database is on a network the app is not on",
    expect: [],
    files: [
      nginx(`server {\n  listen 80;\n  location / { proxy_pass http://api:8000; }\n}\n`),
      compose(`services:\n  api:\n    image: api:1.0\n    networks: [front]\n${SAFE_HEAD}  db:\n    image: postgres:16.3\n    environment:\n      - POSTGRES_HOST_AUTH_METHOD=trust\n    networks: [back]\n    mem_limit: 512m\n    security_opt: [no-new-privileges:true]\nnetworks:\n  front: {}\n  back: {}\n`),
    ],
  },
  {
    name: "weak SSH login and forwarding on a host running a privileged container",
    expect: ["bastion-pivot", "host-escape"],
    files: [
      sshd(`PasswordAuthentication yes\nPermitRootLogin yes\nAllowTcpForwarding yes\n`),
      compose(`services:\n  deployer:\n    image: deployer:1.4\n    privileged: true\n    user: "0"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    mem_limit: 256m\n    security_opt: [no-new-privileges:true]\n`),
    ],
  },
  {
    name: "hardened SSH next to the same container",
    expect: ["host-escape"],
    files: [
      sshd(`PasswordAuthentication no\nPermitRootLogin no\nAllowTcpForwarding no\n`),
      compose(`services:\n  deployer:\n    image: deployer:1.4\n    privileged: true\n    user: "0"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    mem_limit: 256m\n    security_opt: [no-new-privileges:true]\n`),
    ],
  },
  {
    name: "a clean-looking pod whose service account can escalate",
    expect: ["rbac-pivot"],
    files: [k8s(`apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: ci\n  namespace: build\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: ci-admin\nrules:\n  - apiGroups: ["rbac.authorization.k8s.io"]\n    resources: ["clusterroles"]\n    verbs: ["escalate", "bind"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: ci-admin\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: ci-admin\nsubjects:\n  - kind: ServiceAccount\n    name: ci\n    namespace: build\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: runner\n  namespace: build\nspec:\n  selector:\n    matchLabels: { app: runner }\n  template:\n    metadata:\n      labels: { app: runner }\n    spec:\n      serviceAccountName: ci\n      containers:\n        - name: runner\n          image: runner:1.0\n`)],
  },
  {
    name: "a service account that can only read pods",
    expect: [],
    files: [k8s(`apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: viewer\n  namespace: build\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: pod-reader\n  namespace: build\nrules:\n  - apiGroups: [""]\n    resources: ["pods"]\n    verbs: ["get", "list"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: pod-reader\n  namespace: build\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n  name: pod-reader\nsubjects:\n  - kind: ServiceAccount\n    name: viewer\n    namespace: build\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: reader\n  namespace: build\nspec:\n  selector:\n    matchLabels: { app: reader }\n  template:\n    metadata:\n      labels: { app: reader }\n    spec:\n      serviceAccountName: viewer\n      containers:\n        - name: reader\n          image: reader:1.0\n`)],
  },
];
