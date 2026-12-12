import type { StackFile } from "./stack";

/** Made-up projects that show what Redline finds across files. None of the values are real. */
export type SampleStack = { id: string; name: string; note: string; files: StackFile[] };

export const STACKS: SampleStack[] = [
  {
    id: "vulnerable-saas",
    name: "Vulnerable SaaS stack",
    note: "nginx in front of an API, a database with no password, a deploy agent and a bastion",
    files: [
      {
        name: "nginx.conf",
        text: `http {
    server {
        listen 80;
        server_name app.example.com;
        location / {
            proxy_pass http://api:8000;
        }
    }
}
`,
      },
      {
        name: "docker-compose.yml",
        text: `services:
  api:
    image: ghcr.io/example/api:2.4.1
    environment:
      DATABASE_PASSWORD: s3cr3t-pa55-word
    mem_limit: 512m
    security_opt:
      - no-new-privileges:true
  db:
    image: postgres:16.4
    mem_limit: 1g
    security_opt:
      - no-new-privileges:true
  cache:
    image: redis:7.4
    mem_limit: 256m
    security_opt:
      - no-new-privileges:true
  deployer:
    image: ghcr.io/example/deployer:1.8.0
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    mem_limit: 256m
`,
      },
      {
        name: "sshd_config",
        text: `Port 22
PermitRootLogin no
PasswordAuthentication yes
AllowTcpForwarding yes
GatewayPorts yes
KbdInteractiveAuthentication no
`,
      },
    ],
  },
  {
    id: "k8s-host-escape",
    name: "Kubernetes host-escape cluster",
    note: "a node agent that owns the node, and a worker whose service account can escalate",
    files: [
      {
        name: "node-agent.yaml",
        text: `apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-agent
  namespace: ops
spec:
  selector:
    matchLabels: { app: node-agent }
  template:
    metadata:
      labels: { app: node-agent }
    spec:
      hostPID: true
      containers:
        - name: agent
          image: ghcr.io/example/node-agent:3.1.0
          securityContext:
            privileged: true
          volumeMounts:
            - name: host
              mountPath: /host
      volumes:
        - name: host
          hostPath:
            path: /
`,
      },
      {
        name: "worker.yaml",
        text: `apiVersion: apps/v1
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
      automountServiceAccountToken: true
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: worker
          image: ghcr.io/example/worker:1.2.0
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              memory: 256Mi
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: worker-admin
  namespace: team
rules:
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "rolebindings"]
    verbs: ["escalate", "bind", "create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: worker-admin
  namespace: team
subjects:
  - kind: ServiceAccount
    name: worker-sa
    namespace: team
roleRef:
  kind: Role
  name: worker-admin
  apiGroup: rbac.authorization.k8s.io
`,
      },
    ],
  },
  {
    id: "hardened-baseline",
    name: "Hardened CIS baseline",
    note: "the same shape as the first stack, with every hole closed",
    files: [
      {
        name: "nginx.conf",
        text: `http {
    server_tokens off;
    limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;

    server {
        listen 80 default_server;
        server_name app.example.com;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl;
        http2 on;
        server_name app.example.com;
        ssl_certificate /etc/ssl/app.pem;
        ssl_certificate_key /etc/ssl/app.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305;
        ssl_prefer_server_ciphers off;

        add_header Strict-Transport-Security "max-age=63072000" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header Content-Security-Policy "default-src 'self'; frame-ancestors 'none'" always;
        limit_req zone=perip burst=20 nodelay;

        location / {
            proxy_pass http://api:8000;
        }
    }
}
`,
      },
      {
        name: "docker-compose.yml",
        text: `services:
  api:
    image: ghcr.io/example/api:2.4.1
    user: "10001:10001"
    read_only: true
    cap_drop: [ALL]
    environment:
      DATABASE_PASSWORD_FILE: /run/secrets/db_password
    secrets:
      - db_password
    mem_limit: 512m
    security_opt:
      - no-new-privileges:true
    networks: [front, back]
  db:
    image: postgres:16.4
    user: "999:999"
    cap_drop: [ALL]
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    secrets:
      - db_password
    mem_limit: 1g
    security_opt:
      - no-new-privileges:true
    networks: [back]
networks:
  front: {}
  back:
    internal: true
secrets:
  db_password:
    file: ./secrets/db_password.txt
`,
      },
      {
        name: "sshd_config",
        text: `HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
AuthenticationMethods publickey
LogLevel VERBOSE
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowTcpForwarding no
GatewayPorts no
PermitTunnel no
UsePAM yes
X11Forwarding no
Subsystem sftp /usr/lib/ssh/sftp-server -f AUTHPRIV -l INFO
`,
      },
    ],
  },
];
