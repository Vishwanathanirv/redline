# Redline

Security review for the config files that decide how safe a server is: Dockerfiles, Compose, Kubernetes manifests, nginx and sshd configs. Each problem is marked on its line with why it matters and how to fix it, plus a grade from A to F. For 37 of its 60 rules it writes the fix too.

Live: https://redline-config-auditor.vercel.app (runs in the browser, nothing uploaded)

## What it does

- Reads Dockerfiles, Compose, Kubernetes manifests, nginx and sshd configs
- Marks each problem on its line with severity, why it matters and how to fix it
- Gives the config a grade from A to F, updating as you type
- Writes the fix for 37 of its 60 rules, as a patch or in place
- Runs in the browser, on the command line, as a GitHub Action that comments on pull requests, and as an API
- Writes SARIF for code scanning

## Run

```
npm install
npm run dev
npm test
```

From the command line, in one dependency-free file (Node 20 or newer):

```
node action/redline.cjs .
node action/redline.cjs Dockerfile --diff
node action/redline.cjs . --format sarif --output redline.sarif
```

It exits with 1 when something at or above `--fail-on` (default `high`) is found. `action.yml` runs the same thing as a GitHub Action.

MIT.
