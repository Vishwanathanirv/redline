# Redline

Security review for the config files that decide how safe a server is: Dockerfiles, Compose, Kubernetes manifests, nginx and sshd configs. Each problem is marked on its line with why it matters and how to fix it, plus a grade from A to F. For 37 of its 60 rules it writes the fix too.

Live: https://redline-config-auditor.vercel.app (runs in the browser, nothing uploaded)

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

## Limits

- 60 rules across five file types. Terraform, Helm charts and images are not covered.
- An A means none of the 60 rules fired, not that the config is secure.
- One file at a time: it doesn't follow `Include` or connect a Compose file to its Dockerfile.
- Fixes that change behaviour, like a non-root user, should be tested before shipping.

MIT.
