# Redline

Security review for the config files that decide how safe a server is: Dockerfiles, Compose, Kubernetes manifests, nginx and sshd configs. Each problem is marked on its line with why it matters and how to fix it, plus a grade from A to F. For 38 of its 70 rules it writes the fix too.

Live: https://redline-config-auditor.vercel.app (runs in the browser, nothing uploaded)

## What it does

- Reads Dockerfiles, Compose, Kubernetes manifests, nginx and sshd configs
- Marks each problem on its line with severity, why it matters and how to fix it
- Gives the config a grade from A to F, updating as you type
- Writes the fix for 38 of its 70 rules, as a patch or in place
- Runs in the browser, on the command line, as a GitHub Action that comments on pull requests, and as an API
- Writes SARIF for code scanning, a Markdown report, a CSV and a zip of the fixed files; credentials are masked in the Markdown report, CSV and SARIF. The zip holds your own files with fixes applied, so any credential already in them stays
- Reads the files together: an open nginx server that reaches an app that reaches a database with no password, a container that gives up the host, a weak SSH login beside it, a service account that can escalate. Each is a chain with its hops, and the few fixes that break the most chains come first
- Finds credentials by shape and by randomness
- Measures itself on /rigor: speed per 1,000 lines, build-stage false alarms, credential precision and recall on synthetic canaries, fix validity, and where the parsers stop (`npm run rigor`)
- The policy file and inline ignores come from the files being audited. In CI, read `.redline.yaml` from the base branch, or a pull request can switch the check off
- Baseline: `--write-baseline redline.baseline.json` saves what is known, `--baseline redline.baseline.json` reports and fails only on what is new, so a legacy repo can adopt it. Findings are matched by file, rule and line text, so moving code does not make them new
- Opens a public GitHub repository by its address: the Dockerfile, Compose, Kubernetes, nginx and sshd files are fetched in the browser, up to 20 files. Only the address goes to GitHub. Private repositories do not work
- The attack path draws itself hop by hop in red and snaps shut in green when a fix closes it
- Keyboard triage: J and K move between findings, F applies the fix
- Takes a `.redline.yaml` and inline `# redline-ignore: RULE reason="..."`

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
