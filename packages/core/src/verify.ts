import type { Kind } from "./types";

/** A command that checks a patched file with the real tool, so a fix can be tried in seconds. */
export function verifyCommands(kind: Kind, name: string): string[] {
  const f = /^[\w./@:+-]+$/.test(name) ? name : `'${name.replace(/'/g, "'\\''")}'`;
  switch (kind) {
    case "dockerfile":
      return [`docker build --check -f ${f} .`];
    case "compose":
      return [`docker compose -f ${f} config --quiet`];
    case "kubernetes":
      return [`kubectl apply --dry-run=server -f ${f}`];
    case "nginx":
      return [`nginx -t -c ${f}`];
    case "sshd":
      return [`sudo sshd -t -f ${f}`, `sudo sshd -T -f ${f}`];
  }
}
