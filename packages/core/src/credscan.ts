import type { Severity } from "./types";

export type SecretHit = { line: number; kind: string; severity: Severity; value: string; masked: string };

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  if (!s) return 0;
  const n = new Map<string, number>();
  for (const c of s) n.set(c, (n.get(c) ?? 0) + 1);
  let h = 0;
  for (const v of n.values()) h -= (v / s.length) * Math.log2(v / s.length);
  return h;
}

/** Credential kinds whose first characters are a public prefix (AKIA, ghp_, AIza…), safe to show. */
const PREFIXED = new Set(["AWS access key", "GitHub token", "Stripe key", "Google API key", "Slack token", "npm token", "JSON web token"]);

/** Shows the public prefix of a known key so a person can recognise it. Anything else shows only its length. */
export function mask(value: string, kind = ""): string {
  if (PREFIXED.has(kind) && value.length > 8) return value.slice(0, 4) + "*".repeat(Math.min(12, value.length - 4));
  return "*".repeat(Math.min(12, Math.max(4, value.length)));
}

const SIGNATURES: { kind: string; re: RegExp; severity: Severity }[] = [
  { kind: "AWS access key", re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b/g, severity: "critical" },
  { kind: "GitHub token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b/g, severity: "critical" },
  { kind: "Stripe secret key", re: /\b[sr]k[-_](?:live|test)[-_][A-Za-z0-9]{10,}\b/g, severity: "critical" },
  { kind: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g, severity: "high" },
  { kind: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, severity: "high" },
  { kind: "JSON web token", re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g, severity: "high" },
  { kind: "npm token", re: /\bnpm_[A-Za-z0-9]{36}\b/g, severity: "high" },
];
const URI = /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s:@/'"]+:([^\s@/'"]+)@/g;
const PEM = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/;
const NAMED = /(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credentials?)["']?\s*[:=]\s*["']?([A-Za-z0-9+/_\-=.]{20,})/gi;
const PLACEHOLDER = /\$\{|\$\(|\{\{|<[^>]+>|^\$|^(?:x+|\*+)$|^(?:example|changeme|your[-_]|placeholder|dummy)/i;

/** Hex or base64 that is a fingerprint, not a secret: image digests, git hashes. */
const isDigest = (v: string, before: string) => /sha(?:256|512)[:=]?$/i.test(before) || /^[0-9a-f]{40}$/.test(v) || /^[0-9a-f]{64}$/.test(v);

/**
 * Finds credentials by shape (known prefixes, private key headers, passwords inside connection
 * strings) and by randomness (a long, high-entropy value next to a name like `token`). The
 * values are returned so the caller can mask them: nothing here ever leaves the browser.
 */
export function scanSecrets(text: string): SecretHit[] {
  const out: SecretHit[] = [];
  const seen = new Set<string>();
  const push = (line: number, kind: string, severity: Severity, value: string) => {
    const k = `${line}:${value}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push({ line, kind, severity, value, masked: mask(value, kind) });
  };
  const lines = text.split(/\r?\n/);
  lines.forEach((full, i) => {
    const line = i + 1;
    const raw = full.length > 10_000 ? full.slice(0, 10_000) : full; // minified blobs: look at the start only
    for (const s of SIGNATURES) for (const m of raw.matchAll(s.re)) push(line, s.kind, s.severity, m[0]);
    for (const m of raw.matchAll(URI)) if (!PLACEHOLDER.test(m[1])) push(line, "Password in a connection string", "high", m[1]);
    if (PEM.test(raw)) {
      let j = i;
      while (j < lines.length && !/-----END /.test(lines[j])) j++;
      push(line, "Private key", "critical", lines.slice(i + 1, j).join("\n").trim() || raw.trim());
    }
    for (const m of raw.matchAll(NAMED)) {
      const v = m[1];
      if (PLACEHOLDER.test(v) || isDigest(v, raw.slice(0, m.index)) || /^[A-Za-z]+$/.test(v) || v.includes("/") && v.split("/").length > 3) continue;
      if (entropy(v) >= 3.5 && /\d/.test(v)) push(line, "High-entropy secret", "high", v);
    }
  });
  return out;
}

const wordy = /[A-Za-z0-9_]/;
const escapeRe = (l: string) => l.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Replaces `value` in `s`. A short value is only replaced as a whole token, so a one-letter password cannot mangle the text. */
export function replaceValue(s: string, value: string, to: string): string {
  if (!value) return s;
  if (value.includes("\n")) return s.replace(new RegExp(value.split("\n").map(escapeRe).join("\\r?\\n"), "g"), () => to);
  if (value.length >= 6) return s.split(value).join(to);
  let out = "";
  let at = 0;
  for (let i = s.indexOf(value); i >= 0; i = s.indexOf(value, at)) {
    const ok = !wordy.test(s[i - 1] ?? " ") && !wordy.test(s[i + value.length] ?? " ");
    out += s.slice(at, i) + (ok ? to : value);
    at = i + value.length;
  }
  return out + s.slice(at);
}

/** Replaces every secret in `text` by its masked form, so the text can be shared. */
export function redact(text: string, hits: SecretHit[] = scanSecrets(text)): string {
  let out = text;
  for (const h of [...hits].sort((x, y) => y.value.length - x.value.length)) out = replaceValue(out, h.value, h.kind === "Private key" ? "[private key removed]" : h.masked);
  return out;
}
