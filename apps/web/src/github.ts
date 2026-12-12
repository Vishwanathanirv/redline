/**
 * Reads the configuration files of a public repository straight from the browser. Only the repository
 * address goes to GitHub; nothing from the user's own files does. Private repositories do not work.
 */

export type Repo = { owner: string; name: string; ref: string | null; dir: string };

const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98})$/;

/** Accepts github.com/owner/repo, with an optional /tree/<ref>/<folder>. Anything else is refused. */
export function parseRepo(input: string): Repo | null {
  let text = input.trim();
  if (!text) return null;
  if (!/^https?:\/\//i.test(text)) text = `https://${text}`;
  let u: URL;
  try {
    u = new URL(text);
  } catch {
    return null;
  }
  if (u.hostname.toLowerCase() !== "github.com" && u.hostname.toLowerCase() !== "www.github.com") return null;
  const parts = u.pathname.split("/").filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[0];
  const name = parts[1].replace(/\.git$/i, "");
  if (!NAME.test(owner) || !NAME.test(name)) return null;
  let ref: string | null = null;
  let dir = "";
  if (parts[2] === "tree" && parts[3]) {
    ref = decodeURIComponent(parts[3]);
    if (!/^[\w./-]{1,200}$/.test(ref) || ref.includes("..")) return null;
    dir = parts.slice(4).map(decodeURIComponent).join("/");
    if (dir.includes("..") || !/^[\w./ @+-]*$/.test(dir)) return null;
  } else if (parts.length > 2) {
    return null;
  }
  return { owner, name, ref, dir };
}

export type TreeItem = { path: string; type: string; size?: number };
export const MAX_FILES = 20;
export const MAX_BYTES = 1_000_000;
export const MAX_TOTAL_BYTES = 3_000_000;

const SKIP_DIR = /(^|\/)(node_modules|vendor|\.git|test|tests|testdata|fixtures|examples?|docs?|third_party|templates)(\/|$)/i;
const K8S_DIR = /(^|\/)(k8s|kube|kubernetes|manifests?|deploy|deployments?|base|overlays?|config|infra|helm-rendered)(\/|$)/i;

/** True for the file names Redline can read. Kubernetes files must sit in a folder that names them. */
export function wanted(path: string): boolean {
  if (SKIP_DIR.test(path)) return false;
  const base = path.split("/").pop()!.toLowerCase();
  if (/^(docker|container)file(\.[\w.-]+)?$/.test(base) || /\.dockerfile$/.test(base)) return !/\.(md|txt)$/.test(base);
  if (/^(docker-)?compose([.-][\w.-]+)?\.ya?ml$/.test(base)) return true;
  if (/^sshd_config$|^sshd.*\.conf$/.test(base)) return true;
  if (base === "nginx.conf" || (/^nginx.*\.conf$/.test(base))) return true;
  if (/\.conf$/.test(base) && /(^|\/)nginx(\/|$)/i.test(path)) return true;
  if (/\.ya?ml$/.test(base) && K8S_DIR.test(path) && !/(^|\/)\.github(\/|$)/.test(path) && !/(^|\/)charts?(\/|$)/i.test(path)) return true;
  return false;
}

/** Picks up to MAX_FILES, nearest to the top first, within the size limits. */
export function pick(tree: TreeItem[], dir: string): { paths: string[]; skipped: string[] } {
  const prefix = dir ? dir.replace(/\/$/, "") + "/" : "";
  const cand = tree
    .filter((t) => t.type === "blob" && t.path.startsWith(prefix) && wanted(t.path))
    .sort((a, b) => a.path.split("/").length - b.path.split("/").length || a.path.localeCompare(b.path));
  const paths: string[] = [];
  const skipped: string[] = [];
  let total = 0;
  for (const t of cand) {
    const size = t.size ?? 0;
    if (size >= MAX_BYTES) skipped.push(`${t.path} (over 1 MB)`);
    else if (paths.length >= MAX_FILES) skipped.push(`${t.path} (over ${MAX_FILES} files)`);
    else if (total + size > MAX_TOTAL_BYTES) skipped.push(`${t.path} (over the total size)`);
    else {
      paths.push(t.path);
      total += size;
    }
  }
  return { paths, skipped };
}

export class GithubError extends Error {}

const get = async (url: string, signal: AbortSignal, accept?: string): Promise<Response> => {
  let r: Response;
  try {
    r = await fetch(url, { signal, headers: accept ? { Accept: accept } : undefined, referrerPolicy: "no-referrer", credentials: "omit" });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new GithubError("Could not reach GitHub. Check your connection.");
  }
  if (r.status === 404) throw new GithubError("That repository was not found, or it is private.");
  if (r.status === 403 || r.status === 429) throw new GithubError("GitHub's limit for this network is used up for now. Try again later, or drop the files here.");
  if (!r.ok) throw new GithubError(`GitHub answered ${r.status}.`);
  return r;
};

export type Fetched = { files: { name: string; text: string }[]; skipped: string[]; truncated: boolean; ref: string };

export async function fetchRepo(repo: Repo, signal: AbortSignal, progress?: (done: number, of: number) => void): Promise<Fetched> {
  const { owner, name } = repo;
  const ref = repo.ref ?? "HEAD";
  const t = await get(`https://api.github.com/repos/${owner}/${name}/git/trees/${encodeURIComponent(ref)}?recursive=1`, signal, "application/vnd.github+json");
  const body = (await t.json()) as { tree?: TreeItem[]; truncated?: boolean };
  if (!Array.isArray(body.tree)) throw new GithubError("GitHub sent a file list this page cannot read.");
  const { paths, skipped } = pick(body.tree, repo.dir);
  const files: { name: string; text: string }[] = [];
  let done = 0;
  for (const path of paths) {
    const raw = await get(`https://raw.githubusercontent.com/${owner}/${name}/${encodeURIComponent(ref)}/${path.split("/").map(encodeURIComponent).join("/")}`, signal);
    const text = await raw.text();
    if (text.length >= MAX_BYTES || text.slice(0, 2000).includes("\u0000")) skipped.push(`${path} (not a text file, or too large)`);
    else files.push({ name: path, text });
    progress?.(++done, paths.length);
  }
  return { files, skipped, truncated: !!body.truncated, ref };
}
