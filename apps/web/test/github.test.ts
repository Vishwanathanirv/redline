import { describe, expect, it } from "vitest";
import { parseRepo, pick, wanted } from "../src/github";

describe("repository address", () => {
  it("reads owner and name from common forms", () => {
    expect(parseRepo("https://github.com/acme/shop")).toEqual({ owner: "acme", name: "shop", ref: null, dir: "" });
    expect(parseRepo("github.com/acme/shop.git")).toMatchObject({ owner: "acme", name: "shop" });
    expect(parseRepo("https://github.com/acme/shop/tree/main/deploy/k8s")).toEqual({ owner: "acme", name: "shop", ref: "main", dir: "deploy/k8s" });
  });
  it("refuses other hosts, odd paths and traversal", () => {
    for (const bad of ["", "https://example.com/acme/shop", "https://github.com/acme", "https://github.com/acme/shop/issues/3", "https://github.com/acme/shop/tree/../x", "https://github.com.evil.test/acme/shop", "javascript:alert(1)", "https://github.com/ac me/shop"])
      expect(parseRepo(bad), bad).toBeNull();
  });
});

describe("which files are read", () => {
  it("takes the config files Redline understands", () => {
    for (const p of ["Dockerfile", "api/Dockerfile.prod", "docker-compose.yml", "ops/compose.override.yaml", "nginx.conf", "deploy/nginx/site.conf", "k8s/deploy.yaml", "etc/sshd_config"]) expect(wanted(p), p).toBe(true);
  });
  it("leaves out everything else, including unrendered chart templates and tests", () => {
    for (const p of ["README.md", "src/app.ts", "charts/app/templates/deploy.yaml", ".github/workflows/ci.yml", "node_modules/x/Dockerfile", "test/fixtures/Dockerfile", "config.yaml", "package.json"]) expect(wanted(p), p).toBe(false);
  });
  it("keeps the nearest files first and stays within the limits", () => {
    const tree = [
      ...Array.from({ length: 30 }, (_, i) => ({ path: `svc${i}/Dockerfile`, type: "blob", size: 200 })),
      { path: "Dockerfile", type: "blob", size: 200 },
      { path: "big/Dockerfile", type: "blob", size: 2_000_000 },
      { path: "docs", type: "tree" },
    ];
    const { paths, skipped } = pick(tree, "");
    expect(paths).toHaveLength(20);
    expect(paths[0]).toBe("Dockerfile");
    expect(skipped.some((s) => s.includes("big/Dockerfile"))).toBe(true);
  });
  it("only looks inside the folder asked for", () => {
    const { paths } = pick([{ path: "a/Dockerfile", type: "blob", size: 5 }, { path: "b/Dockerfile", type: "blob", size: 5 }], "b");
    expect(paths).toEqual(["b/Dockerfile"]);
  });
});
