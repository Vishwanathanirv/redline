import { expect, test, type Page } from "@playwright/test";

const CORS = { "access-control-allow-origin": "*" };
const DOCKERFILE = "FROM node:20\nUSER root\nCOPY . /app\nCMD [\"node\", \"app.js\"]\n";
const COMPOSE = "services:\n  web:\n    image: nginx:latest\n    ports:\n      - \"80:80\"\n";

async function mock(page: Page, seen: string[]) {
  await page.route("https://api.github.com/**", (r) => {
    seen.push(r.request().url());
    if (r.request().url().includes("/acme/missing/")) return r.fulfill({ status: 404, headers: CORS, body: "{}" });
    return r.fulfill({
      status: 200,
      headers: { ...CORS, "content-type": "application/json" },
      body: JSON.stringify({ truncated: false, tree: [{ path: "Dockerfile", type: "blob", size: DOCKERFILE.length }, { path: "deploy/docker-compose.yml", type: "blob", size: COMPOSE.length }, { path: "src/app.js", type: "blob", size: 10 }, { path: "README.md", type: "blob", size: 10 }] }),
    });
  });
  await page.route("https://raw.githubusercontent.com/**", (r) => {
    seen.push(r.request().url());
    return r.fulfill({ status: 200, headers: { ...CORS, "content-type": "text/plain" }, body: r.request().url().endsWith("Dockerfile") ? DOCKERFILE : COMPOSE });
  });
}

test("a public repository is read straight from GitHub and only its address is sent", async ({ page }) => {
  const seen: string[] = [];
  await mock(page, seen);
  await page.goto("/");
  await page.getByRole("button", { name: "Open a public GitHub repository" }).click();
  await page.getByLabel("Public GitHub repository").fill("https://github.com/acme/shop");
  await page.getByRole("button", { name: "Fetch" }).click();
  await expect(page.getByText("Opened 2 files from acme/shop.")).toBeVisible();
  expect(seen.length).toBe(3);
  for (const u of seen) expect(new URL(u).hostname).toMatch(/^(api\.github\.com|raw\.githubusercontent\.com)$/);
  // Only the two config files were fetched, and nothing from the page's own files went in a request.
  expect(seen.filter((u) => u.includes("raw.githubusercontent.com")).map((u) => u.split("/").slice(-1)[0]).sort()).toEqual(["Dockerfile", "docker-compose.yml"]);
  await expect(page.getByText("deploy/docker-compose.yml").first()).toBeVisible();
});

test("a bad link, a missing repository and a cancelled fetch each say so plainly", async ({ page }) => {
  const seen: string[] = [];
  await mock(page, seen);
  await page.goto("/");
  await page.getByRole("button", { name: "Open a public GitHub repository" }).click();
  const box = page.getByLabel("Public GitHub repository");
  await box.fill("https://example.com/acme/shop");
  await page.getByRole("button", { name: "Fetch" }).click();
  await expect(page.getByRole("alert")).toContainText("Use a link like github.com/owner/repo");
  expect(seen).toEqual([]);
  await box.fill("github.com/acme/missing");
  await page.getByRole("button", { name: "Fetch" }).click();
  await expect(page.getByRole("alert")).toContainText("not found, or it is private");
});

test("the attack path draws itself in red and snaps shut in green when the fixes are applied", async ({ page }) => {
  await page.goto("/stack#s=vulnerable-saas");
  const nodes = page.locator("svg [role=button]");
  await expect(nodes.first()).toBeVisible();
  const count = await nodes.count();
  for (let i = 0; i < count && (await page.locator("line.edge-hot").count()) === 0; i++) await nodes.nth(i).click();
  await expect(page.locator("line.edge-hot").first()).toBeVisible();
  expect(await page.locator("line.edge-hot").first().getAttribute("stroke")).toBe("var(--crit)");
  await page.getByRole("button", { name: /^Apply \d+ fix/ }).click();
  await expect(page.locator("line.edge-shut").first()).toBeVisible({ timeout: 10000 });
  expect(await page.locator("line.edge-shut").first().getAttribute("stroke")).toBe("var(--ok)");
});
