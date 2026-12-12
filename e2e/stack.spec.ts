import { expect, test } from "@playwright/test";

test("an example stack shows its chains with the exact hops", async ({ page }) => {
  await page.goto("/stack");
  await page.getByRole("button", { name: /Vulnerable SaaS stack/ }).click();
  await expect(page.getByText("Internet to PostgreSQL through api")).toBeVisible();
  await expect(page.getByText("nginx:80 is open to the internet with no rate limit and no TLS").first()).toBeVisible();
  await expect(page.getByText("Bastion pivot through SSH")).toBeVisible();
  await expect(page.getByTestId("score")).toContainText("grade F");
});

test("choosing a box follows its paths, and one fix breaks the chain", async ({ page }) => {
  await page.goto("/stack#s=vulnerable-saas");
  await page.getByRole("button", { name: "Entry point nginx:80" }).click();
  await expect(page.getByText("One change that breaks it:").first()).toBeVisible();
});

test("applying the fix-first list raises the score and the fixes are checked again", async ({ page }) => {
  await page.goto("/stack#s=vulnerable-saas");
  const score = async () => Number((await page.getByTestId("score").innerText()).match(/^\d+/)![0]);
  await expect(page.getByTestId("score")).toBeVisible();
  const before = await score();
  await page.getByRole("button", { name: /^Apply \d+ fix/ }).click();
  await expect(page.getByText(/^Score \d+ to \d+$/)).toBeVisible();
  expect(await score()).toBeGreaterThan(before);
});

test("the hardened baseline has nothing to report", async ({ page }) => {
  await page.goto("/stack#s=hardened-baseline");
  await expect(page.getByTestId("score")).toContainText("100");
  await expect(page.getByText("No path found among the links Redline can see.", { exact: false })).toBeVisible();
});

test("exports download, and your own files never go into a link", async ({ page }) => {
  await page.goto("/stack#s=vulnerable-saas");
  const dl = page.waitForEvent("download");
  await page.getByRole("button", { name: "Markdown report" }).click();
  expect((await dl).suggestedFilename()).toBe("redline-report.md");
  const zip = page.waitForEvent("download");
  await page.getByRole("button", { name: "Hardened bundle (.zip)" }).click();
  expect((await zip).suggestedFilename()).toBe("redline-hardened.zip");
  await page.getByRole("button", { name: /^Your files/ }).click();
  await expect(page.getByRole("button", { name: "Copy link to this example" })).toHaveCount(0);
  expect(page.url()).not.toContain("#s=");
});

test("the rigor page shows measured numbers and where the parsers stop", async ({ page }) => {
  await page.goto("/rigor");
  await expect(page.getByRole("heading", { name: "What was measured, and where it stops" })).toBeVisible();
  await expect(page.getByText(/of \d+ multi-stage Dockerfiles raise no root or package finding/)).toBeVisible();
  await expect(page.getByText("Helm templates and Kustomize overlays are not rendered.", { exact: false })).toBeVisible();
});

test("J and K walk the findings and F fixes the one in view", async ({ page }) => {
  await page.goto("/?file=sample:Dockerfile");
  const editor = page.getByLabel("Contents of Dockerfile");
  const before = await editor.inputValue();
  await page.locator("body").click({ position: { x: 5, y: 5 } });
  for (let i = 0; i < 20 && (await editor.inputValue()) === before; i++) {
    await page.keyboard.press("j");
    await page.waitForTimeout(150);
    await page.keyboard.press("f");
    await page.waitForTimeout(150);
  }
  await expect(page.getByText(/^Fixed .*resolved/)).toBeVisible();
  await expect(editor).not.toBeFocused();
  expect(await editor.inputValue()).not.toBe(before);
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(editor).toHaveValue(before);
});

test("a bad policy is reported, not guessed at", async ({ page }) => {
  await page.goto("/stack#s=vulnerable-saas");
  await page.getByLabel(".redline.yaml").fill("failOn: loud\n");
  await expect(page.getByText("`failOn` must be low, medium, high or critical.")).toBeVisible();
});

test("fits a phone without sideways scrolling", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto("/stack#s=vulnerable-saas");
  await expect(page.getByTestId("score")).toBeVisible();
  const wide = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
  expect(wide).toBe(false);
});

test("fixes on the attack paths page can be undone", async ({ page }) => {
  await page.goto("/stack#s=vulnerable-saas");
  const score = page.getByTestId("score");
  const first = (await score.innerText()).match(/\d+/)![0];
  await page.getByRole("button", { name: /^Apply \d+ fix/ }).click();
  await expect(page.getByText(/^Applied /)).toBeVisible();
  await expect(score).not.toContainText(first, { timeout: 10000 });
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(page.getByText("Undone.")).toBeVisible();
  await expect(score).toContainText(first, { timeout: 10000 });
});
