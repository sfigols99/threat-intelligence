import { expect, test } from "@playwright/test";

import { expectNoHorizontalOverflow, isMobile, signUp } from "./helpers";

// Data journeys over the synthetic CVE-2099 records loaded by `make e2e-seed`.
test.skip(process.env.E2E_SEEDED !== "1", "needs `make e2e-seed` on a disposable stack");

test("search a CVE and inspect its evidence", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/vulnerabilities");
  await page
    .getByRole("searchbox", { name: "Search by CVE identifier, description, vendor or product" })
    .fill("CVE-2099-7101");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page).toHaveURL(/q=CVE-2099-7101/);

  await page.getByRole("link", { name: "CVE-2099-7101", exact: true }).click();
  await expect(page.getByRole("heading", { name: "CVE-2099-7101", level: 1 })).toBeVisible();
  await expect(page.getByText("Confirmed exploited (CISA)")).toBeVisible();
  await expect(page.getByText("Prediction, not evidence")).toBeVisible();
  await expect(page.getByText(/Apply mitigations per vendor instructions/).first()).toBeVisible();
  await expect(page.getByText("Known ransomware campaign use")).toBeVisible();
  // Original references open externally and are never fetched by the app.
  const advisory = page.getByRole("link", { name: /advisories\.vendor\.example/ }).first();
  await expect(advisory).toHaveAttribute("rel", "noopener noreferrer nofollow");
  await expect(advisory).toHaveAttribute("target", "_blank");
  await expectNoHorizontalOverflow(page);
});

test("unknown severity stays unknown in filters and rows", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/vulnerabilities?severity=unknown&q=CVE-2099");

  const row = page.getByTestId("vulnerability-row");
  await expect(row).toHaveCount(1);
  await expect(row).toContainText("CVE-2099-7104");
  await expect(row.locator("[data-severity='unknown']")).toContainText("Unknown");
});

test("exploitation filters and sorting", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/vulnerabilities?kev=listed&q=CVE-2099");

  await expect(page.getByTestId("vulnerability-row")).toHaveCount(1);
  await expect(page.getByTestId("vulnerability-row")).toContainText("KEV");
});

test("follow a product, then find its vulnerabilities and intelligence", async ({
  page,
}, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/watchlist");
  await page.getByLabel("Search product names").fill("widget server");
  await page.getByRole("button", { name: /example vendor · widget server/ }).click();
  await expect(page.getByRole("status")).toContainText("Now following example vendor · widget server");
  await expect(page.getByTestId("watchlist-entry")).toContainText("Identifier (CPE)");

  await page.goto("/vulnerabilities?watchlist=true");
  const row = page.getByTestId("vulnerability-row").filter({ hasText: "CVE-2099-7101" });
  await expect(row).toContainText("Watched");

  await page.goto("/vulnerabilities/CVE-2099-7101");
  await expect(page.getByText(/Listed as vulnerable in/)).toContainText(
    "cpe:2.3:a:example_vendor:widget_server",
  );

  await page.goto("/feed?watchlist=true");
  const item = page.getByTestId("feed-item").filter({ hasText: "CVE-2099-7101" });
  await expect(item).toContainText("Watchlist: CVE match");
  await item.getByRole("link", { name: "CVE-2099-7101", exact: true }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\/CVE-2099-7101$/);
});

test("the overview reflects collected data", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/");

  await expect(page.getByTestId("metric-kev_total")).not.toContainText("—");
  await expect(page.getByTestId("metric-published_7d")).toHaveAttribute("data-status", /ok|partial/);
  await expect(page.getByRole("group", { name: /Publications per day/ })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Actively exploited" })).toBeVisible();
  await expect(page.getByRole("link", { name: "CVE-2099-7101", exact: true }).first()).toBeVisible();
  if (!isMobile(testInfo)) {
    await page.getByRole("group", { name: /Publications per day/ }).focus();
    await page.keyboard.press("End");
    await expect(page.getByRole("status").filter({ hasText: "published" })).toBeVisible();
  }
});
