import { expect, test } from "@playwright/test";

import { expectNoHorizontalOverflow, isMobile, navigateTo, signUp } from "./helpers";

// These journeys need no intelligence data: they hold on an empty catalog (CI without
// sources) and on a populated one.

const SECTIONS = [
  { label: "Vulnerabilities", path: "/vulnerabilities", heading: "Vulnerabilities" },
  { label: "Intelligence Feed", path: "/feed", heading: "Intelligence Feed" },
  { label: "Technology Watchlist", path: "/watchlist", heading: "Technology Watchlist" },
  { label: "Intelligence Sources", path: "/sources", heading: "Intelligence Sources" },
  { label: "Settings", path: "/settings", heading: "Settings" },
  { label: "Overview", path: "/", heading: "Overview" },
];

test("every section is reachable from the navigation, without horizontal scrolling", async ({
  page,
}, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/");

  for (const section of SECTIONS) {
    await navigateTo(page, testInfo, section.label);
    await expect(page).toHaveURL(new RegExp(`${section.path === "/" ? "/$" : section.path}`));
    await expect(page.getByRole("heading", { name: section.heading, level: 1 })).toBeVisible();
    await expectNoHorizontalOverflow(page);
  }
  // Future modules are not presented as features.
  for (const absent of ["Assets", "Findings", "AI Analyst", "Scanning"]) {
    await expect(page.getByRole("link", { name: absent })).toHaveCount(0);
  }
});

test("the sidebar collapses and the choice persists", async ({ page }, testInfo) => {
  test.skip(isMobile(testInfo), "The sidebar is a drawer on narrow screens");
  await signUp(page, testInfo);
  await page.goto("/");

  await page.getByRole("button", { name: "Collapse sidebar" }).click();
  await expect(page.getByRole("button", { name: "Expand sidebar" })).toHaveAttribute(
    "aria-expanded",
    "false",
  );
  await page.reload();
  await expect(page.getByRole("button", { name: "Expand sidebar" })).toBeVisible();
  // Icon-only links keep their accessible names.
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Settings" }).click();
  await expect(page).toHaveURL(/\/settings$/);
});

test("dark is the default theme and light persists", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/settings");
  await expect(page.locator("html")).toHaveClass(/dark/);

  await page.getByRole("radio", { name: /Light/ }).check();
  await expect(page.locator("html")).not.toHaveClass(/dark/);
  await page.reload();
  await expect(page.locator("html")).not.toHaveClass(/dark/);
});

test("the overview explains every metric and never shows missing values as zero", async ({
  page,
}, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/?range=30d");

  await expect(page.getByRole("link", { name: "Last 30 days" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  const tiles = page.locator("[data-testid^='metric-']");
  await expect(tiles).toHaveCount(8);
  for (const tile of await tiles.all()) {
    if ((await tile.getAttribute("data-status")) === "unavailable") {
      await expect(tile).toContainText("—");
    }
  }
  await page.getByRole("button", { name: 'How "Vulnerabilities in catalog" is calculated' }).click();
  await expect(page.getByText(/excluding rejected identifiers/)).toBeVisible();
});

test("catalog filters live in the URL and can be removed", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/vulnerabilities?severity=critical&kev=listed");

  const chips = page.getByRole("group", { name: "Applied filters" });
  await expect(chips.getByRole("link", { name: "Remove filter Severity: critical" })).toBeVisible();
  await chips.getByRole("link", { name: "Remove filter Severity: critical" }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?kev=listed$/);
  await page.getByRole("link", { name: "Clear all" }).click();
  await expect(page).toHaveURL(/\/vulnerabilities$/);
  await expectNoHorizontalOverflow(page);
});

test("a keyword can be followed and removed", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/watchlist");
  await expect(page.getByText("You are not following any technology yet")).toBeVisible();

  await page.getByRole("radio", { name: "Keyword" }).click();
  await page.getByLabel("Keyword to follow").fill("remote code execution");
  await page.getByRole("button", { name: "Follow", exact: true }).click();
  const entry = page.getByTestId("watchlist-entry");
  await expect(entry).toContainText("remote code execution");
  await expect(entry).toContainText("Potential (text)");

  await page.getByRole("button", { name: /Stop following/ }).click();
  await expect(page.getByText("You are not following any technology yet")).toBeVisible();
});

test("sources report their status and how to enable them", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/sources");

  await expect(page.getByRole("heading", { name: "Vulnerability records" })).toBeVisible();
  await expect(page.getByRole("link", { name: /National Vulnerability Database/ })).toBeVisible();
  await page.getByRole("link", { name: /National Vulnerability Database/ }).click();
  await expect(page).toHaveURL(/\/sources\/nvd$/);
  await expect(page.getByRole("heading", { name: "Recent runs" })).toBeVisible();
});

test("unknown records and pages show an explicit not-found state", async ({ page }, testInfo) => {
  await signUp(page, testInfo);
  await page.goto("/vulnerabilities/CVE-1999-0000");
  await expect(page.getByText("Page not found")).toBeVisible();
});
