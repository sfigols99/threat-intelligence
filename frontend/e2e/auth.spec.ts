import { expect, test, type Page } from "@playwright/test";

const PASSWORD = "e2e correct horse battery";

function uniqueEmail(testInfo: { project: { name: string }; workerIndex: number }): string {
  const suffix = `${Date.now()}-${testInfo.workerIndex}-${Math.random().toString(36).slice(2, 8)}`;
  return `e2e-${testInfo.project.name}-${suffix}@example.com`;
}

async function fillCredentials(page: Page, email: string, password: string) {
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(password);
}

test("unauthenticated visitors are sent to sign in", async ({ page }) => {
  await page.goto("/");

  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("register, see the overview, settings and system status, then sign out", async ({ page }, testInfo) => {
  const email = uniqueEmail(testInfo);

  await page.goto("/register");
  await fillCredentials(page, email, PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();

  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();

  await page.goto("/settings");
  await expect(page.getByRole("main").getByText(email, { exact: true })).toBeVisible();
  const status = page.getByRole("region", { name: "System status" });
  await expect(status.getByTestId("status-database")).toContainText("Operational");
  await expect(status.getByTestId("status-redis")).toContainText("Operational");

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);

  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
});

test("wrong credentials show an error without signing in", async ({ page }, testInfo) => {
  const email = uniqueEmail(testInfo);
  await page.goto("/register");
  await fillCredentials(page, email, PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/$/);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);

  await fillCredentials(page, email, "not the right password");
  await page.getByRole("button", { name: "Sign in" }).click();

  // Scoped to main: the Next.js route announcer is also a role="alert" element.
  await expect(page.getByRole("main").getByRole("alert")).toHaveText("Invalid email or password.");
  await expect(page).toHaveURL(/\/login$/);
});

test("the API rejects cross-site state-changing requests", async ({ request }) => {
  const response = await request.post("/api/v1/auth/login", {
    data: { email: "nobody@example.com", password: PASSWORD },
    headers: { Origin: "https://evil.example", "Sec-Fetch-Site": "cross-site" },
  });

  expect(response.status()).toBe(403);
});

test("the session cookie is HttpOnly and SameSite=Lax", async ({ page, context }, testInfo) => {
  await page.goto("/register");
  await fillCredentials(page, uniqueEmail(testInfo), PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/$/);

  const session = (await context.cookies()).find((cookie) => cookie.name === "ti_session");

  expect(session).toBeDefined();
  expect(session?.httpOnly).toBe(true);
  expect(session?.sameSite).toBe("Lax");
  expect(await page.evaluate(() => document.cookie)).not.toContain("ti_session");
});
