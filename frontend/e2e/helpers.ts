import { expect, type Page, type TestInfo } from "@playwright/test";

export const PASSWORD = "e2e correct horse battery";

export function uniqueEmail(testInfo: Pick<TestInfo, "project" | "workerIndex">): string {
  const suffix = `${Date.now()}-${testInfo.workerIndex}-${Math.random().toString(36).slice(2, 8)}`;
  return `e2e-${testInfo.project.name}-${suffix}@example.com`;
}

/** Create a throwaway account through the API; the page's context keeps the session cookie. */
export async function signUp(page: Page, testInfo: TestInfo): Promise<string> {
  const email = uniqueEmail(testInfo);
  const register = await page.request.post("/api/v1/auth/register", {
    data: { email, password: PASSWORD },
  });
  expect(register.status()).toBe(201);
  const login = await page.request.post("/api/v1/auth/login", {
    data: { email, password: PASSWORD },
  });
  expect(login.ok()).toBe(true);
  return email;
}

export function isMobile(testInfo: TestInfo): boolean {
  return testInfo.project.name.startsWith("mobile");
}

/** Navigate with the sidebar on desktop or the drawer on narrow screens. */
export async function navigateTo(page: Page, testInfo: TestInfo, label: string) {
  if (isMobile(testInfo)) {
    await page.getByRole("button", { name: "Open navigation" }).click();
    await page.getByRole("dialog", { name: "Navigation" }).getByRole("link", { name: label }).click();
  } else {
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: label }).click();
  }
}

/** The page must not scroll horizontally (responsive layout). */
export async function expectNoHorizontalOverflow(page: Page) {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
  );
  expect(overflow).toBeLessThanOrEqual(1);
}
