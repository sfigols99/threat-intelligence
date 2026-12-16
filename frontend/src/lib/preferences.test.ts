import { describe, expect, it } from "vitest";

import { parseSidebarCollapsed, parseTheme, preferenceCookie } from "@/lib/preferences";

describe("preferences", () => {
  it("defaults to the dark theme", () => {
    expect(parseTheme(undefined)).toBe("dark");
    expect(parseTheme("anything")).toBe("dark");
    expect(parseTheme("light")).toBe("light");
  });

  it("reads the sidebar state", () => {
    expect(parseSidebarCollapsed("collapsed")).toBe(true);
    expect(parseSidebarCollapsed("expanded")).toBe(false);
    expect(parseSidebarCollapsed(undefined)).toBe(false);
  });

  it("writes a first-party, long-lived, SameSite cookie", () => {
    expect(preferenceCookie("ti_theme", "light")).toBe(
      "ti_theme=light; Path=/; Max-Age=31536000; SameSite=Lax",
    );
  });
});
