import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AppSidebar } from "@/components/layout/app-sidebar";
import { MobileNav } from "@/components/layout/mobile-nav";
import { NAV_ITEMS, isActive } from "@/components/layout/nav-items";
import { ThemeToggle } from "@/components/layout/theme-toggle";
import { TooltipProvider } from "@/components/ui/tooltip";

let pathname = "/";
vi.mock("next/navigation", () => ({ usePathname: () => pathname }));

function clearCookies() {
  for (const cookie of document.cookie.split(";")) {
    const name = cookie.split("=")[0]?.trim();
    if (name) {
      document.cookie = `${name}=; Max-Age=0; Path=/`;
    }
  }
}

beforeEach(() => {
  pathname = "/";
  clearCookies();
  document.documentElement.classList.add("dark");
});

function renderSidebar(initialCollapsed = false) {
  return render(
    <TooltipProvider>
      <AppSidebar initialCollapsed={initialCollapsed} email="analyst@example.com" />
    </TooltipProvider>,
  );
}

describe("AppSidebar", () => {
  it("lists every navigation item and marks the current page", () => {
    pathname = "/settings";
    renderSidebar();

    const nav = screen.getByRole("navigation", { name: "Main" });
    for (const item of NAV_ITEMS) {
      expect(within(nav).getByRole("link", { name: item.label })).toHaveAttribute("href", item.href);
    }
    expect(within(nav).getByRole("link", { name: "Settings" })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(within(nav).getByRole("link", { name: "Overview" })).not.toHaveAttribute("aria-current");
  });

  it("collapses to an icon rail, keeps accessible names and remembers the choice", async () => {
    renderSidebar();
    const toggle = screen.getByRole("button", { name: "Collapse sidebar" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");

    await userEvent.setup().click(toggle);

    expect(screen.getByRole("button", { name: "Expand sidebar" })).toHaveAttribute(
      "aria-expanded",
      "false",
    );
    // Labels are no longer visible text but remain the links' accessible names.
    expect(screen.getByRole("link", { name: "Settings" })).toBeInTheDocument();
    expect(screen.queryByText("analyst@example.com")).not.toBeInTheDocument();
    expect(document.cookie).toContain("ti_sidebar=collapsed");
  });

  it("starts collapsed when the preference says so", () => {
    renderSidebar(true);
    expect(screen.getByRole("button", { name: "Expand sidebar" })).toBeInTheDocument();
  });
});

describe("MobileNav", () => {
  it("opens a labelled navigation drawer with the same items", async () => {
    render(
      <TooltipProvider>
        <MobileNav email="analyst@example.com" />
      </TooltipProvider>,
    );

    await userEvent.setup().click(screen.getByRole("button", { name: "Open navigation" }));

    const dialog = await screen.findByRole("dialog", { name: "Navigation" });
    expect(within(dialog).getAllByRole("link").length).toBeGreaterThanOrEqual(NAV_ITEMS.length);
    expect(within(dialog).getByRole("button", { name: "Close navigation" })).toBeInTheDocument();
  });
});

describe("ThemeToggle", () => {
  it("switches between dark and light and stores the preference", async () => {
    render(<ThemeToggle compact />);
    const button = screen.getByRole("button", { name: "Toggle light and dark theme" });

    await userEvent.setup().click(button);
    expect(document.documentElement).not.toHaveClass("dark");
    expect(document.cookie).toContain("ti_theme=light");

    await userEvent.setup().click(button);
    expect(document.documentElement).toHaveClass("dark");
    expect(document.cookie).toContain("ti_theme=dark");
  });
});

describe("isActive", () => {
  it.each([
    ["/", "/", true],
    ["/settings", "/", false],
    ["/vulnerabilities/CVE-2024-1", "/vulnerabilities", true],
    ["/vulnerabilitiesx", "/vulnerabilities", false],
  ])("isActive(%s, %s) = %s", (path, href, expected) => {
    expect(isActive(path, href)).toBe(expected);
  });
});
