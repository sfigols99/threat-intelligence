"use client";

import { MoonIcon, SunIcon } from "lucide-react";
import { useState } from "react";

import { Button } from "@/components/ui/button";
import { preferenceCookie, THEME_COOKIE, type Theme } from "@/lib/preferences";

export function applyTheme(theme: Theme) {
  document.documentElement.classList.toggle("dark", theme === "dark");
  document.cookie = preferenceCookie(THEME_COOKIE, theme);
}

export function currentTheme(): Theme {
  return document.documentElement.classList.contains("dark") ? "dark" : "light";
}

/** Switches between the dark (default) and light themes. */
export function ThemeToggle({ compact = false }: { compact?: boolean }) {
  // The class on <html> is rendered by the server from the cookie, so it is the source of truth.
  const [theme, setTheme] = useState<Theme | null>(null);

  function toggle() {
    const next: Theme = (theme ?? currentTheme()) === "dark" ? "light" : "dark";
    applyTheme(next);
    setTheme(next);
  }

  const label = "Toggle light and dark theme";
  return (
    <Button
      variant="ghost"
      size={compact ? "icon-sm" : "sm"}
      onClick={toggle}
      aria-label={compact ? label : undefined}
      title={label}
      className="text-sidebar-foreground hover:bg-sidebar-accent"
    >
      <SunIcon aria-hidden="true" className="hidden size-4 dark:block" />
      <MoonIcon aria-hidden="true" className="size-4 dark:hidden" />
      {compact ? null : <span>Theme</span>}
    </Button>
  );
}
