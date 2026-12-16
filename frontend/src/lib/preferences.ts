// UI preferences stored in non-sensitive, first-party cookies so that the server renders
// the chosen theme and sidebar state on the first paint (no flash).

export const THEME_COOKIE = "ti_theme";
export const SIDEBAR_COOKIE = "ti_sidebar";

export type Theme = "dark" | "light";

/** Dark is the default theme; only an explicit "light" preference changes it. */
export function parseTheme(value: string | undefined): Theme {
  return value === "light" ? "light" : "dark";
}

export function parseSidebarCollapsed(value: string | undefined): boolean {
  return value === "collapsed";
}

const ONE_YEAR_SECONDS = 365 * 24 * 60 * 60;

export function preferenceCookie(name: string, value: string): string {
  return `${name}=${value}; Path=/; Max-Age=${ONE_YEAR_SECONDS}; SameSite=Lax`;
}
