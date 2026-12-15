import type { Metadata, Viewport } from "next";
import { cookies } from "next/headers";

import { parseTheme, THEME_COOKIE } from "@/lib/preferences";

import "./globals.css";

export const metadata: Metadata = {
  title: { default: "Threat Intelligence", template: "%s · Threat Intelligence" },
  description: "Threat intelligence and vulnerability management for security professionals.",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#14171f" },
    { media: "(prefers-color-scheme: light)", color: "#fbfbfd" },
  ],
};

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // Rendered on the server from the preference cookie, so the first paint uses the right theme.
  const theme = parseTheme((await cookies()).get(THEME_COOKIE)?.value);
  return (
    <html lang="en" className={theme === "dark" ? "dark" : undefined}>
      <body className="min-h-dvh font-sans">{children}</body>
    </html>
  );
}
