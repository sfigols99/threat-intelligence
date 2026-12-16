import {
  ActivityIcon,
  BinocularsIcon,
  LayoutDashboardIcon,
  NewspaperIcon,
  SettingsIcon,
  ShieldAlertIcon,
  type LucideIcon,
} from "lucide-react";

export type NavItem = { href: string; label: string; icon: LucideIcon };

// Only implemented sections appear here. Future modules (assets, findings, AI analyst,
// scanning) are added when they exist, never as placeholders.
export const NAV_ITEMS: readonly NavItem[] = [
  { href: "/", label: "Overview", icon: LayoutDashboardIcon },
  { href: "/vulnerabilities", label: "Vulnerabilities", icon: ShieldAlertIcon },
  { href: "/feed", label: "Intelligence Feed", icon: NewspaperIcon },
  { href: "/watchlist", label: "Technology Watchlist", icon: BinocularsIcon },
  { href: "/sources", label: "Intelligence Sources", icon: ActivityIcon },
  { href: "/settings", label: "Settings", icon: SettingsIcon },
];

export function isActive(pathname: string, href: string): boolean {
  return href === "/" ? pathname === "/" : pathname === href || pathname.startsWith(`${href}/`);
}
