"use client";

import { PanelLeftCloseIcon, PanelLeftOpenIcon } from "lucide-react";
import Link from "next/link";
import { useState } from "react";

import { BrandMark } from "@/components/layout/brand-mark";
import { SidebarNav } from "@/components/layout/sidebar-nav";
import { ThemeToggle } from "@/components/layout/theme-toggle";
import { Button } from "@/components/ui/button";
import { preferenceCookie, SIDEBAR_COOKIE } from "@/lib/preferences";
import { cn } from "@/lib/utils";

/** Desktop sidebar. Collapses to an icon rail; the choice is remembered in a cookie. */
export function AppSidebar({
  initialCollapsed,
  email,
}: {
  initialCollapsed: boolean;
  email: string;
}) {
  const [collapsed, setCollapsed] = useState(initialCollapsed);

  function toggle() {
    const next = !collapsed;
    setCollapsed(next);
    document.cookie = preferenceCookie(SIDEBAR_COOKIE, next ? "collapsed" : "expanded");
  }

  const ToggleIcon = collapsed ? PanelLeftOpenIcon : PanelLeftCloseIcon;
  return (
    <aside
      id="app-sidebar"
      data-collapsed={collapsed}
      className={cn(
        "sticky top-0 hidden h-dvh shrink-0 flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground md:flex",
        "motion-safe:transition-[width] motion-safe:duration-200",
        collapsed ? "w-14" : "w-60",
      )}
    >
      <div className={cn("flex h-12 items-center gap-2 px-4", collapsed && "justify-center px-0")}>
        <Link
          href="/"
          className="flex items-center gap-2 rounded-md font-semibold tracking-tight"
          aria-label="Threat Intelligence overview"
        >
          <BrandMark />
          {collapsed ? null : <span className="truncate text-sm">Threat Intelligence</span>}
        </Link>
      </div>
      <div className="flex-1 overflow-y-auto py-2">
        <SidebarNav collapsed={collapsed} />
      </div>
      <div
        className={cn(
          "grid gap-1 border-t border-sidebar-border p-2",
          collapsed && "justify-items-center",
        )}
      >
        {collapsed ? null : (
          <p className="truncate px-2 py-1 text-xs text-muted-foreground" title={email}>
            {email}
          </p>
        )}
        <div className={cn("flex items-center gap-1", collapsed && "flex-col")}>
          <ThemeToggle compact />
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={toggle}
            aria-controls="app-sidebar"
            aria-expanded={!collapsed}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="text-sidebar-foreground hover:bg-sidebar-accent"
          >
            <ToggleIcon aria-hidden="true" className="size-4" />
          </Button>
        </div>
      </div>
    </aside>
  );
}
