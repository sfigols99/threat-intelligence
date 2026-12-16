"use client";

import { MenuIcon } from "lucide-react";
import { useState } from "react";

import { BrandMark } from "@/components/layout/brand-mark";
import { SidebarNav } from "@/components/layout/sidebar-nav";
import { ThemeToggle } from "@/components/layout/theme-toggle";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTrigger } from "@/components/ui/sheet";

/** Navigation drawer for narrow screens. */
export function MobileNav({ email }: { email: string }) {
  const [open, setOpen] = useState(false);
  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button variant="ghost" size="icon" className="md:hidden" aria-label="Open navigation">
          <MenuIcon aria-hidden="true" className="size-5" />
        </Button>
      </SheetTrigger>
      <SheetContent title="Navigation">
        <div className="flex h-12 items-center gap-2 px-4 font-semibold">
          <BrandMark />
          <span className="text-sm">Threat Intelligence</span>
        </div>
        <div className="flex-1 overflow-y-auto py-2">
          <SidebarNav onNavigate={() => setOpen(false)} />
        </div>
        <div className="flex items-center justify-between gap-2 border-t border-sidebar-border p-3">
          <p className="truncate text-xs text-muted-foreground">{email}</p>
          <ThemeToggle compact />
        </div>
      </SheetContent>
    </Sheet>
  );
}
