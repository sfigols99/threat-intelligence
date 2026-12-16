import { AppSidebar } from "@/components/layout/app-sidebar";
import { BrandMark } from "@/components/layout/brand-mark";
import { MobileNav } from "@/components/layout/mobile-nav";
import { SignOutButton } from "@/components/sign-out-button";
import { TooltipProvider } from "@/components/ui/tooltip";

/** Authenticated application frame: sidebar, top bar and the main content region. */
export function AppShell({
  email,
  sidebarCollapsed,
  topBar,
  children,
}: {
  email: string;
  sidebarCollapsed: boolean;
  topBar?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <TooltipProvider>
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>
      <div className="flex min-h-dvh">
        <AppSidebar initialCollapsed={sidebarCollapsed} email={email} />
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-30 flex h-12 items-center gap-2 border-b bg-background/90 px-3 backdrop-blur supports-[backdrop-filter]:bg-background/75 md:px-6">
            <MobileNav email={email} />
            <span className="flex items-center gap-2 text-sm font-semibold md:hidden">
              <BrandMark className="size-5" />
              <span className="sr-only sm:not-sr-only">Threat Intelligence</span>
            </span>
            <div className="flex min-w-0 flex-1 items-center justify-end gap-2">{topBar}</div>
            <SignOutButton />
          </header>
          <main
            id="main-content"
            tabIndex={-1}
            className="flex-1 px-4 py-5 outline-none md:px-6 lg:px-8"
          >
            <div className="mx-auto grid w-full max-w-[1500px] gap-6">{children}</div>
          </main>
        </div>
      </div>
    </TooltipProvider>
  );
}
