import { cookies } from "next/headers";
import { redirect } from "next/navigation";

import { AppShell } from "@/components/layout/app-shell";
import { QuickSearch } from "@/components/layout/quick-search";
import { ErrorState } from "@/components/states/error-state";
import { parseSidebarCollapsed, SIDEBAR_COOKIE } from "@/lib/preferences";
import { getCurrentUser } from "@/lib/server-api";

/** Every page in this group requires a signed-in user; the API enforces it again per request. */
export default async function AuthenticatedLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  const user = await getCurrentUser();
  if (user.kind === "unauthenticated") {
    redirect("/login");
  }
  if (user.kind !== "ok") {
    return (
      <main className="mx-auto flex min-h-dvh max-w-xl items-center px-4">
        <ErrorState
          title="The API is unavailable"
          description="Your session could not be verified. Check that the backend services are running, then reload the page."
        />
      </main>
    );
  }
  const collapsed = parseSidebarCollapsed((await cookies()).get(SIDEBAR_COOKIE)?.value);
  return (
    <AppShell email={user.data.email} sidebarCollapsed={collapsed} topBar={<QuickSearch />}>
      {children}
    </AppShell>
  );
}
