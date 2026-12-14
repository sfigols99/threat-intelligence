import type { Metadata } from "next";
import { redirect } from "next/navigation";

import { SignOutButton } from "@/components/sign-out-button";
import { SystemStatusCard } from "@/components/system-status-card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { getCurrentUser, getSystemStatus } from "@/lib/server-api";

export const metadata: Metadata = { title: "Overview" };

export default async function OverviewPage() {
  const user = await getCurrentUser();
  if (user.kind === "unauthenticated") {
    redirect("/login");
  }
  if (user.kind === "error") {
    return (
      <main className="mx-auto flex min-h-dvh max-w-xl items-center px-4">
        <Alert variant="destructive">
          <AlertTitle>The API is unavailable</AlertTitle>
          <AlertDescription>
            Your session could not be verified. Check that the backend services are running, then
            reload the page.
          </AlertDescription>
        </Alert>
      </main>
    );
  }

  const status = await getSystemStatus();

  return (
    <div className="min-h-dvh">
      <header className="border-b">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-4 py-3">
          <span className="font-semibold">Threat Intelligence</span>
          <div className="flex items-center gap-3">
            <span className="hidden text-sm text-muted-foreground sm:inline">
              {user.data.email}
            </span>
            <SignOutButton />
          </div>
        </div>
      </header>
      <main className="mx-auto grid max-w-5xl gap-6 px-4 py-8 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>
              <h1 className="text-xl">Overview</h1>
            </CardTitle>
            <CardDescription>Signed in as {user.data.email}</CardDescription>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground">
            No intelligence sources are configured yet. Vulnerabilities and advisories will
            appear here once a source is enabled.
          </CardContent>
        </Card>
        <SystemStatusCard status={status.kind === "ok" ? status.data : null} />
      </main>
    </div>
  );
}
