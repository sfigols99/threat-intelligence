import type { Metadata } from "next";
import { cookies } from "next/headers";

import { PageHeader } from "@/components/layout/page-header";
import { SessionList } from "@/components/settings/session-list";
import { ThemeSelector } from "@/components/settings/theme-selector";
import { ErrorState } from "@/components/states/error-state";
import { SystemStatusCard } from "@/components/system-status-card";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatDateTime } from "@/lib/format";
import { parseTheme, THEME_COOKIE } from "@/lib/preferences";
import { getCurrentUser, getSessions, getSystemStatus, requireSession } from "@/lib/server-api";

export const metadata: Metadata = { title: "Settings" };

export default async function SettingsPage() {
  const [user, sessions, status] = await Promise.all([
    getCurrentUser().then(requireSession),
    getSessions().then(requireSession),
    getSystemStatus().then(requireSession),
  ]);
  const theme = parseTheme((await cookies()).get(THEME_COOKIE)?.value);

  return (
    <>
      <PageHeader title="Settings" description="Your account, appearance and active sessions." />
      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Account</h2>
            </CardTitle>
            <CardDescription>Signed in with email and password.</CardDescription>
          </CardHeader>
          <CardContent>
            {user.kind === "ok" ? (
              <dl className="grid grid-cols-[8rem_1fr] gap-y-2 text-sm">
                <dt className="text-muted-foreground">Email</dt>
                <dd className="break-all">{user.data.email}</dd>
                <dt className="text-muted-foreground">Member since</dt>
                <dd>{formatDateTime(user.data.created_at)}</dd>
              </dl>
            ) : (
              <ErrorState title="Account details could not be loaded" />
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Appearance</h2>
            </CardTitle>
            <CardDescription>Stored in this browser only.</CardDescription>
          </CardHeader>
          <CardContent>
            <ThemeSelector initialTheme={theme} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>
              <h2>Active sessions</h2>
            </CardTitle>
            <CardDescription>Revoking a session signs that browser out immediately.</CardDescription>
          </CardHeader>
          <CardContent>
            {sessions.kind === "ok" ? (
              <SessionList sessions={sessions.data} />
            ) : (
              <ErrorState title="Sessions could not be loaded" />
            )}
          </CardContent>
        </Card>
        <SystemStatusCard status={status.kind === "ok" ? status.data : null} />
      </div>
    </>
  );
}
