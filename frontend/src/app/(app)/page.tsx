import type { Metadata } from "next";

import { PageHeader } from "@/components/layout/page-header";
import { SystemStatusCard } from "@/components/system-status-card";
import { getCurrentUser, getSystemStatus, requireSession } from "@/lib/server-api";

export const metadata: Metadata = { title: "Overview" };

export default async function OverviewPage() {
  const [user, status] = await Promise.all([
    getCurrentUser().then(requireSession),
    getSystemStatus().then(requireSession),
  ]);
  return (
    <>
      <PageHeader
        title="Overview"
        description={user.kind === "ok" ? `Signed in as ${user.data.email}` : undefined}
      />
      <div className="grid gap-6 md:grid-cols-2">
        <SystemStatusCard status={status.kind === "ok" ? status.data : null} />
      </div>
    </>
  );
}
