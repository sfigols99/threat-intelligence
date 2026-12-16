import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { CheckStatus, SystemStatus, WorkerStatus } from "@/lib/api-types";
import { cn } from "@/lib/utils";

type Tone = "ok" | "warning" | "error";

const CHECK_LABELS: Record<CheckStatus, { label: string; tone: Tone }> = {
  ok: { label: "Operational", tone: "ok" },
  pending_migrations: { label: "Migrations pending", tone: "warning" },
  unavailable: { label: "Unavailable", tone: "error" },
};

const WORKER_LABELS: Record<WorkerStatus, { label: string; tone: Tone }> = {
  ok: { label: "Operational", tone: "ok" },
  stale: { label: "Stale", tone: "warning" },
  // Unknown is never presented as healthy.
  unknown: { label: "Unknown", tone: "warning" },
};

const TONE_CLASSES: Record<Tone, string> = {
  ok: "bg-success",
  warning: "bg-warning",
  error: "bg-destructive",
};

type StatusRowProps = { id: string; name: string; label: string; tone: Tone };

function StatusRow({ id, name, label, tone }: StatusRowProps) {
  return (
    <div className="flex items-center justify-between gap-4 py-2" data-testid={`status-${id}`}>
      <dt className="text-sm">{name}</dt>
      <dd className="flex items-center gap-2 text-sm font-medium">
        <span aria-hidden="true" className={cn("size-2 rounded-full", TONE_CLASSES[tone])} />
        {label}
      </dd>
    </div>
  );
}

export function formatTimestamp(value: string | null): string {
  if (value === null) {
    return "never";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "unknown";
  }
  return `${date.toISOString().replace("T", " ").slice(0, 19)} UTC`;
}

export function SystemStatusCard({ status }: { status: SystemStatus | null }) {
  return (
    <Card role="region" aria-labelledby="system-status-heading">
      <CardHeader>
        <CardTitle>
          <h2 id="system-status-heading">System status</h2>
        </CardTitle>
        <CardDescription>
          {status
            ? `Version ${status.version} · ${status.environment}`
            : "Status could not be loaded."}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {status ? (
          <>
            <dl className="divide-y">
              <StatusRow id="database" name="Database" {...CHECK_LABELS[status.checks.database]} />
              <StatusRow
                id="redis"
                name="Job queue (Redis)"
                {...CHECK_LABELS[status.checks.redis]}
              />
              <StatusRow
                id="worker"
                name="Background worker"
                {...WORKER_LABELS[status.worker.status]}
              />
            </dl>
            <p className="mt-3 text-xs text-muted-foreground">
              Last worker heartbeat: {formatTimestamp(status.worker.last_heartbeat_at)}
            </p>
          </>
        ) : (
          <p role="alert" className="text-sm text-destructive">
            The API did not return a status. Check that the backend services are running.
          </p>
        )}
      </CardContent>
    </Card>
  );
}
