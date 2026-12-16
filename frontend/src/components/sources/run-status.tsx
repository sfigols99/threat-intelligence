import { Badge } from "@/components/ui/badge";
import type { IngestionRun, SyncStatus } from "@/lib/api-types";
import { formatCount } from "@/lib/format";

const STATUS: Record<SyncStatus, { label: string; variant: "success" | "warning" | "destructive" | "muted" | "outline" }> = {
  never_run: { label: "Never run", variant: "muted" },
  running: { label: "Running", variant: "outline" },
  succeeded: { label: "Succeeded", variant: "success" },
  partially_succeeded: { label: "Partially succeeded", variant: "warning" },
  failed: { label: "Failed", variant: "destructive" },
  interrupted: { label: "Interrupted", variant: "warning" },
};

export function RunStatusBadge({ status }: { status: string }) {
  const known = STATUS[status as SyncStatus] ?? { label: status, variant: "outline" as const };
  return <Badge variant={known.variant}>{known.label}</Badge>;
}

const TRIGGERS: Record<string, string> = {
  scheduled: "Scheduled",
  manual: "Manual",
  continuation: "Continuation",
  retry: "Retry",
};

export function triggerLabel(trigger: string): string {
  return TRIGGERS[trigger] ?? trigger;
}

/** "1,234 processed · 12 new · 3 updated · 2 failed" from a run's committed statistics. */
export function runSummary(run: IngestionRun): string {
  const parts = [`${formatCount(run.records_processed)} processed`];
  if (run.records_created) parts.push(`${formatCount(run.records_created)} new`);
  if (run.records_updated) parts.push(`${formatCount(run.records_updated)} updated`);
  if (run.records_failed) parts.push(`${formatCount(run.records_failed)} failed`);
  return parts.join(" · ");
}
