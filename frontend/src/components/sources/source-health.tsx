import Link from "next/link";

import { sourceLabel } from "@/components/intel/sources";
import type { SourceStatus } from "@/lib/api-types";
import { formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";

export type Health = "fresh" | "stale" | "failing" | "unknown" | "disabled";

/** One health state per source, from freshness and the last run outcome. */
export function sourceHealth(source: SourceStatus): Health {
  if (!source.enabled) return "disabled";
  if (source.status === "failed" || source.status === "interrupted") return "failing";
  if (source.freshness === "fresh") return "fresh";
  if (source.freshness === "stale") return "stale";
  return "unknown";
}

export const HEALTH_LABELS: Record<Health, string> = {
  fresh: "Up to date",
  stale: "Stale",
  failing: "Last run did not finish",
  unknown: "Not synchronized yet",
  disabled: "Disabled",
};

const HEALTH_DOT: Record<Health, string> = {
  fresh: "bg-success",
  stale: "bg-warning",
  failing: "bg-destructive",
  unknown: "border border-muted-foreground bg-transparent",
  disabled: "bg-muted-foreground/40",
};

export function HealthIndicator({ health }: { health: Health }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs whitespace-nowrap">
      <span aria-hidden="true" className={cn("size-2 rounded-full", HEALTH_DOT[health])} />
      {HEALTH_LABELS[health]}
    </span>
  );
}

/** Compact health of enabled sources (and disabled ones that still hold data). */
export function SourceHealthList({ sources, now }: { sources: SourceStatus[]; now: Date }) {
  const shown = sources.filter((source) => source.enabled || source.record_count > 0);
  if (shown.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        No intelligence source is enabled. Enable sources in the configuration to collect data.
      </p>
    );
  }
  return (
    <ul className="divide-y">
      {shown.map((source) => (
        <li key={source.source} className="flex items-center justify-between gap-3 py-2 text-sm">
          <Link
            href={`/sources/${source.source}`}
            className="min-w-0 truncate hover:underline"
            title={source.display_name}
          >
            {sourceLabel(source.source)}
          </Link>
          <span className="flex items-center gap-3">
            <span className="hidden text-xs text-muted-foreground sm:inline">
              {source.last_success_at
                ? `synced ${formatRelative(source.last_success_at, now)}`
                : "never synced"}
            </span>
            <HealthIndicator health={sourceHealth(source)} />
          </span>
        </li>
      ))}
    </ul>
  );
}
