import Link from "next/link";

import type { DashboardRange } from "@/lib/api-types";
import { cn } from "@/lib/utils";

export const RANGES: Record<DashboardRange, string> = {
  "24h": "24 hours",
  "7d": "7 days",
  "30d": "30 days",
  "90d": "90 days",
};

export function parseRange(value: string | string[] | undefined): DashboardRange {
  const text = Array.isArray(value) ? value[0] : value;
  return text && text in RANGES ? (text as DashboardRange) : "7d";
}

/** The time range scoping every metric and chart below it. */
export function RangeSelector({ current }: { current: DashboardRange }) {
  return (
    <nav aria-label="Time range" className="inline-flex rounded-md border bg-card p-0.5">
      {Object.entries(RANGES).map(([key, label]) => (
        <Link
          key={key}
          href={key === "7d" ? "/" : `/?range=${key}`}
          aria-current={key === current ? "page" : undefined}
          aria-label={`Last ${label}`}
          className={cn(
            "rounded px-2.5 py-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground",
            key === current && "bg-primary/15 text-foreground",
          )}
        >
          {label}
        </Link>
      ))}
    </nav>
  );
}
