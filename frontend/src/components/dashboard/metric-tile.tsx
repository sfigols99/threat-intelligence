import { InfoIcon } from "lucide-react";
import Link from "next/link";

import { Badge } from "@/components/ui/badge";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import type { DashboardMetric } from "@/lib/api-types";
import { formatCount } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * A stat tile: label, value and the metric's definition on demand. An unavailable value
 * is shown as a dash with the reason, never as zero.
 */
export function MetricTile({
  metric,
  href,
  emphasis = false,
}: {
  metric: DashboardMetric;
  href?: string;
  emphasis?: boolean;
}) {
  const available = metric.value !== null && metric.status !== "unavailable";
  const value = available ? formatCount(metric.value ?? 0) : "—";
  return (
    <div
      data-testid={`metric-${metric.key}`}
      data-status={metric.status}
      className={cn(
        "relative grid min-h-24 content-between gap-2 rounded-lg border bg-card p-3",
        emphasis && available && (metric.value ?? 0) > 0 && "border-exploited/40",
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <p className="text-xs leading-tight font-medium text-muted-foreground">{metric.label}</p>
        <Popover>
          <PopoverTrigger
            className="relative z-10 -m-1 rounded p-1 text-muted-foreground hover:text-foreground"
            aria-label={`How "${metric.label}" is calculated`}
          >
            <InfoIcon aria-hidden="true" className="size-3.5" />
          </PopoverTrigger>
          <PopoverContent className="text-xs leading-relaxed">
            <p className="font-medium text-foreground">{metric.label}</p>
            <p className="mt-1 text-muted-foreground">{metric.definition}</p>
            {metric.reason ? <p className="mt-2 text-foreground">{metric.reason}</p> : null}
          </PopoverContent>
        </Popover>
      </div>
      <div className="flex items-end justify-between gap-2">
        {href && available ? (
          <Link
            href={href}
            className="text-2xl font-semibold tracking-tight after:absolute after:inset-0 hover:text-primary"
          >
            {value}
          </Link>
        ) : (
          <p className={cn("text-2xl font-semibold tracking-tight", !available && "text-muted-foreground")}>
            {value}
            {!available ? <span className="sr-only"> (unavailable: {metric.reason})</span> : null}
          </p>
        )}
        {metric.status === "partial" ? (
          <Badge variant="warning" title={metric.reason ?? undefined}>
            Partial
          </Badge>
        ) : null}
      </div>
      {!available && metric.reason ? (
        <p className="text-[11px] leading-snug text-muted-foreground">{metric.reason}</p>
      ) : null}
    </div>
  );
}
