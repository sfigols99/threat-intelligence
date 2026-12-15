"use client";

import { useId, useState, type KeyboardEvent } from "react";

import { SEVERITY_LABELS, SEVERITY_SWATCH } from "@/components/intel/severity";
import type { TrendBucket } from "@/lib/api-types";
import { formatCount } from "@/lib/format";
import { cn } from "@/lib/utils";

const ORDER = ["critical", "high", "medium", "low", "none", "unknown"] as const;

/** Round an axis maximum up to 1, 2 or 5 times a power of ten (at least 1). */
export function niceMax(value: number): number {
  if (value <= 1) return 1;
  const power = 10 ** Math.floor(Math.log10(value));
  const step = [1, 2, 5, 10].find((m) => m * power >= value) ?? 10;
  return step * power;
}

export function bucketLabel(start: string, bucket: "hour" | "day", long = false): string {
  const date = new Date(start);
  if (bucket === "hour") {
    const time = `${String(date.getUTCHours()).padStart(2, "0")}:00`;
    return long ? `${date.toISOString().slice(0, 10)} ${time} UTC` : time;
  }
  const day = date.toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
  return long ? `${day}, ${date.getUTCFullYear()} (UTC)` : day;
}

/**
 * Publications per bucket as columns in one hue. Buckets before the collected history
 * have no column: their count is unknown, not zero. Arrow keys move through buckets.
 */
export function TrendChart({
  buckets,
  bucket,
}: {
  buckets: TrendBucket[];
  bucket: "hour" | "day";
}) {
  const [active, setActive] = useState<number | null>(null);
  const tooltipId = useId();
  const known = buckets.map((item) => item.total ?? 0);
  const max = niceMax(Math.max(0, ...known));
  const ticks = [0, max / 2, max];
  const unknownCount = buckets.filter((item) => item.total === null).length;
  const total = known.reduce((sum, value) => sum + value, 0);
  const current = active !== null ? buckets[active] : undefined;

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (!buckets.length) return;
    const last = buckets.length - 1;
    const next =
      event.key === "ArrowRight"
        ? Math.min(last, (active ?? -1) + 1)
        : event.key === "ArrowLeft"
          ? Math.max(0, (active ?? last + 1) - 1)
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? last
              : null;
    if (next !== null) {
      event.preventDefault();
      setActive(next);
    } else if (event.key === "Escape") {
      setActive(null);
    }
  }

  const labelEvery = Math.max(1, Math.ceil(buckets.length / 7));

  return (
    <div className="grid gap-2">
      <div className="grid grid-cols-[2.5rem_minmax(0,1fr)] gap-2">
        <div className="relative h-44 text-right text-[11px] text-muted-foreground tabular-nums">
          {ticks.map((tick) => (
            <span
              key={tick}
              className="absolute right-0 translate-y-1/2"
              style={{ bottom: `${(tick / max) * 100}%` }}
            >
              {formatCount(tick)}
            </span>
          ))}
        </div>
        <div
          role="group"
          tabIndex={0}
          aria-label={`Publications per ${bucket}: ${formatCount(total)} in total. Use the arrow keys to read each ${bucket}; a data table follows.`}
          aria-describedby={current ? tooltipId : undefined}
          onKeyDown={onKeyDown}
          onBlur={() => setActive(null)}
          onPointerLeave={() => setActive(null)}
          className="relative h-44 rounded-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          {ticks.map((tick) => (
            <div
              key={tick}
              aria-hidden="true"
              className="absolute inset-x-0 h-px bg-border"
              style={{ bottom: `${(tick / max) * 100}%` }}
            />
          ))}
          <div className="absolute inset-0 flex items-end gap-0.5">
            {buckets.map((item, index) => {
              const unknown = item.total === null;
              const height = unknown ? 100 : ((item.total ?? 0) / max) * 100;
              return (
                <div
                  key={item.start}
                  data-testid="trend-bucket"
                  data-unknown={unknown || undefined}
                  onPointerEnter={() => setActive(index)}
                  className={cn(
                    "relative flex h-full min-w-0 flex-1 items-end justify-center",
                    unknown && "bg-[repeating-linear-gradient(135deg,var(--muted)_0_4px,transparent_4px_8px)]",
                    active === index && !unknown && "bg-accent/40",
                  )}
                >
                  {!unknown && (item.total ?? 0) > 0 ? (
                    <div
                      aria-hidden="true"
                      className={cn(
                        "w-full max-w-6 rounded-t-[4px] bg-primary/75 transition-colors",
                        active === index && "bg-primary",
                      )}
                      style={{ height: `${height}%` }}
                    />
                  ) : null}
                </div>
              );
            })}
          </div>
          {current ? (
            <div
              id={tooltipId}
              role="status"
              className="pointer-events-none absolute top-0 z-10 w-48 rounded-md border bg-popover p-2 text-xs shadow-md"
              style={{
                left: `min(max(0px, calc(${((active ?? 0) + 0.5) * (100 / buckets.length)}% - 6rem)), calc(100% - 12rem))`,
              }}
            >
              <p className="text-muted-foreground">{bucketLabel(current.start, bucket, true)}</p>
              {current.total === null ? (
                <p className="mt-1 font-medium">No data: before the collected history</p>
              ) : (
                <>
                  <p className="mt-0.5 text-base font-semibold">
                    {formatCount(current.total)}{" "}
                    <span className="text-xs font-normal text-muted-foreground">published</span>
                  </p>
                  <ul className="mt-1 grid gap-0.5">
                    {ORDER.filter((key) => (current.by_severity[key] ?? 0) > 0).map((key) => (
                      <li key={key} className="flex items-center justify-between gap-2">
                        <span className="flex items-center gap-1.5 text-muted-foreground">
                          <span aria-hidden="true" className={cn("h-0.5 w-3 rounded", SEVERITY_SWATCH[key])} />
                          {SEVERITY_LABELS[key]}
                        </span>
                        <span className="font-medium tabular-nums">
                          {formatCount(current.by_severity[key] ?? 0)}
                        </span>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          ) : null}
        </div>
      </div>
      <div className="ml-12 flex justify-between gap-1 text-[11px] text-muted-foreground" aria-hidden="true">
        {buckets.map((item, index) =>
          index % labelEvery === 0 || index === buckets.length - 1 ? (
            <span key={item.start} className="whitespace-nowrap">
              {bucketLabel(item.start, bucket)}
            </span>
          ) : null,
        )}
      </div>
      {unknownCount > 0 ? (
        <p className="ml-12 flex items-center gap-1.5 text-xs text-muted-foreground">
          <span
            aria-hidden="true"
            className="inline-block size-3 rounded-sm bg-[repeating-linear-gradient(135deg,var(--muted-foreground)_0_2px,transparent_2px_4px)] opacity-60"
          />
          {unknownCount} {bucket === "day" ? "days" : "hours"} before the collected NVD history:
          counts unknown, not zero.
        </p>
      ) : null}
      <details className="ml-12 text-xs">
        <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
          Show data table
        </summary>
        <div className="mt-2 max-h-64 overflow-auto rounded-md border">
          <table className="w-full text-left tabular-nums">
            <caption className="sr-only">Publications per {bucket} by severity</caption>
            <thead className="sticky top-0 bg-card">
              <tr>
                <th scope="col" className="px-2 py-1 font-medium">
                  {bucket === "day" ? "Day (UTC)" : "Hour (UTC)"}
                </th>
                <th scope="col" className="px-2 py-1 text-right font-medium">
                  Total
                </th>
                {ORDER.map((key) => (
                  <th key={key} scope="col" className="px-2 py-1 text-right font-medium">
                    {SEVERITY_LABELS[key]}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {buckets.map((item) => (
                <tr key={item.start} className="border-t">
                  <th scope="row" className="px-2 py-1 font-normal">
                    {bucketLabel(item.start, bucket, true)}
                  </th>
                  <td className="px-2 py-1 text-right">
                    {item.total === null ? "Unknown" : formatCount(item.total)}
                  </td>
                  {ORDER.map((key) => (
                    <td key={key} className="px-2 py-1 text-right">
                      {item.total === null ? "—" : formatCount(item.by_severity[key] ?? 0)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
