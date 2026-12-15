import Link from "next/link";

import { SEVERITY_LABELS, SEVERITY_SWATCH } from "@/components/intel/severity";
import { formatCount } from "@/lib/format";
import { buildQuery } from "@/lib/query";
import { cn } from "@/lib/utils";

const ORDER = ["critical", "high", "medium", "low", "none", "unknown"] as const;

/**
 * Publications in the range by representative severity, in severity order. Each row
 * carries its name, count and share as text: the bar is a visual aid, never the only signal.
 */
export function SeverityDistribution({
  counts,
  published,
}: {
  counts: Record<string, number>;
  /** Catalog filter for the same publication window (e.g. "7d"). */
  published?: string;
}) {
  const total = ORDER.reduce((sum, key) => sum + (counts[key] ?? 0), 0);
  const max = Math.max(1, ...ORDER.map((key) => counts[key] ?? 0));
  return (
    <div className="grid gap-2">
      <ul className="grid gap-2" aria-label="Publications by severity">
        {ORDER.map((key) => {
          const count = counts[key] ?? 0;
          const share = total ? Math.round((count / total) * 100) : 0;
          return (
            <li key={key} className="grid grid-cols-[5.5rem_minmax(0,1fr)_4.5rem] items-center gap-2 text-sm">
              <Link
                href={`/vulnerabilities${buildQuery({ severity: [key], published })}`}
                className="flex items-center gap-1.5 hover:underline"
              >
                <span aria-hidden="true" className={cn("size-2.5 rounded-[3px]", SEVERITY_SWATCH[key])} />
                {SEVERITY_LABELS[key]}
              </Link>
              <div aria-hidden="true" className="h-2 rounded-full bg-muted">
                {count > 0 ? (
                  <div
                    className={cn("h-2 rounded-full", key === "unknown" ? "bg-muted-foreground/40" : SEVERITY_SWATCH[key])}
                    style={{ width: `${Math.max(2, (count / max) * 100)}%` }}
                  />
                ) : null}
              </div>
              <span className="text-right tabular-nums">
                {formatCount(count)}
                <span className="ml-1 text-xs text-muted-foreground">{share}%</span>
              </span>
            </li>
          );
        })}
      </ul>
      <p className="text-xs text-muted-foreground">
        {formatCount(total)} published in the range. Unknown means no source has published a CVSS
        score yet; it is not low severity.
      </p>
    </div>
  );
}
