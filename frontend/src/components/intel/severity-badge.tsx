import { SEVERITY_BORDER, SEVERITY_LABELS, SEVERITY_SWATCH } from "@/components/intel/severity";
import type { Severity, SeveritySummary } from "@/lib/api-types";
import { formatScore } from "@/lib/format";
import { cn } from "@/lib/utils";

export const UNKNOWN_SEVERITY_REASON = "No source has published a CVSS score";

/** Colored swatch plus a text label. The label is always present: color is never the only signal. */
export function SeveritySwatch({
  rating,
  className,
}: {
  rating: Severity | "unknown";
  className?: string;
}) {
  return (
    <span
      aria-hidden="true"
      className={cn("inline-block size-2.5 shrink-0 rounded-[3px]", SEVERITY_SWATCH[rating], className)}
    />
  );
}

/** Representative CVSS severity: rating, score and CVSS version, or an explicit unknown. */
export function SeverityBadge({
  severity,
  showVersion = false,
  className,
}: {
  severity: SeveritySummary | null;
  showVersion?: boolean;
  className?: string;
}) {
  if (!severity) {
    return (
      <span
        data-severity="unknown"
        title={UNKNOWN_SEVERITY_REASON}
        className={cn(
          "inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 text-xs whitespace-nowrap text-muted-foreground italic",
          SEVERITY_BORDER.unknown,
          className,
        )}
      >
        <SeveritySwatch rating="unknown" />
        Unknown
        <span className="sr-only"> severity ({UNKNOWN_SEVERITY_REASON})</span>
      </span>
    );
  }
  const label = SEVERITY_LABELS[severity.rating];
  return (
    <span
      data-severity={severity.rating}
      title={`${label} ${formatScore(severity.score)} · CVSS ${severity.cvss_version}${
        severity.assessor ? ` · ${severity.assessor}` : ""
      }`}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border bg-card px-1.5 py-0.5 text-xs font-medium whitespace-nowrap",
        SEVERITY_BORDER[severity.rating],
        className,
      )}
    >
      <SeveritySwatch rating={severity.rating} />
      {label}
      <span className="font-mono tabular-nums">{formatScore(severity.score)}</span>
      {showVersion ? (
        <span className="font-normal text-muted-foreground">v{severity.cvss_version}</span>
      ) : null}
    </span>
  );
}
