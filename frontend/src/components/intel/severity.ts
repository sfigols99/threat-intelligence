import type { Severity } from "@/lib/api-types";

export const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "none"];

export const SEVERITY_LABELS: Record<Severity | "unknown", string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  none: "None",
  unknown: "Unknown",
};

// Literal class names so Tailwind generates them.
export const SEVERITY_SWATCH: Record<Severity | "unknown", string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  none: "bg-severity-none",
  unknown: "bg-transparent border border-dashed border-muted-foreground/60",
};

export const SEVERITY_BORDER: Record<Severity | "unknown", string> = {
  critical: "border-severity-critical/50",
  high: "border-severity-high/50",
  medium: "border-severity-medium/50",
  low: "border-severity-low/50",
  none: "border-severity-none/50",
  unknown: "border-dashed border-muted-foreground/40",
};
