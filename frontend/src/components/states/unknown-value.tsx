import { cn } from "@/lib/utils";

/**
 * Rendering for a value a source did not provide. Unknown is never shown as zero, "none"
 * or an empty cell, and the reason is available to assistive technology.
 */
export function UnknownValue({
  label = "Unknown",
  reason,
  className,
}: {
  label?: string;
  reason?: string;
  className?: string;
}) {
  return (
    <span
      data-unknown="true"
      title={reason}
      className={cn("text-muted-foreground italic", className)}
    >
      {label}
      {reason ? <span className="sr-only"> ({reason})</span> : null}
    </span>
  );
}
