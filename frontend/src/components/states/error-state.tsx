import { AlertTriangleIcon } from "lucide-react";

import { cn } from "@/lib/utils";

type ErrorStateProps = {
  title?: string;
  description?: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
};

/** A section or page that could not load. Never shows server internals. */
export function ErrorState({
  title = "This section could not be loaded",
  description = "The API did not return data. Check that the backend services are running, then reload the page.",
  action,
  className,
}: ErrorStateProps) {
  return (
    <div
      role="alert"
      data-testid="error-state"
      className={cn(
        "flex items-start gap-3 rounded-lg border border-destructive/40 bg-destructive/5 px-4 py-3",
        className,
      )}
    >
      <AlertTriangleIcon aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="grid gap-1 text-sm">
        <p className="font-medium">{title}</p>
        <div className="text-muted-foreground">{description}</div>
        {action ? <div className="mt-1">{action}</div> : null}
      </div>
    </div>
  );
}
