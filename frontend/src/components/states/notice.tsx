import { AlertTriangleIcon, InfoIcon } from "lucide-react";

import { cn } from "@/lib/utils";

type NoticeProps = {
  tone?: "info" | "warning";
  title?: string;
  children: React.ReactNode;
  className?: string;
};

/** Inline notice for stale data, partial coverage and similar caveats. */
export function Notice({ tone = "info", title, children, className }: NoticeProps) {
  const Icon = tone === "warning" ? AlertTriangleIcon : InfoIcon;
  return (
    <div
      role={tone === "warning" ? "status" : undefined}
      data-tone={tone}
      className={cn(
        "flex items-start gap-2.5 rounded-lg border px-3 py-2 text-sm",
        tone === "warning" ? "border-warning/50 bg-warning/10" : "border-primary/30 bg-primary/5",
        className,
      )}
    >
      <Icon
        aria-hidden="true"
        className={cn("mt-0.5 size-4 shrink-0", tone === "warning" ? "text-warning" : "text-primary")}
      />
      <div className="grid gap-0.5">
        {title ? <p className="font-medium">{title}</p> : null}
        <div className="text-muted-foreground">{children}</div>
      </div>
    </div>
  );
}
