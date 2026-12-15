import { XIcon } from "lucide-react";
import Link from "next/link";

import type { ActiveFilter } from "@/lib/catalog-params";

export function ActiveFilters({ filters, clearHref }: { filters: ActiveFilter[]; clearHref: string }) {
  if (filters.length === 0) {
    return null;
  }
  return (
    <div className="flex flex-wrap items-center gap-1.5" aria-label="Applied filters" role="group">
      {filters.map((filter) => (
        <Link
          key={filter.key}
          href={filter.href}
          className="inline-flex items-center gap-1 rounded-md border bg-secondary px-2 py-0.5 text-xs hover:bg-accent"
          aria-label={`Remove filter ${filter.label}`}
        >
          {filter.label}
          <XIcon aria-hidden="true" className="size-3" />
        </Link>
      ))}
      <Link href={clearHref} className="px-1 text-xs text-muted-foreground underline-offset-4 hover:underline">
        Clear all
      </Link>
    </div>
  );
}
