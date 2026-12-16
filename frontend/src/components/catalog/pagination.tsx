import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import Link from "next/link";

import { formatCount } from "@/lib/format";
import { cn } from "@/lib/utils";

/** Page numbers to show: first, last and a window around the current page. */
export function pageWindow(current: number, last: number): (number | "gap")[] {
  const pages = new Set([1, last, current - 1, current, current + 1]);
  const sorted = [...pages].filter((p) => p >= 1 && p <= last).sort((a, b) => a - b);
  const result: (number | "gap")[] = [];
  for (const [index, page] of sorted.entries()) {
    const previous = sorted[index - 1];
    if (previous !== undefined && page - previous > 1) {
      result.push("gap");
    }
    result.push(page);
  }
  return result;
}

export function Pagination({
  page,
  pageSize,
  total,
  lastPage,
  href,
  label = "results",
}: {
  page: number;
  pageSize: number;
  total: number;
  lastPage: number;
  href: (page: number) => string;
  label?: string;
}) {
  const start = total === 0 ? 0 : (page - 1) * pageSize + 1;
  const end = Math.min(total, page * pageSize);
  const linkClass =
    "inline-flex h-8 min-w-8 items-center justify-center gap-1 rounded-md border px-2 text-sm hover:bg-accent";
  const disabledClass = "pointer-events-none opacity-40";
  return (
    <nav aria-label="Pagination" className="flex flex-wrap items-center justify-between gap-3">
      <p className="text-sm text-muted-foreground tabular-nums">
        {total === 0
          ? `No ${label}`
          : `${formatCount(start)}–${formatCount(end)} of ${formatCount(total)} ${label}`}
      </p>
      {lastPage > 1 ? (
        <ul className="flex items-center gap-1">
          <li>
            <Link
              href={href(page - 1)}
              aria-label="Previous page"
              aria-disabled={page <= 1}
              tabIndex={page <= 1 ? -1 : undefined}
              className={cn(linkClass, page <= 1 && disabledClass)}
            >
              <ChevronLeftIcon aria-hidden="true" className="size-4" />
            </Link>
          </li>
          {pageWindow(page, lastPage).map((item, index) =>
            item === "gap" ? (
              <li key={`gap-${index}`} aria-hidden="true" className="px-1 text-muted-foreground">
                …
              </li>
            ) : (
              <li key={item}>
                <Link
                  href={href(item)}
                  aria-label={`Page ${item}`}
                  aria-current={item === page ? "page" : undefined}
                  className={cn(
                    linkClass,
                    "tabular-nums",
                    item === page && "border-primary/60 bg-primary/10 font-medium",
                  )}
                >
                  {item}
                </Link>
              </li>
            ),
          )}
          <li>
            <Link
              href={href(page + 1)}
              aria-label="Next page"
              aria-disabled={page >= lastPage}
              tabIndex={page >= lastPage ? -1 : undefined}
              className={cn(linkClass, page >= lastPage && disabledClass)}
            >
              <ChevronRightIcon aria-hidden="true" className="size-4" />
            </Link>
          </li>
        </ul>
      ) : null}
    </nav>
  );
}
