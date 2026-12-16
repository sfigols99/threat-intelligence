import Link from "next/link";

import type { ProductRef } from "@/lib/api-types";
import { buildQuery } from "@/lib/query";
import { cn } from "@/lib/utils";

/** CPE names use underscores and escapes; show them readably but keep the exact value for links. */
export function displayCpeName(value: string): string {
  return value.replace(/\\(.)/g, "$1").replace(/_/g, " ");
}

export function productHref(ref: Partial<ProductRef>): string {
  return `/vulnerabilities${buildQuery({ vendor: ref.vendor, product: ref.product })}`;
}

export function ProductChips({
  products,
  total,
  linked = false,
  className,
}: {
  products: ProductRef[];
  total: number;
  linked?: boolean;
  className?: string;
}) {
  if (products.length === 0) {
    return null;
  }
  const more = total - products.length;
  return (
    <ul className={cn("flex flex-wrap items-center gap-1", className)} aria-label="Affected products (NVD CPE)">
      {products.map((ref) => {
        const text = `${displayCpeName(ref.vendor)} · ${displayCpeName(ref.product)}`;
        const chip = "rounded border bg-muted/50 px-1.5 py-px text-[11px] text-muted-foreground";
        return (
          <li key={`${ref.vendor}:${ref.product}`}>
            {linked ? (
              <Link href={productHref(ref)} className={cn(chip, "relative z-10 hover:text-foreground")}>
                {text}
              </Link>
            ) : (
              <span className={chip}>{text}</span>
            )}
          </li>
        );
      })}
      {more > 0 ? <li className="text-[11px] text-muted-foreground">+{more} more</li> : null}
    </ul>
  );
}
