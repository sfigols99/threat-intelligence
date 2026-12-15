import { displayCpeName } from "@/components/intel/product-chips";
import type { WatchKind, WatchTarget } from "@/lib/api-types";
import { buildQuery } from "@/lib/query";

export const KIND_LABELS: Record<WatchKind, string> = {
  product: "Product",
  vendor: "Vendor",
  ecosystem: "Ecosystem",
  keyword: "Keyword",
};

export const KIND_HINTS: Record<WatchKind, string> = {
  product: "A CPE vendor and product, e.g. apache · http server.",
  vendor: "Every product of a CPE vendor, e.g. fortinet.",
  ecosystem: "Software a product runs in (CPE target software), e.g. node.js or wordpress.",
  keyword: "Free text matched in titles and descriptions. Matches are potential, not verified.",
};

/** Readable name of a watched technology. */
export function targetLabel(target: WatchTarget): string {
  switch (target.kind) {
    case "vendor":
      return displayCpeName(target.vendor ?? "");
    case "product":
      return `${displayCpeName(target.vendor ?? "")} · ${displayCpeName(target.product ?? "")}`;
    case "ecosystem":
      return displayCpeName(target.ecosystem ?? "");
    case "keyword":
      return `“${target.keyword ?? ""}”`;
  }
}

/** The catalog view that lists what this entry matches. */
export function targetCatalogHref(target: WatchTarget): string {
  switch (target.kind) {
    case "vendor":
      return `/vulnerabilities${buildQuery({ vendor: target.vendor })}`;
    case "product":
      return `/vulnerabilities${buildQuery({ vendor: target.vendor, product: target.product })}`;
    case "keyword":
      return `/vulnerabilities${buildQuery({ q: target.keyword })}`;
    case "ecosystem":
      return "/vulnerabilities?watchlist=true";
  }
}
