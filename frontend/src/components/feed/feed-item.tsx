import { BinocularsIcon } from "lucide-react";
import Link from "next/link";

import { ExternalLink, hostOf } from "@/components/intel/external-link";
import { TimeValue } from "@/components/intel/time-value";
import { Badge } from "@/components/ui/badge";
import type { FeedCategory, FeedItem } from "@/lib/api-types";
import { FEED_CATEGORIES } from "@/lib/feed-params";
import { cn } from "@/lib/utils";

const CATEGORY_TONE: Record<FeedCategory, string> = {
  advisory: "border-severity-high/50",
  vendor: "border-primary/50",
  threat: "border-severity-critical/50",
  incident: "border-severity-critical/50",
  news: "border-border",
};

export function CategoryBadge({ category }: { category: FeedCategory }) {
  return (
    <Badge variant="outline" className={cn("font-normal", CATEGORY_TONE[category])}>
      {FEED_CATEGORIES[category]}
    </Badge>
  );
}

export function RelevanceBadge({ relevance }: { relevance: FeedItem["watchlist_relevance"] }) {
  if (!relevance) {
    return null;
  }
  return relevance === "identifier" ? (
    <Badge title="Mentions a CVE that lists a technology you follow">
      <BinocularsIcon aria-hidden="true" />
      Watchlist: CVE match
    </Badge>
  ) : (
    <Badge variant="warning" title="Mentions a technology or keyword you follow; verify relevance">
      <BinocularsIcon aria-hidden="true" />
      Watchlist: mention
    </Badge>
  );
}

/**
 * One story. Titles and excerpts are plain text from the source (React escapes them);
 * the title links to the original, which this application never fetches.
 */
export function FeedItemCard({
  item,
  now,
  compact = false,
  showAttribution = false,
}: {
  item: FeedItem;
  now: Date;
  compact?: boolean;
  /** Lists show attribution once per source instead (see FeedAttributions). */
  showAttribution?: boolean;
}) {
  return (
    <article
      data-testid="feed-item"
      className={cn("grid gap-1", compact ? "py-2.5" : "rounded-lg border bg-card px-3 py-2.5")}
    >
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
        <CategoryBadge category={item.category} />
        <span className="font-medium text-foreground/80">{item.source_name}</span>
        <span aria-hidden="true">·</span>
        {item.published_at ? (
          <TimeValue value={item.published_at} now={now} />
        ) : (
          <span title="The feed gave no publication date">
            first seen <TimeValue value={item.first_seen_at} now={now} />
          </span>
        )}
        <RelevanceBadge relevance={item.watchlist_relevance} />
      </div>
      <h3 className={cn("font-medium", compact ? "text-sm" : "text-[15px]")}>
        <ExternalLink href={item.url} className="text-foreground hover:text-primary" showIcon>
          {item.title}
        </ExternalLink>
      </h3>
      {item.summary && !compact ? (
        <p className="line-clamp-3 text-sm text-muted-foreground">{item.summary}</p>
      ) : null}
      {item.cve_ids.length ? (
        <ul className="flex flex-wrap gap-1" aria-label="CVE identifiers mentioned">
          {item.cve_ids.slice(0, compact ? 4 : 12).map((cve) => (
            <li key={cve}>
              <Link
                href={`/vulnerabilities/${cve}`}
                className="rounded border px-1.5 py-px font-mono text-[11px] hover:bg-accent"
              >
                {cve}
              </Link>
            </li>
          ))}
          {item.cve_ids.length > (compact ? 4 : 12) ? (
            <li className="text-[11px] text-muted-foreground">
              +{item.cve_ids.length - (compact ? 4 : 12)} more
            </li>
          ) : null}
        </ul>
      ) : null}
      {item.also_reported_by.length && !compact ? (
        <p className="text-xs text-muted-foreground">
          Also reported by{" "}
          {item.also_reported_by.map((report, index) => (
            <span key={`${report.source}-${report.url}`}>
              {index > 0 ? ", " : ""}
              <ExternalLink href={report.url} showIcon={false} className="text-muted-foreground">
                {report.source_name}
              </ExternalLink>
            </span>
          ))}
        </p>
      ) : null}
      {showAttribution ? (
        <p className="text-[11px] text-muted-foreground/80">
          {item.attribution ?? hostOf(item.url)}
          {item.summary ? "" : " · Title and link only, as the source's terms allow."}
        </p>
      ) : null}
    </article>
  );
}

/** Attribution of every source shown in a list, once each. */
export function FeedAttributions({ items }: { items: FeedItem[] }) {
  const sources = new Map<string, { name: string; attribution: string | null; excerpts: boolean }>();
  for (const item of items) {
    const known = sources.get(item.source);
    sources.set(item.source, {
      name: item.source_name,
      attribution: item.attribution,
      excerpts: (known?.excerpts ?? false) || item.summary !== null,
    });
    for (const report of item.also_reported_by) {
      if (!sources.has(report.source)) {
        sources.set(report.source, {
          name: report.source_name,
          attribution: report.attribution,
          excerpts: false,
        });
      }
    }
  }
  if (sources.size === 0) {
    return null;
  }
  return (
    <footer className="grid gap-1 border-t pt-3 text-xs text-muted-foreground">
      <p className="font-medium text-foreground/80">Sources and attribution</p>
      <ul className="grid gap-0.5">
        {[...sources.entries()].map(([key, source]) => (
          <li key={key}>
            <span className="text-foreground/80">{source.name}:</span>{" "}
            {source.attribution ?? "Attribution not provided."}
            {source.excerpts ? "" : " Titles and links only, as the source's terms allow."}
          </li>
        ))}
      </ul>
    </footer>
  );
}
