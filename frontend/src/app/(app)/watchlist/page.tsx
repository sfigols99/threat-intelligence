import { BinocularsIcon } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";

import { PageHeader, Section } from "@/components/layout/page-header";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { Notice } from "@/components/states/notice";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { AddTechnology } from "@/components/watchlist/add-technology";
import { WatchlistEntries } from "@/components/watchlist/entry-list";
import { formatCount } from "@/lib/format";
import { getWatchlist, requireSession } from "@/lib/server-api";

export const metadata: Metadata = { title: "Technology Watchlist" };

export default async function WatchlistPage() {
  const result = requireSession(await getWatchlist());
  const entries = result.kind === "ok" ? result.data.entries : [];
  const full = result.kind === "ok" && entries.length >= result.data.limit;
  const newMatches = entries.reduce((sum, entry) => sum + entry.new_last_7_days, 0);

  return (
    <>
      <PageHeader
        title="Technology Watchlist"
        description="Follow vendors, products, ecosystems and keywords. Matching vulnerabilities are flagged across the catalog, the overview and the intelligence feed. Only you can see your watchlist."
        actions={
          entries.length ? (
            <Button asChild size="sm" variant="outline">
              <Link href="/vulnerabilities?watchlist=true">View matching vulnerabilities</Link>
            </Button>
          ) : null
        }
      />
      <Notice title="What a match means">
        An identifier match means a source lists the technology as affected (CPE applicability).
        A keyword match means the text mentions it. Neither confirms that one of your systems is
        exposed: that depends on installed versions, which asset inventory will cover.
      </Notice>
      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <Section
          title="Followed technologies"
          id="entries"
          description={
            entries.length
              ? `${formatCount(entries.length)} followed · ${formatCount(newMatches)} new matches in the last 7 days`
              : undefined
          }
        >
          {result.kind !== "ok" ? (
            <ErrorState title="Your watchlist could not be loaded" />
          ) : entries.length === 0 ? (
            <EmptyState
              icon={BinocularsIcon}
              title="You are not following any technology yet"
              description="Search for a product, vendor or ecosystem from the catalog, or add a keyword, to see relevant vulnerabilities first."
            />
          ) : (
            <WatchlistEntries entries={entries} />
          )}
        </Section>
        <Section title="Follow a technology" id="add">
          <Card>
            <CardContent>
              {full ? (
                <p className="mb-3 text-sm text-muted-foreground">
                  Your watchlist is full ({formatCount(entries.length)} entries). Remove an entry to
                  add another.
                </p>
              ) : null}
              <AddTechnology disabled={full || result.kind !== "ok"} />
            </CardContent>
          </Card>
        </Section>
      </div>
    </>
  );
}
