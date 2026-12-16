"use client";

import { Trash2Icon } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { KIND_LABELS, targetCatalogHref, targetLabel } from "@/components/watchlist/labels";
import { apiDelete, describeApiError } from "@/lib/api";
import type { WatchlistEntry } from "@/lib/api-types";
import { formatCount } from "@/lib/format";

export function MatchTypeBadge({ matchType }: { matchType: WatchlistEntry["match_type"] }) {
  return matchType === "identifier" ? (
    <Badge variant="outline" title="Exact CPE name in the source's applicability statement">
      Identifier (CPE)
    </Badge>
  ) : (
    <Badge variant="warning" title="Text found in a description: verify relevance">
      Potential (text)
    </Badge>
  );
}

export function WatchlistEntries({ entries }: { entries: WatchlistEntry[] }) {
  const router = useRouter();
  const [pendingId, setPendingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function remove(entry: WatchlistEntry) {
    setPendingId(entry.id);
    setError(null);
    try {
      await apiDelete(`/api/v1/watchlist/${encodeURIComponent(entry.id)}`);
      router.refresh();
    } catch (err) {
      setError(describeApiError(err));
    } finally {
      setPendingId(null);
    }
  }

  return (
    <div className="grid gap-2">
      {error ? (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      ) : null}
      <div className="overflow-hidden rounded-lg border bg-card">
        <Table>
          <caption className="sr-only">Followed technologies</caption>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead scope="col" className="w-full">
                Technology
              </TableHead>
              <TableHead scope="col" className="hidden sm:table-cell">
                Match
              </TableHead>
              <TableHead scope="col" className="text-right">
                Vulnerabilities
              </TableHead>
              <TableHead scope="col" className="text-right">
                New (7 d)
              </TableHead>
              <TableHead scope="col">
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {entries.map((entry) => (
              <TableRow key={entry.id} data-testid="watchlist-entry">
                <TableCell>
                  <span className="font-medium">{targetLabel(entry)}</span>
                  <span className="ml-2 text-xs text-muted-foreground">{KIND_LABELS[entry.kind]}</span>
                </TableCell>
                <TableCell className="hidden sm:table-cell">
                  <MatchTypeBadge matchType={entry.match_type} />
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  <Link href={targetCatalogHref(entry)} className="text-primary hover:underline">
                    {formatCount(entry.matching_vulnerabilities)}
                  </Link>
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {entry.new_last_7_days > 0 ? (
                    <span className="font-medium">{formatCount(entry.new_last_7_days)}</span>
                  ) : (
                    <span className="text-muted-foreground">0</span>
                  )}
                </TableCell>
                <TableCell>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    disabled={pendingId !== null}
                    onClick={() => remove(entry)}
                    aria-label={`Stop following ${targetLabel(entry)}`}
                    title="Stop following"
                  >
                    <Trash2Icon aria-hidden="true" className="size-4" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
