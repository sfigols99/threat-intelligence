import Link from "next/link";

import { MatchTypeBadge } from "@/components/watchlist/entry-list";
import { targetLabel } from "@/components/watchlist/labels";
import type { WatchlistMatch } from "@/lib/api-types";

/** Why this vulnerability matches the user's watchlist. Never presented as confirmed exposure. */
export function WatchlistMatches({ matches }: { matches: WatchlistMatch[] }) {
  if (matches.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        None of your watchlist entries matches this vulnerability.{" "}
        <Link href="/watchlist" className="text-primary underline-offset-4 hover:underline">
          Manage your watchlist
        </Link>
      </p>
    );
  }
  return (
    <ul className="grid gap-2">
      {matches.map((match) => (
        <li
          key={match.entry_id}
          className="grid gap-1 rounded-lg border px-3 py-2 text-sm sm:grid-cols-[minmax(0,14rem)_auto_minmax(0,1fr)] sm:items-center sm:gap-3"
        >
          <span className="font-medium">{targetLabel(match)}</span>
          <MatchTypeBadge matchType={match.match_type} />
          <span className="min-w-0 text-xs text-muted-foreground">
            {match.match_type === "identifier" ? (
              <>
                Listed as vulnerable in{" "}
                <code className="font-mono break-all text-foreground">{match.evidence}</code>
              </>
            ) : (
              <>
                The text mentions “<span className="text-foreground">{match.evidence}</span>”;
                verify that it concerns the technology you follow.
              </>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}
