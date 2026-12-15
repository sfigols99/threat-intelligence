import Link from "next/link";

import { Notice } from "@/components/states/notice";
import type { SourceStatus } from "@/lib/api-types";
import { formatRelative } from "@/lib/format";

/**
 * Explicit warning when data that a page depends on is stale, has never been collected
 * or is failing. Nothing is shown while every relevant source is fresh.
 */
export function FreshnessNotice({
  sources,
  now,
  subject,
}: {
  sources: SourceStatus[];
  now: Date;
  subject: string;
}) {
  const enabled = sources.filter((source) => source.enabled);
  if (sources.length > 0 && enabled.length === 0) {
    return (
      <Notice tone="warning" title="No intelligence source is enabled">
        {subject} will stay empty until a source is enabled in the configuration.{" "}
        <Link href="/sources" className="text-primary underline-offset-4 hover:underline">
          See Intelligence Sources
        </Link>
      </Notice>
    );
  }
  const problems = enabled.flatMap((source) => {
    if (source.freshness === "unknown") {
      return [`${source.display_name} has not completed a synchronization yet`];
    }
    if (source.freshness === "stale") {
      const since = formatRelative(source.synced_through, now) ?? "an unknown time";
      return [`${source.display_name} is stale (data complete up to ${since})`];
    }
    if (source.status === "failed") {
      return [`the last ${source.display_name} synchronization failed`];
    }
    return [];
  });
  if (problems.length === 0) {
    return null;
  }
  return (
    <Notice tone="warning" title={`${subject} may be incomplete`}>
      <span className="first-letter:uppercase">{problems.join("; ")}.</span>{" "}
      <Link href="/sources" className="text-primary underline-offset-4 hover:underline">
        Check source status
      </Link>
    </Notice>
  );
}
