import type { Metadata } from "next";
import Link from "next/link";

import { PageHeader, Section } from "@/components/layout/page-header";
import { TimeValue } from "@/components/intel/time-value";
import { RunStatusBadge, runSummary } from "@/components/sources/run-status";
import { HealthIndicator, sourceHealth } from "@/components/sources/source-health";
import { ErrorState } from "@/components/states/error-state";
import { UnknownValue } from "@/components/states/unknown-value";
import { SystemStatusCard } from "@/components/system-status-card";
import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { SourceKind, SourceStatus } from "@/lib/api-types";
import { formatCount, formatDuration, formatInterval } from "@/lib/format";
import { getSources, getSystemStatus, requireSession } from "@/lib/server-api";

export const metadata: Metadata = { title: "Intelligence Sources" };

const KINDS: { kind: SourceKind; title: string; description: string }[] = [
  {
    kind: "vulnerabilities",
    title: "Vulnerability records",
    description: "Sources of the catalog's CVE records.",
  },
  {
    kind: "enrichment",
    title: "Exploitation enrichment",
    description: "Exploitation evidence and predictions added to catalog records.",
  },
  {
    kind: "feed",
    title: "Intelligence feeds",
    description: "Advisories, vendor announcements and news for the intelligence feed.",
  },
];

function SourceTable({ sources, now }: { sources: SourceStatus[]; now: Date }) {
  return (
    <div className="overflow-hidden rounded-lg border bg-card">
      <Table>
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead scope="col" className="w-full min-w-56">
              Source
            </TableHead>
            <TableHead scope="col">Health</TableHead>
            <TableHead scope="col" className="hidden md:table-cell">
              Last success
            </TableHead>
            <TableHead scope="col" className="hidden lg:table-cell">
              Last attempt
            </TableHead>
            <TableHead scope="col" className="hidden md:table-cell">
              Last run
            </TableHead>
            <TableHead scope="col" className="text-right">
              Records
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {sources.map((source) => (
            <TableRow key={source.source} className="relative" data-testid="source-row">
              <TableCell>
                <Link
                  href={`/sources/${source.source}`}
                  className="font-medium after:absolute after:inset-0 hover:underline"
                >
                  {source.display_name}
                </Link>
                <p className="text-xs text-muted-foreground">
                  {source.enabled
                    ? `Every ${formatInterval(source.sync_interval_seconds)} · stale after ${formatInterval(source.stale_after_seconds)}`
                    : `Disabled · enable with ${source.enable_variable}`}
                </p>
              </TableCell>
              <TableCell>
                <div className="grid gap-1">
                  <HealthIndicator health={sourceHealth(source)} />
                  {source.consecutive_failures > 0 ? (
                    <span className="text-xs text-destructive">
                      {formatCount(source.consecutive_failures)} consecutive{" "}
                      {source.consecutive_failures === 1 ? "failure" : "failures"}
                    </span>
                  ) : null}
                </div>
              </TableCell>
              <TableCell className="hidden text-sm md:table-cell">
                <TimeValue value={source.last_success_at} now={now} unknownReason="Never succeeded" />
              </TableCell>
              <TableCell className="hidden text-sm lg:table-cell">
                <TimeValue value={source.last_attempt_at} now={now} unknownReason="Never attempted" />
              </TableCell>
              <TableCell className="hidden md:table-cell">
                {source.last_run ? (
                  <div className="grid gap-1 text-xs">
                    <span className="flex items-center gap-2">
                      <RunStatusBadge status={source.status} />
                      <span className="whitespace-nowrap text-muted-foreground">
                        {source.last_run.finished_at === null
                          ? "in progress"
                          : (formatDuration(source.last_run.duration_ms) ?? "duration unknown")}
                      </span>
                    </span>
                    <span className="text-muted-foreground">{runSummary(source.last_run)}</span>
                    {source.last_run.error_code ? (
                      <code className="text-destructive">{source.last_run.error_code}</code>
                    ) : null}
                  </div>
                ) : (
                  <UnknownValue label="No run yet" />
                )}
              </TableCell>
              <TableCell className="text-right text-sm tabular-nums">
                {formatCount(source.record_count)}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

export default async function SourcesPage() {
  const [sources, status] = await Promise.all([
    getSources().then(requireSession),
    getSystemStatus().then(requireSession),
  ]);
  const now = new Date();
  return (
    <>
      <PageHeader
        title="Intelligence Sources"
        description="Synchronization status and data freshness of every configured source. Synchronizations run on a schedule in the background worker; operators can also start one from the command line."
      />
      {sources.kind !== "ok" ? (
        <ErrorState title="Source status could not be loaded" />
      ) : (
        KINDS.map(({ kind, title, description }) => {
          const items = sources.data.filter((source) => source.kind === kind);
          if (!items.length) return null;
          const enabled = items.filter((source) => source.enabled).length;
          return (
            <Section
              key={kind}
              title={title}
              id={kind}
              description={`${description} ${enabled} of ${items.length} enabled.`}
            >
              <SourceTable sources={items} now={now} />
            </Section>
          );
        })
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <SystemStatusCard status={status.kind === "ok" ? status.data : null} />
        <div className="grid content-start gap-2 rounded-lg border bg-card p-4 text-sm">
          <h2 className="font-semibold">Operating sources</h2>
          <p className="text-muted-foreground">
            Sources are enabled in the server configuration (<code>.env</code>), never from this
            page. A manual synchronization requires access to the server, which is the
            authorization boundary:
          </p>
          <pre className="overflow-x-auto rounded-md bg-muted px-3 py-2 font-mono text-xs">
            make ingest SOURCE=cisa_kev{"\n"}make ingest-status
          </pre>
          <p className="text-muted-foreground">
            Configuration, limits, source terms and failure recovery are described in{" "}
            <code>docs/INGESTION.md</code>.
          </p>
          <p className="flex flex-wrap gap-1 text-xs text-muted-foreground">
            Status legend:
            <Badge variant="success">Succeeded</Badge>
            <Badge variant="warning">Partially succeeded</Badge>
            <Badge variant="destructive">Failed</Badge>
          </p>
        </div>
      </div>
    </>
  );
}
