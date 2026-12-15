import { ArrowLeftIcon } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";

import { PageHeader, Section } from "@/components/layout/page-header";
import { ExternalLink } from "@/components/intel/external-link";
import { TimeValue } from "@/components/intel/time-value";
import { RunStatusBadge, triggerLabel } from "@/components/sources/run-status";
import { HealthIndicator, sourceHealth } from "@/components/sources/source-health";
import { EmptyState } from "@/components/states/empty-state";
import { ErrorState } from "@/components/states/error-state";
import { Notice } from "@/components/states/notice";
import { UnknownValue } from "@/components/states/unknown-value";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { SourceDetail } from "@/lib/api-types";
import { formatCount, formatDateTime, formatDuration, formatInterval } from "@/lib/format";
import { getSource, requireSession } from "@/lib/server-api";

const NAME = /^[a-z][a-z0-9_-]{0,31}$/;

type Props = { params: Promise<{ source: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { source } = await params;
  return { title: NAME.test(source) ? `Source ${source}` : "Source" };
}

export default async function SourcePage({ params }: Props) {
  const { source } = await params;
  if (!NAME.test(source)) notFound();
  const result = requireSession(await getSource(source));
  if (result.kind === "not_found") notFound();
  return (
    <>
      <Link
        href="/sources"
        className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeftIcon aria-hidden="true" className="size-4" />
        Intelligence Sources
      </Link>
      {result.kind === "ok" ? (
        <Detail source={result.data} now={new Date()} />
      ) : (
        <ErrorState title="This source could not be loaded" />
      )}
    </>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-0.5">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="text-sm">{children}</dd>
    </div>
  );
}

function Detail({ source, now }: { source: SourceDetail; now: Date }) {
  const withFailures = source.recent_runs.find((run) => run.failure_samples.length > 0);
  return (
    <>
      <PageHeader
        title={source.display_name}
        description={source.description}
        actions={<HealthIndicator health={sourceHealth(source)} />}
      />
      {!source.enabled ? (
        <Notice tone="warning" title="This source is disabled">
          It makes no requests. Enable it with <code>{source.enable_variable}</code> in the server
          configuration, after checking its terms, and restart the worker and scheduler.
        </Notice>
      ) : null}
      {source.enabled && source.freshness === "stale" ? (
        <Notice tone="warning" title="Data is stale">
          No synchronization has completed for more than {formatInterval(source.stale_after_seconds)}.
          Previously collected data remains available.
        </Notice>
      ) : null}
      <Card>
        <CardContent>
          <dl className="grid grid-cols-2 gap-4 md:grid-cols-4">
            <Fact label="Latest run">
              <RunStatusBadge status={source.status} />
            </Fact>
            <Fact label="Data complete up to">
              <TimeValue value={source.synced_through} now={now} mode="datetime" unknownReason="Never synchronized" />
            </Fact>
            <Fact label="Last success">
              <TimeValue value={source.last_success_at} now={now} />
            </Fact>
            <Fact label="Last failure">
              {source.last_failure_at ? (
                <TimeValue value={source.last_failure_at} now={now} />
              ) : (
                <span className="text-muted-foreground">None</span>
              )}
            </Fact>
            <Fact label="Schedule">
              {source.enabled ? `Every ${formatInterval(source.sync_interval_seconds)}` : "Disabled"}
            </Fact>
            <Fact label="Stale after">{formatInterval(source.stale_after_seconds)}</Fact>
            <Fact label="Consecutive failures">{formatCount(source.consecutive_failures)}</Fact>
            <Fact label="Records stored">{formatCount(source.record_count)}</Fact>
          </dl>
        </CardContent>
      </Card>

      <Section title="Recent runs" id="runs" description="The 20 most recent synchronizations, newest first.">
        {source.recent_runs.length === 0 ? (
          <EmptyState compact title="No synchronization has run yet" />
        ) : (
          <div className="overflow-hidden rounded-lg border bg-card">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead scope="col">Started</TableHead>
                  <TableHead scope="col">Status</TableHead>
                  <TableHead scope="col" className="hidden sm:table-cell">
                    Trigger
                  </TableHead>
                  <TableHead scope="col" className="text-right">
                    Duration
                  </TableHead>
                  <TableHead scope="col" className="text-right">
                    Processed
                  </TableHead>
                  <TableHead scope="col" className="hidden text-right md:table-cell">
                    New
                  </TableHead>
                  <TableHead scope="col" className="hidden text-right md:table-cell">
                    Updated
                  </TableHead>
                  <TableHead scope="col" className="text-right">
                    Failed
                  </TableHead>
                  <TableHead scope="col" className="hidden lg:table-cell">
                    Error
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {source.recent_runs.map((run) => (
                  <TableRow key={run.id} data-testid="run-row">
                    <TableCell className="text-sm whitespace-nowrap">
                      <span title={formatDateTime(run.started_at) ?? undefined}>
                        <TimeValue value={run.started_at} now={now} />
                      </span>
                    </TableCell>
                    <TableCell>
                      <RunStatusBadge status={run.status} />
                      {run.more_work_remaining ? (
                        <span className="ml-1 text-xs text-muted-foreground">continues</span>
                      ) : null}
                    </TableCell>
                    <TableCell className="hidden text-sm sm:table-cell">{triggerLabel(run.trigger)}</TableCell>
                    <TableCell className="text-right text-sm tabular-nums">
                      {formatDuration(run.duration_ms) ?? (
                        <UnknownValue
                          label="—"
                          reason={run.finished_at === null ? "Still running" : "Not recorded"}
                        />
                      )}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{formatCount(run.records_processed)}</TableCell>
                    <TableCell className="hidden text-right tabular-nums md:table-cell">
                      {formatCount(run.records_created)}
                    </TableCell>
                    <TableCell className="hidden text-right tabular-nums md:table-cell">
                      {formatCount(run.records_updated)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {run.records_failed ? (
                        <span className="text-destructive">{formatCount(run.records_failed)}</span>
                      ) : (
                        "0"
                      )}
                    </TableCell>
                    <TableCell className="hidden max-w-80 text-xs lg:table-cell">
                      {run.error_code ? (
                        <>
                          <code className="text-destructive">{run.error_code}</code>
                          {run.error_message ? (
                            <p className="text-muted-foreground">{run.error_message}</p>
                          ) : null}
                        </>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </Section>

      {withFailures ? (
        <Section
          title="Skipped records"
          id="failures"
          description={`Records the run of ${formatDateTime(withFailures.started_at)} could not normalize or store (identifier and reason only).`}
        >
          <ul className="grid gap-1 rounded-lg border bg-card p-3 text-sm">
            {withFailures.failure_samples.map((sample, index) => (
              <li key={`${sample.record_id}-${index}`} className="flex flex-wrap gap-2">
                <code className="font-mono">{sample.record_id}</code>
                <span className="text-muted-foreground">{sample.reason}</span>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      <Section title="Terms and attribution" id="terms">
        <div className="grid gap-1 text-sm">
          <p>{source.attribution}</p>
          <ExternalLink href={source.terms_url}>Terms of use</ExternalLink>
        </div>
      </Section>
    </>
  );
}
