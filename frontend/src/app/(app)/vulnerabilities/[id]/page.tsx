import { ArrowLeftIcon } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";

import { Section } from "@/components/layout/page-header";
import { KevBadge } from "@/components/intel/exploitation";
import { ExternalLink } from "@/components/intel/external-link";
import { SeverityBadge } from "@/components/intel/severity-badge";
import { sourceLabel } from "@/components/intel/sources";
import { TimeValue } from "@/components/intel/time-value";
import { ErrorState } from "@/components/states/error-state";
import { Notice } from "@/components/states/notice";
import { UnknownValue } from "@/components/states/unknown-value";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { AffectedProducts } from "@/components/vulnerability/affected-products";
import { CvssAssessments } from "@/components/vulnerability/cvss-assessments";
import { exploitReferences, remediationReferences } from "@/components/vulnerability/cvss";
import {
  ExploitationEvidence,
  RemediationInformation,
} from "@/components/vulnerability/exploitation-evidence";
import { ReferenceList } from "@/components/vulnerability/reference-list";
import { WatchedBadge } from "@/components/catalog/vulnerability-table";
import { WatchlistMatches } from "@/components/watchlist/watchlist-matches";
import { FeedItemCard } from "@/components/feed/feed-item";
import type { VulnerabilityDetail, Weakness } from "@/lib/api-types";
import { getVulnerability, requireSession } from "@/lib/server-api";

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;

type Props = { params: Promise<{ id: string }> };

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { id } = await params;
  const decoded = decodeURIComponent(id);
  return { title: IDENTIFIER.test(decoded) ? decoded.toUpperCase() : "Vulnerability" };
}

export default async function VulnerabilityPage({ params }: Props) {
  const id = decodeURIComponent((await params).id);
  if (!IDENTIFIER.test(id)) {
    notFound();
  }
  const result = requireSession(await getVulnerability(id));
  if (result.kind === "not_found") {
    notFound();
  }
  if (result.kind !== "ok") {
    return (
      <>
        <BackLink />
        <ErrorState title="This vulnerability could not be loaded" />
      </>
    );
  }
  return <Detail item={result.data} now={new Date()} />;
}

function BackLink() {
  return (
    <Link
      href="/vulnerabilities"
      className="inline-flex w-fit items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
    >
      <ArrowLeftIcon aria-hidden="true" className="size-4" />
      Vulnerabilities
    </Link>
  );
}

function cweUrl(cweId: string): string | null {
  const match = /^CWE-(\d{1,6})$/.exec(cweId);
  return match ? `https://cwe.mitre.org/data/definitions/${match[1]}.html` : null;
}

const NVD_CWE_LABELS: Record<string, string> = {
  "NVD-CWE-noinfo": "Insufficient information (NVD)",
  "NVD-CWE-Other": "Other weakness not in the NVD CWE view",
};

function Weaknesses({ weaknesses }: { weaknesses: Weakness[] }) {
  if (weaknesses.length === 0) {
    return (
      <p className="text-sm">
        <UnknownValue label="No weakness classification published" />
      </p>
    );
  }
  const unique = [...new Map(weaknesses.map((w) => [w.cwe_id, w])).values()];
  return (
    <ul className="flex flex-wrap gap-2">
      {unique.map((weakness) => {
        const url = cweUrl(weakness.cwe_id);
        const assessors = weaknesses
          .filter((item) => item.cwe_id === weakness.cwe_id)
          .map((item) => item.assessor ?? sourceLabel(item.source));
        return (
          <li key={weakness.cwe_id} className="rounded-md border px-2 py-1 text-sm">
            {url ? (
              <ExternalLink href={url} className="font-mono">
                {weakness.cwe_id}
              </ExternalLink>
            ) : (
              <span className="font-mono">{weakness.cwe_id}</span>
            )}
            {NVD_CWE_LABELS[weakness.cwe_id] ? (
              <span className="ml-1 text-xs text-muted-foreground">
                {NVD_CWE_LABELS[weakness.cwe_id]}
              </span>
            ) : null}
            <span className="block text-[11px] text-muted-foreground">
              per {[...new Set(assessors)].join(", ")}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  );
}

function Detail({ item, now }: { item: VulnerabilityDetail; now: Date }) {
  const exploits = exploitReferences(item.references);
  const remediation = remediationReferences(item.references);
  const primaryRecord = item.source_records.find((record) => record.source_url);

  return (
    <>
      <BackLink />
      <header className="grid gap-2 border-b pb-4">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="font-mono text-xl font-semibold tracking-tight">{item.canonical_id}</h1>
          <SeverityBadge severity={item.severity} showVersion />
          {item.kev ? <KevBadge kev={item.kev} /> : null}
          {item.watchlist_match ? <WatchedBadge /> : null}
          {item.rejected ? <Badge variant="destructive">Rejected</Badge> : null}
        </div>
        {item.title ? <p className="text-base font-medium">{item.title}</p> : null}
        <p className="flex flex-wrap gap-x-4 gap-y-1 text-sm text-muted-foreground">
          <span>
            Published{" "}
            <TimeValue value={item.published_at} now={now} mode="datetime" unknownReason="Not published by any source" />
          </span>
          <span>
            Updated <TimeValue value={item.last_modified_at} now={now} mode="datetime" />
          </span>
          <span>Sources: {item.sources.map(sourceLabel).join(", ")}</span>
          {primaryRecord?.source_url ? (
            <ExternalLink href={primaryRecord.source_url}>
              View on {sourceLabel(primaryRecord.source)}
            </ExternalLink>
          ) : null}
        </p>
      </header>

      {!item.sources.includes("nvd") ? (
        <Notice title="No NVD record collected for this CVE">
          It is known here from {item.sources.map(sourceLabel).join(", ")} only. CVSS assessments
          and affected products come from NVD and stay unknown until its record is collected
          (for example, when NVD next modifies it, or after a longer NVD history is synchronized).
        </Notice>
      ) : null}

      {item.rejected ? (
        <ErrorState
          title="This identifier was rejected"
          description="The issuing source rejected this identifier (for example, a duplicate or a non-vulnerability). It is kept for provenance only."
        />
      ) : null}

      <div className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="grid min-w-0 content-start gap-8">
          <Section title="Description" id="description">
            {item.description ? (
              <p className="max-w-prose text-sm leading-relaxed whitespace-pre-line">
                {item.description}
              </p>
            ) : (
              <UnknownValue label="No description published" />
            )}
          </Section>

          <Section
            title="Severity assessments"
            id="severity"
            description="Official CVSS scores as published by each assessor."
          >
            <CvssAssessments metrics={item.cvss_metrics} severity={item.severity} />
          </Section>

          <Section
            title="Exploitation evidence"
            id="exploitation"
            description="Confirmed exploitation (CISA KEV), predicted likelihood (EPSS) and references a source tagged as exploits, each labelled with what it is."
          >
            <ExploitationEvidence
              kev={item.kev_entry}
              epss={item.epss_score}
              exploitReferences={exploits}
            />
          </Section>

          <Section
            title="Remediation"
            id="remediation"
            description="As stated by the sources. Always follow the vendor's own instructions."
          >
            <RemediationInformation kev={item.kev_entry} references={remediation} />
          </Section>

          <Section
            title="Watchlist matches"
            id="watchlist"
            description="Your followed technologies that this vulnerability concerns. A match does not confirm that your systems are exposed."
          >
            <WatchlistMatches matches={item.watchlist_matches} />
          </Section>

          <Section
            title="Related intelligence"
            id="intelligence"
            description="Feed items that mention this CVE identifier."
            actions={
              item.cve_id && item.related_intelligence.length ? (
                <Link
                  href={`/feed?cve=${item.cve_id}`}
                  className="text-xs text-primary underline-offset-4 hover:underline"
                >
                  All mentions
                </Link>
              ) : null
            }
          >
            {item.related_intelligence.length ? (
              <div className="divide-y rounded-lg border px-3">
                {item.related_intelligence.map((related) => (
                  <FeedItemCard key={related.id} item={related} now={now} compact />
                ))}
              </div>
            ) : (
              <p className="text-sm text-muted-foreground">
                No collected advisory or news item mentions this CVE.
              </p>
            )}
          </Section>

          <Section title="Weaknesses (CWE)" id="weaknesses">
            <Weaknesses weaknesses={item.weaknesses} />
          </Section>

          <Section
            title="Affected products and versions"
            id="products"
            description="Applicability (CPE) as stated by the source. A listed product does not confirm that a particular system is exposed."
          >
            <AffectedProducts
              products={item.affected_products}
              total={item.affected_products_total}
              truncated={item.affected_products_truncated}
            />
          </Section>

          <Section
            title="References"
            id="references"
            description="Links to original content. This application never fetches them."
          >
            <ReferenceList references={item.references} empty="No references published." />
          </Section>
        </div>

        <aside className="grid content-start gap-4" aria-label="Record facts and provenance">
          <Card>
            <CardHeader>
              <CardTitle>
                <h2>Record</h2>
              </CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="grid grid-cols-[7.5rem_1fr] gap-x-2 gap-y-1.5 text-sm">
                <Fact label="Identifier">
                  <span className="font-mono">{item.canonical_id}</span>
                </Fact>
                <Fact label="CVE">
                  {item.cve_id ? <span className="font-mono">{item.cve_id}</span> : <UnknownValue />}
                </Fact>
                <Fact label="First collected">
                  <TimeValue value={item.first_seen_at} now={now} mode="datetime" />
                </Fact>
                <Fact label="Last changed here">
                  <TimeValue value={item.updated_at} now={now} mode="datetime" />
                </Fact>
              </dl>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>
                <h2>Provenance</h2>
              </CardTitle>
            </CardHeader>
            <CardContent className="grid gap-4">
              {item.source_records.map((record) => (
                <div key={`${record.source}-${record.source_record_id}`} className="grid gap-2 text-sm">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium">{sourceLabel(record.source)}</span>
                    {record.status ? <Badge variant="outline">{record.status}</Badge> : null}
                  </div>
                  <dl className="grid grid-cols-[7.5rem_1fr] gap-x-2 gap-y-1 text-xs">
                    <Fact label="Record">
                      <span className="font-mono">{record.source_record_id}</span>
                    </Fact>
                    <Fact label="Assigner">{record.assigner ?? <UnknownValue />}</Fact>
                    <Fact label="Published">
                      <TimeValue value={record.published_at} now={now} mode="datetime" />
                    </Fact>
                    <Fact label="Modified">
                      <TimeValue value={record.last_modified_at} now={now} mode="datetime" />
                    </Fact>
                    <Fact label="Last fetched">
                      <TimeValue value={record.last_fetched_at} now={now} />
                    </Fact>
                  </dl>
                  {record.source_url ? (
                    <ExternalLink href={record.source_url} className="text-xs">
                      Original record
                    </ExternalLink>
                  ) : null}
                  {record.attribution ? (
                    <p className="text-[11px] text-muted-foreground">{record.attribution}</p>
                  ) : null}
                </div>
              ))}
            </CardContent>
          </Card>
        </aside>
      </div>
    </>
  );
}
