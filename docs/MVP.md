# MVP requirements

Status: proposed. The first useful local release is a daily intelligence dashboard with a watchlist. Asset-specific vulnerability management follows in personal beta; active scanning and AI are not release blockers for the first usable version.

Priorities: P0 = first usable local release; P1 = personal beta; P2 = subsequent release.

## P0 — Foundation and intelligence

| ID | User story / requirement | Acceptance criteria |
| --- | --- | --- |
| TI-001 | As a user, I can start the app locally. | Documented Docker Compose setup; health checks; migrations; persistent database; example configuration contains no real credentials. |
| TI-002 | As a user, I can sign in and own a watchlist. | Authenticated user can create/edit/remove their watchlist; user-scoped API and tests prevent access by another user. |
| TI-003 | As a user, I can browse recent vulnerabilities. | Import CVE records from configured public sources; stable identifiers; source timestamps and references; pagination; search by CVE ID and text. |
| TI-004 | As a user, I can see exploitation context. | Enrich with KEV membership and EPSS when available, with source and date; missing values shown as unknown, not zero; official CVSS data preserved. |
| TI-005 | As a user, I can read relevant security news and advisories. | Configured feeds import source title, URL, publication time and permitted excerpt/metadata; duplicate records are consolidated without losing provenance. |
| TI-006 | As a user, I can see a daily radar. | Dashboard separates new vulnerabilities, exploitation signals, relevant news and watchlist matches; shows refresh time and data source status; empty and stale states are explicit. |
| TI-007 | As a user, I can filter and inspect a record. | Filters for source, date, severity, KEV and followed technology where data exists; shareable query state; detail shows original references and distinguishes missing data. |
| TI-008 | As a user, I can follow technologies. | Add/remove vendor/product or ecosystem/package identifiers; matching evidence is visible; ambiguous text matches labeled as potential, not verified exposure. |
| TI-009 | As an operator, I can trust the ingestion process. | Scheduled and manual runs, timeouts, retry/backoff, idempotent upserts, observable errors, independent source failures and last successful refresh. |
| TI-010 | As a user, I can access the product on a laptop or phone browser. | Responsive accessible interface, keyboard navigation, loading/error/empty states, no fake live data. |

Candidate initial sources: NVD/CVE records, CISA KEV, FIRST EPSS, selected vendor advisories and security RSS feeds. GitHub advisories and OSV may improve package-level coverage. Verify API access, rate limits, license and redistribution terms before enabling a connector; this is a source shortlist, not a claim that integrations exist.

## P1 — Personal vulnerability management

| ID | Requirement | Acceptance criteria |
| --- | --- | --- |
| TI-011 | Asset and component inventory | User can register owned assets and software identifiers/versions; all data is user-scoped; no scanning is triggered on creation. |
| TI-012 | Version-aware matching | Deterministic matching of supported identifiers and ecosystem version ranges; match evidence and confidence visible; unsupported versions remain unknown. |
| TI-013 | Remediation workflow | Findings can be open, acknowledged, in progress, mitigated, false positive or accepted risk; state changes retain actor/time/reason; re-evaluation can reopen with evidence. |
| TI-014 | Contextual priority | Explainable ordering based on available source severity, exploitation signals and asset exposure; never overwrite source scores; missing context does not imply low risk. |
| TI-015 | Alerts and reports | In-app alerts with deduplication and user preferences; daily/weekly view; delivery failures observable; external channels optional. |

## P2 — AI and authorized scanning

| ID | Requirement | Acceptance criteria |
| --- | --- | --- |
| TI-016 | Provider-neutral AI analyst | Configurable adapter with timeouts, cost limits and structured output; source-linked summaries; clear AI labels; core app works when disabled; external content cannot grant tool access. |
| TI-017 | Authorization and scan scheduling | Explicit target authorization, scope, expiry and quotas; only verified targets accepted; revocation blocks queued/running work; audit trail. |
| TI-018 | Low-impact assessment | Isolated bounded worker with approved non-destructive profiles and scope/egress enforcement; results include evidence and uncertainty; tests use owned lab fixtures; no exploitation. |

## Main user journey

1. Open the dashboard and check source freshness.
2. Review prioritized new CVEs, advisories and incidents.
3. Filter to watched technologies and open a detail page.
4. Follow a reference to the original source.
5. In personal beta, register software versions and triage potential findings.
6. In later releases, enable optional AI and verified active scans.

## First release definition of done

All P0 acceptance criteria demonstrable with fixture-based tests and a local smoke test; source attribution and refresh status visible; authentication and isolation checks pass; setup reproducible; README explains configuration and known limitations. No mandatory paid API key or AI dependency. No claim of production readiness. No active scanning enabled.

## Proposed navigation

Overview, Vulnerabilities, Intelligence Feed, Watchlist, Settings. Add Assets, Findings and Alerts when P1 ships; Scans only after the security gate. Details must link back to original evidence. UX design and visual identity will be specified separately.
