# ADR 0005 — Daily-use experience: enrichment, intelligence feed, watchlists and dashboard

- Status: Proposed (adds outbound sources, user-owned data and a UI design system; requires security review and owner approval)
- Date: 2026-12-15

## Context and constraints

Roadmap phase 4 ("daily radar MVP") turns the intelligence engine of ADR 0004 into a daily-use product: TI-004 (KEV and EPSS context), TI-005 (news and advisories), TI-006 (daily radar), TI-007 (filters and detail), TI-008 (followed technologies) and TI-010 (responsive, accessible, no fake data). The owner's Phase 3 assignment asks for an overview dashboard, a vulnerability catalog and detail pages, KEV and EPSS enrichment, an intelligence feed, a technology watchlist and a source monitoring view, reusing the existing ingestion infrastructure.

Constraints: reuse the engine's locking, run tracking, checkpoints, retries and scheduling; keep official scores unmodified and never combine scoring systems; keep unknown values unknown; store and display only what source terms permit; isolate user-owned data (ADR 0003); no outbound request derived from data or configuration-supplied URLs; verify source terms before enabling a source (MVP.md).

## Options considered

1. Enrichment sources: a separate scheduler and tables per source; or the existing engine with a per-source storage strategy.
2. KEV data model: KEV fields only in their own table; or a KEV table plus a projection of each entry as a `cisa_kev` vulnerability source record.
3. EPSS acquisition: the daily bulk CSV of all CVEs; or the FIRST API, queried for the catalog's CVEs.
4. Feeds: operator-supplied feed URLs; or a vetted feed catalog in code.
5. Watchlist matching: free text only; CPE identifiers only; or CPE identifiers plus keywords with the match type reported.
6. Charts: a chart library; or a few purpose-built, accessible components.

## Decision

Ingestion (extends ADR 0004):

- `SourcePage` and `SourceConnector` are generic over the record type. Each source definition names a **page store** (`ingestion/storage.py`) that writes a page inside the engine's transaction; the engine still commits records, run statistics and the next checkpoint together. Source definitions also declare a kind (vulnerabilities, enrichment, feed), a description, an enabling variable and a record counter, and connectors receive a `ConnectorContext` (settings and session factory).
- **Snapshot sources** ignore the time window and return pages of their complete current dataset; the window bookkeeping still provides checkpoints and the cursor that drives freshness and scheduling.
- **CISA KEV** (`cisa_kev`, CC0 1.0): the whole catalog from a fixed URL, by default CISA's official `cisagov/kev-data` mirror on GitHub (verified from the implementation environment), optionally the www.cisa.gov feed file (`TI_KEV_ENDPOINT`). Entries are validated independently; "Unknown" ransomware use stays unknown. Each entry is stored in `kev_entries` and projected as a `cisa_kev` source record (title, short description, CWE, note URLs), so KEV-listed CVEs are browsable before NVD has them; NVD stays the preferred source and KEV never provides a publication date or a severity. Entries missing from a complete snapshot (declared count equals entries received) are marked removed and their projection deleted, unless the snapshot lists fewer than 90 % of the stored entries.
- **FIRST EPSS** (`epss`): the FIRST EPSS API queried for the catalog's CVE identifiers in batches bounded by count (100) and query length, two seconds apart, one bulk upsert per page; an older score date never replaces a newer one. FIRST's documentation could not be reached from the implementation environment, so the source is **disabled by default** until the owner verifies its format, limits and terms.
- **Feeds**: a catalog of vetted RSS/Atom feeds in code (`ingestion/sources/feeds.py`), enabled by key in `TI_FEEDS` (unknown keys are rejected). Each feed has a fixed HTTPS URL and host allowlist, a category, publisher, terms, attribution and a **content policy**: `metadata` (title, link, date) or `excerpt` (plus a 320-character plain-text excerpt). Only the Node.js vulnerability feed is verified and enabled in `.env.example` (metadata only: "All rights reserved"); CISA and UK NCSC feeds are available but flagged for verification. The parser rejects any DTD (no entity expansion or external entities), reduces markup to plain text, keeps only http(s) links and bounds items and fields. Items are deduplicated across feeds by a hash of the normalized URL and keep the provenance of every report. CVE identifiers mentioned in titles and text link items to the catalog.

Watchlists (user-owned, ADR 0003):

- `watchlist_entries` with kinds `vendor`, `product` (CPE vendor + product), `ecosystem` (CPE target software, stored per applicability entry since migration 0005) and `keyword`; at most 100 per user; every query filters by owner; another user's identifier behaves as missing (404).
- Identifier matches compare normalized CPE names with applicability entries a source states as vulnerable, excluding platform entries and negated nodes. Keyword matches use full-text search and are reported as **potential**. Feed items are relevant by identifier when they mention a CVE whose applicability lists a followed technology, and by text when they mention a followed name or keyword. No match is presented as confirmed exposure; installed-version correlation is deferred to asset inventory (TI-011, TI-012).

Dashboard:

- `GET /api/v1/dashboard?range=24h|7d|30d|90d`. Every metric has a written definition. A metric whose source was never synchronized (or without a watchlist) is `null` with a reason, never 0. The **coverage start** is the first NVD window stored; ranges starting earlier are marked partial and trend buckets before it are `null`.

User interface:

- Dark theme by default, optional light theme; theme and sidebar state in first-party preference cookies so the server renders the right first paint. A collapsible sidebar and a mobile drawer list only implemented sections.
- Filter state lives in the URL (shareable, validated, defaults omitted); forms work without JavaScript.
- No chart library: a single-hue column chart with a keyboard-readable tooltip and a data table, and severity bars with text labels. The severity palette passes the dataviz palette validator in both themes; its remaining contrast warning is relieved by the label on every severity mark.
- External links accept only http(s), open without opener or referrer and are never fetched by the application. Source text is rendered as text, never as HTML.
- Manual synchronization stays an operator command; the UI is read-only for ingestion (no administrator role exists).

## Consequences and trade-offs

- One engine and one run history for every source, at the cost of a generic page type and a window concept that snapshot sources ignore.
- The KEV projection adds KEV-only rows (unknown severity and publication date) to the catalog; the detail page explains why NVD data is missing. Removals are conservative.
- EPSS by API scores only catalog CVEs and costs one request per 100 CVEs per day; CVEs added during a run are scored by the next run. A bulk download would be one request but needed an unverified host and decompression limits.
- A feed catalog in code means adding a feed is a code change with a terms review, by design. With only one verified feed enabled, the default feed is thin until the owner verifies and enables others.
- Text matching is approximate; labelling it as potential keeps it useful without overstating it.

## Security and operational implications

- New outbound hosts, each fixed in code: `raw.githubusercontent.com` (default) or `www.cisa.gov` for KEV, `api.first.org` for EPSS (disabled), and one host per enabled feed. Redirects are refused, responses bounded (KEV 32 MiB, EPSS 4 MiB, feeds 5 MiB), requests spaced and retried with backoff.
- XML is parsed without DTD processing; feed text is stored as plain text and excerpts only where permitted; links are validated twice (ingestion and rendering).
- Watchlist endpoints are owner-scoped with negative cross-user tests; unsafe methods pass the cross-origin check of ADR 0003.
- The end-to-end seed script refuses to run without `TI_E2E_SEED=1`, in production, or on a catalog containing records it did not create.

## Validation or follow-up

Backend: fixture-based tests for KEV and EPSS normalization, snapshots, removals and guards, bulk upserts and full engine runs; feed parsing including hostile documents; deduplication, filters and relevance; watchlist validation, isolation, matching and statistics; dashboard metrics, coverage and per-user parts; migration backfills equal to the store's computation. Opt-in live tests for KEV and verified feeds. Frontend: component tests for states, filters, charts and evidence; Playwright journeys on desktop and mobile against the Compose stack with synthetic data loaded through the real engine.

Follow-ups: owner verification of EPSS, CISA and NCSC feed URLs and terms before enabling them; an NVD backfill for KEV-listed CVEs older than the NVD history; saved filters and notifications (TI-015); retention for feed items and run rows; an administrator role if UI-triggered synchronization is wanted.

## Owner approval / reference

Phase 3 assignment ("Dashboard & Intelligence Experience") from the owner, 2026-12-15. Proposed in the dashboard PR; not accepted until the owner approves it after security review.
