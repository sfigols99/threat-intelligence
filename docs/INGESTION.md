# Intelligence ingestion

How Threat Intelligence collects vulnerability data, exploitation context and security news, and how to configure and operate it. Design decisions are in [ADR 0004](adr/0004-intelligence-ingestion-engine.md) (engine and NVD) and [ADR 0005](adr/0005-dashboard-enrichment-feed-and-watchlist.md) (enrichment, feeds, watchlists and dashboard).

## Sources

| Source | Kind | Data | Credentials | Default in `.env.example` |
| --- | --- | --- | --- | --- |
| `nvd` | Vulnerability records | NIST National Vulnerability Database, CVE API 2.0: CVE records with descriptions, CVSS v2/v3.0/v3.1/v4.0 metrics, CWE, CPE applicability and references | Optional API key | Enabled |
| `cisa_kev` | Enrichment | CISA Known Exploited Vulnerabilities catalog: confirmed exploitation, required action, due date, ransomware use | None | Enabled |
| `epss` | Enrichment | FIRST Exploit Prediction Scoring System: probability and percentile for catalog CVEs | None | **Disabled** (terms to verify) |
| Feeds (see below) | Intelligence feed | Advisories, vendor announcements, threat reports and news | None | `nodejs_security` only |

OSV and GitHub Security Advisories (package-level data) remain candidates for later connectors.

This product uses data from the NVD API but is not endorsed or certified by the NVD. NVD's terms of use are at https://nvd.nist.gov/developers/terms-of-use. Keep this notice wherever NVD data is displayed. The API repeats it in every source record and in the source status (`attribution`).

## Exploitation enrichment

### CISA KEV (`cisa_kev`)

- **Data:** the whole catalog, read as one JSON document per run (a snapshot source). Fields follow the published schema at https://github.com/cisagov/kev-data (`known_exploited_vulnerabilities_schema.json`): `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`, `notes`, `cwes`.
- **Endpoint** (`TI_KEV_ENDPOINT`): `github` (default) reads CISA's official mirror `https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json`, which CISA updates shortly after the canonical catalog. `cisa` reads `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`; that URL could not be reached from the implementation environment, so verify it before switching.
- **License:** CC0 1.0 (https://github.com/cisagov/kev-data/blob/develop/LICENSE). Use does not imply CISA or DHS endorsement, and the CISA logo and DHS seal are not used.
- **Storage:** `kev_entries` (one row per CVE, with the original entry). Each entry is also projected as a `cisa_kev` vulnerability source record, so KEV-listed CVEs appear in the catalog before NVD has them, with KEV's title and description and an unknown severity and publication date. NVD stays the preferred source.
- **Removals:** an entry missing from a complete snapshot (the declared `count` equals the entries received) gets `removed_at` and its catalog projection is deleted; the entry itself is kept for provenance. Removals are skipped when a snapshot lists fewer than 90 % of the stored entries, and entries that failed validation are never treated as removed.
- **Schedule:** every 6 hours by default (`TI_KEV_SYNC_INTERVAL_MINUTES`, 60 minimum); stale after two intervals. CISA updates the catalog on weekdays during US business hours.

### FIRST EPSS (`epss`)

- **Data:** for each CVE identifier in the catalog (non-rejected, in identifier order), the EPSS probability of exploitation in the next 30 days, its percentile and the score date. A prediction, never evidence and never combined with CVSS.
- **Requests:** `GET https://api.first.org/data/v1/epss?cve=CVE-1,CVE-2,...` with at most 100 identifiers and 1,800 characters per request, two seconds apart, with retries. Responses are validated (`status`, `data[].cve`, `epss`, `percentile`, `date`); scores for CVEs that were not requested are rejected.
- **Storage:** `epss_scores` (one row per CVE), one bulk upsert per page; an older score date never replaces a newer one. A CVE without a score stays unknown.
- **Status:** **disabled by default.** FIRST's documentation (https://www.first.org/epss/) could not be reached from the implementation environment. Before setting `TI_EPSS_ENABLED=true`, verify the API format, rate limits and usage terms (including any citation requirement), and adjust the connector if they differ.
- **Cost:** about one request per 100 catalog CVEs per run (daily by default, `TI_EPSS_SYNC_INTERVAL_MINUTES`, 360 minimum). CVEs added to the catalog during a run are scored by the next run.

## Intelligence feeds

Feeds are defined in code (`backend/src/threat_intelligence/ingestion/sources/feeds.py`) with a fixed HTTPS URL, a host allowlist, a category and the terms that decide what may be stored. Enable them by key in `TI_FEEDS` (comma-separated); unknown keys are rejected at start-up, so no URL ever comes from configuration or data.

| Key | Publisher | Category | Stored | Verification |
| --- | --- | --- | --- | --- |
| `nodejs_security` | Node.js (OpenJS Foundation) | Vendor announcements | Title, link, date | URL and RSS 2.0 format verified 2026-12-15; site states "All rights reserved", so no text is stored |
| `cisa_advisories` | CISA | Advisories | Plus a short excerpt | Public domain (US federal work, 17 U.S.C. 105); URL not verified |
| `cisa_ics_advisories` | CISA | Advisories | Plus a short excerpt | As above |
| `cisa_news` | CISA | News | Plus a short excerpt | As above |
| `ncsc_uk_reports` | UK NCSC | Threats | Title, link, date | URL and licence (expected Open Government Licence) not verified |

Verify a feed's URL and terms before enabling it. To add a feed, add a `FeedDefinition` with its content policy after reviewing its terms; commercial news sites are not included because their reuse terms were not reviewed.

Processing:

- Documents are parsed with expat; any DTD is rejected (no entity expansion or external entities). RSS 2.0, RSS 1.0 (RDF) and Atom are supported; at most 500 items, 5 MiB per document.
- Titles and text are reduced to plain text (markup, scripts and styles removed); excerpts are at most 320 characters and stored only for `excerpt` feeds. Links must resolve to http(s) URLs; relative links resolve against the feed URL. Publication dates more than two days in the future are treated as unknown.
- Items are keyed by the feed's identifier (guid/id, else the link). The same story reported by several feeds is shown once (normalized URL without fragments, default ports or tracking parameters) with every report kept.
- CVE identifiers mentioned in the title or text are extracted, so items appear on vulnerability pages and are relevant to watchlists.
- Items that leave a feed are kept. Each feed is its own source with its own runs and freshness (default every 60 minutes, `TI_FEEDS_SYNC_INTERVAL_MINUTES`).

## How a synchronization works

1. Celery beat schedules `ingestion.sync_source` for each enabled source. The scheduler also requests one run when it starts. A scheduled run is skipped while the data is younger than 90 % of the interval, so restarts do not cause extra requests.
2. The worker takes a per-source PostgreSQL advisory lock. If another run holds it, the new run exits without doing anything.
3. The first run collects records modified in the last `TI_NVD_INITIAL_SYNC_DAYS`. Later runs collect records modified since the previous run, starting one hour earlier to absorb clock skew. Ranges longer than 120 days are split.
4. Each range is saved as the checkpoint before its first request, so a retry covers exactly the same range, even when the first request of the first synchronization fails. Each page (up to `TI_NVD_RESULTS_PER_PAGE` records) is stored in one transaction together with the next checkpoint. Identical records are left unchanged, older versions never overwrite newer ones, and changed records replace only that source's evidence.
5. After a range is complete, `synced_through` advances. A run that reaches `TI_INGESTION_RUN_BUDGET_SECONDS` stops after the current page and queues a continuation.

Records that fail validation, or that the database rejects for their content (a constraint violation or an invalid value), are counted as failed, sampled in the run (identifier and reason only), and skipped. They would fail again on every attempt, so they do not stop the run. The run then ends as `partially_succeeded`.

Anything else never skips data:

- **Database errors** (lost connection, deadlock, timeout): the run fails as `storage_unavailable` and the task retries from the position stored in PostgreSQL. If the page transaction rolls back, its records, checkpoint and counters stay as they were before the transaction. If PostgreSQL committed the page but the worker lost the acknowledgement, its records, checkpoint and counters are already durable, and the retry resumes from the committed position.
- **An empty page before the end of the results:** NVD reports more results (`totalResults`) than it returns. The connector retries the same position with backoff. If this persists, the run fails as `incomplete_response` and keeps its checkpoint. The window is never closed on such a page.

Run statistics count only committed writes. Each page's counts are stored in the same transaction as its records and checkpoint, and those stored totals are what the run reports.

## Configuration

All variables are read by the API and the worker (see `.env.example`).

| Variable | Default | Notes |
| --- | --- | --- |
| `TI_NVD_ENABLED` | `false` | `.env.example` sets `true`. When `false`, the worker makes no requests to NVD and manual runs are refused. CI sets `false`. |
| `TI_NVD_API_KEY` | empty | Optional. A free key ([request one](https://nvd.nist.gov/developers/request-an-api-key)) raises the rate limit. Sent only in the `apiKey` request header; never logged. Keep it in `.env`, never in Git. |
| `TI_NVD_INITIAL_SYNC_DAYS` | `30` | History collected by the first run, by last-modification date (1–3650). Larger values take longer and use more storage. |
| `TI_NVD_SYNC_INTERVAL_MINUTES` | `120` | Schedule interval, 120 minimum: NVD asks clients not to request updates more than once every two hours. Data is reported stale after two intervals. |
| `TI_NVD_RESULTS_PER_PAGE` | `1000` | Records per request (50–2000). Reduced automatically if a response exceeds 64 MiB. |
| `TI_NVD_REQUEST_TIMEOUT_SECONDS` | `60` | Read timeout per request (5–300). Connect timeout is at most 10 s. |
| `TI_NVD_MAX_ATTEMPTS` | `5` | Attempts per request for timeouts, connection errors, HTTP 403, 429 and 5xx (1–10), with exponential backoff from 6 s to 120 s. |
| `TI_INGESTION_RUN_BUDGET_SECONDS` | `1800` | Time budget per task (60–2400). Longer synchronizations continue in follow-up tasks. |
| `TI_KEV_ENABLED` | `false` | `.env.example` sets `true`. |
| `TI_KEV_ENDPOINT` | `github` | `github` (CISA's cisagov/kev-data mirror) or `cisa` (www.cisa.gov feed file). |
| `TI_KEV_SYNC_INTERVAL_MINUTES` | `360` | 60–10080. |
| `TI_EPSS_ENABLED` | `false` | Keep `false` until FIRST's terms and limits are verified. |
| `TI_EPSS_SYNC_INTERVAL_MINUTES` | `1440` | 360–10080. EPSS publishes daily. |
| `TI_FEEDS` | empty | Comma-separated feed keys; `.env.example` sets `nodejs_security`. |
| `TI_FEEDS_SYNC_INTERVAL_MINUTES` | `60` | 30–1440, for every enabled feed. |

Requests are spaced 6 seconds apart without an API key and 1 second apart with one, below NVD's public limits of 5 and 50 requests per rolling 30 seconds. A failed run is retried by the task twice (after 5 and 10 minutes) before waiting for the next scheduled run.

Restart the worker and beat after changing these values: `docker compose up --detach --wait worker beat`, or `make up`.

### Time and storage

Without an API key, each request takes at least 6 seconds. With the default 1000 records per page, a 30-day initial window (typically tens of thousands of modified CVEs) takes several minutes. A full NVD history (over 250 000 CVEs) takes hours without a key and needs several gigabytes, because the original payload of each record is stored for provenance.

## Operating

```sh
make up               # starts the stack; ingestion starts automatically when enabled
make ingest           # queue a manual synchronization (SOURCE=nvd by default, e.g. SOURCE=cisa_kev)
make ingest-status    # status, freshness and last run of every source, as JSON
make logs             # follow logs; ingestion logs come from the worker service
```

Manual runs use the operator command line in the worker container. Being able to run it requires access to the host or containers, which is the authorization boundary. The HTTP API cannot trigger ingestion.

```sh
docker compose exec worker python -m threat_intelligence.cli sync nvd            # queue on the worker
docker compose exec worker python -m threat_intelligence.cli sync nvd --inline   # run and wait
docker compose exec worker python -m threat_intelligence.cli sources
```

If a run is already in progress, a manual run does nothing: with `--inline` it reports `skipped` with `already_running`, and a queued run logs the same on the worker.

### Status and freshness

Signed-in users can read `GET /api/v1/intelligence/sources` (all sources, with their kind, description and enabling variable) and `GET /api/v1/intelligence/sources/{source}` (one source with its last 20 runs). The web app shows the same information on the Intelligence Sources page; it is read-only, and manual runs stay an operator command.

| Field | Meaning |
| --- | --- |
| `status` | Outcome of the latest run: `never_run`, `running`, `succeeded`, `partially_succeeded`, `failed`, or `interrupted` (the worker stopped mid-run; the next run resumes it). |
| `synced_through` | Source changes up to this time have been collected. |
| `freshness` | `fresh` while `synced_through` is within two sync intervals, `stale` after that, `unknown` before the first successful run. |
| `last_attempt_at`, `last_success_at`, `last_failure_at`, `consecutive_failures` | Run history at a glance. |
| `last_run` | Trigger, window, pages, processed, created, updated, unchanged and failed records, duration, and a sanitized error code and message. |

A failing source never removes collected data: the catalog stays available and freshness turns `stale` after two intervals.

### Failure recovery

| Symptom | What happens / what to do |
| --- | --- |
| `failed` with `source_unavailable` | Timeouts, connection errors, rate limiting or NVD outages after all retries. The task retries twice, then the next scheduled run continues from the checkpoint. Check outbound HTTPS access from the worker to `services.nvd.nist.gov`. |
| `failed` with `request_rejected` | NVD refused the request (for example HTTP 404 for an invalid API key or parameter). Check `TI_NVD_API_KEY`. Not retried automatically. |
| `failed` with `storage_unavailable` | The database failed while storing a page (connection lost, deadlock, timeout). The task retries twice from the position stored in PostgreSQL. If both retries fail, the next scheduled run uses that same persisted state. Check the database and the worker logs (`error_type` and `sqlstate`). |
| `failed` with `incomplete_response` | NVD returned an empty page before reaching the `totalResults` it reported, on every attempt. The checkpoint is kept; the task retries and later runs resume at the same position. |
| `failed` with `malformed_response` or `response_too_large` | The response did not match the documented format or exceeded 64 MiB even at 50 records per page. Report it; the next run retries the same page. |
| `interrupted` | The worker stopped or hit its time limit. The next run marks the old run interrupted and resumes from the checkpoint. |
| `partially_succeeded` | Some records failed validation or were rejected by the database for their content. See `failure_samples` in the run; the other records were stored. |

To collect a longer history after the first run, there is no backfill command yet: clear the source cursor in the database (`UPDATE ingestion_source_states SET synced_through = NULL, checkpoint = NULL WHERE source = 'nvd'`), raise `TI_NVD_INITIAL_SYNC_DAYS` and run `make ingest`. Existing records are not duplicated.

## Querying the catalog

`GET /api/v1/vulnerabilities` (signed-in users) supports:

- `q`: a CVE identifier (`CVE-2024-3094`), a prefix (`CVE-2024-30`) or full-text search with web-search syntax (`"remote code" -windows`).
- `severity` (repeatable): `critical`, `high`, `medium`, `low`, `none`, `unknown` (no CVSS score from any source).
- `source`, `published_from`, `published_to`, `modified_from`, `modified_to` (ISO 8601 with a timezone, inclusive; encode `+` as `%2B`), `include_rejected`.
- `cvss_min`, `cvss_max`: representative CVSS base score range (0–10, one decimal); unscored records are inside no range.
- `vendor`, `product`: exact CPE names (lowercase), matched on applicability entries stated as vulnerable (not platform entries or negated nodes). Affected vendor and product names are also part of the full-text search (`apache http server`).
- `kev`: `true` (listed in CISA KEV) or `false` (not listed, which is not evidence of non-exploitation). `epss_min`, `epss_max`: EPSS probability range (0–1); unscored CVEs are inside no range.
- `watchlist=true`: only records matching the caller's watchlist.
- `sort`: `-published_at` (default), `published_at`, `-last_modified_at`, `last_modified_at`, `-severity`, `severity`, `-epss`, `epss`, `-kev_added`, `canonical_id`, `-canonical_id`. Unknown values sort last; ties are broken by identifier.
- `page` and `page_size` (at most 100; `page * page_size` at most 10 000).

`GET /api/v1/vulnerabilities/{id}` accepts a canonical or CVE identifier and returns all CVSS metrics with their assessor, CWEs, references, affected products (up to 1000, with a total) and source records with timestamps and attribution. Missing values are `null`. The `severity` summary shows which metric represents the vulnerability: newest CVSS version, then primary over secondary assessment.

List items carry up to three affected products, `kev` and `epss` summaries (`null` when unknown) and `watchlist_match`. The detail adds `kev_entry` (including an entry removed from KEV, with `removed_at`), `epss_score`, `watchlist_matches` (entry, match type and evidence) and `related_intelligence` (feed items mentioning the CVE).

Other read APIs for signed-in users:

- `GET /api/v1/feed`: deduplicated stories newest first; `q`, `source` and `category` (repeatable), `published_from`, `published_to`, `cve`, `watchlist`, `page`, `page_size`. Each item has its source, attribution, other reports and watchlist relevance (`identifier`: mentions a CVE affecting a followed technology; `text`: mentions a followed name or keyword).
- `GET /api/v1/dashboard?range=24h|7d|30d|90d`: overview metrics with definitions (`null` with a reason when a source was never synchronized), coverage start, publication trend, severity distribution and highlight lists.
- `GET`, `POST /api/v1/watchlist`, `DELETE /api/v1/watchlist/{id}` and `GET /api/v1/technologies?q=&kind=`: the caller's own watchlist and the CPE names known to the catalog.

The full API is documented at http://localhost:8000/api/docs outside production.

## Testing

`make backend-test` (with `make test-services` running) covers ingestion with versioned synthetic fixtures (`backend/tests/fixtures/nvd/`) and mocked HTTP. No test contacts NVD unless explicitly requested:

```sh
cd backend
TI_LIVE_NVD_TESTS=1 uv run pytest tests/live -v     # optional: TI_NVD_API_KEY=...
```

The live test makes one request for the last two days and checks that records normalize. It needs outbound HTTPS to `services.nvd.nist.gov` and no credentials. `TI_LIVE_KEV_TESTS=1` (`tests/live/test_kev_live.py`) and `TI_LIVE_FEED_TESTS=1` (`tests/live/test_feeds_live.py`, verified feeds only) check the real KEV catalog and feeds the same way. KEV and EPSS fixtures are in `backend/tests/fixtures/kev` and `backend/tests/fixtures/epss`, feed fixtures (including hostile constructs) in `backend/tests/fixtures/feeds`.

## Adding a source

1. Implement the `SourceConnector` protocol (`ingestion/connector.py`) in `ingestion/sources/<name>.py`: fetch one page for a time window (or a page of a snapshot) through `JsonSourceClient` with the source's host allowlist, and normalize each record independently, reporting failures as `RecordFailure`.
2. Choose or write a page store in `ingestion/storage.py` (`store_vulnerability_page` for vulnerability records; `store_each` for per-record upserts with savepoints).
3. Add settings (`TI_<NAME>_ENABLED` defaulting to `false`, interval, credentials as `SecretStr`) and register a `SourceDefinition` in `ingestion/registry.py` with its kind, description, enabling variable, page store and record counter. For a vulnerability source, set its priority in `vulnerabilities/store.py`.
4. Verify the source's terms, attribution and rate limits before enabling it anywhere, and add fixtures and tests like `tests/test_nvd_*.py` or `tests/test_kev.py`.
