# ADR 0004 — Intelligence ingestion engine and vulnerability catalog

- Status: Proposed (outbound requests and a new runtime dependency path; requires security review and owner approval)
- Date: 2026-12-14

## Context and constraints

Roadmap phase 3 ("intelligence vertical slice") needs real vulnerability data flowing end to end: collection, normalization, storage and API access. Relevant requirements are TI-003 (import CVE records with stable identifiers, source timestamps, references, pagination and search), TI-009 (scheduled and manual runs, timeouts, retry and backoff, idempotent upserts, observable errors, independent source failures, last successful refresh) and the API part of TI-007 (filters and a detail view that distinguishes missing data).

Constraints:

- ADR 0001 forbids in-process FastAPI background tasks for durable ingestion. ADR 0002 provides Celery and Redis with JSON-only, late-acknowledged, at-least-once tasks.
- Product principles: preserve official scores with their source and version, keep provenance first-class, keep unknown values unknown, and work without a paid API or an AI provider.
- Security boundaries: source content is untrusted, outbound requests go only to configured sources with bounded responses and timeouts, source licensing and rate limits are respected.
- No existing ADR names a first source. NVD's CVE API 2.0 is free, keyed by the canonical CVE identifier and carries CVSS, CWE, CPE applicability and references.

## Options considered

1. Data model: one table per vulnerability with a JSON blob; or a canonical row plus one record per source with normalized evidence tables.
2. Overlap protection: a Redis lock with expiry; a database "running" row; or a PostgreSQL session-level advisory lock.
3. Manual trigger: an HTTP endpoint (needs an administrator role, which does not exist); or an operator command line.
4. Text search: `ILIKE`; `pg_trgm`; or PostgreSQL full-text search.
5. HTTP client: the standard library; or `httpx2`, already locked as a test dependency.

## Decision

Data model (migration `0002`):

- `vulnerabilities`: one row per canonical identifier (the CVE ID for CVE records), with consolidated display fields: description, earliest publication, latest modification, rejected flag, and the CVSS assessment chosen to represent severity, stored with its version, vector, assessor and ingestion source. A stored `tsvector` with a GIN index supports text search.
- `vulnerability_source_records`: one row per `(source, source_record_id)` with the source's own status, assigner, timestamps, the original payload (`raw`, JSONB), a SHA-256 content hash, and ingestion timestamps (`first_seen_at`, `last_fetched_at`, `last_changed_at`).
- Evidence tables per source record, in source order: `vulnerability_cvss_metrics` (every version and assessor, primary and secondary), `vulnerability_weaknesses` (CWE), `vulnerability_references` (HTTP(S) URLs only) and `vulnerability_affected_products` (CPE matches flattened with their configuration and node indexes and operators, so applicability trees can be rebuilt; parsed part, vendor and product; verbatim version bounds).
- Check constraints for identifier formats, enumerations, score ranges and all-or-nothing severity provenance. Missing values are `NULL`, never zero or empty strings.
- Consolidation rule for severity: newest CVSS version first (4.0, 3.1, 3.0, 2.0), then a primary assessment before a secondary one, then source priority. Every metric stays stored and visible in the detail API. This is a display and filter convention, not a rewritten score.
- Writes are idempotent: an identical payload only updates `last_fetched_at`; a payload older than the stored one (by source modification time) is ignored; a changed payload replaces only that source's evidence and then the canonical row is recomputed.

Connector architecture:

- A connector implements one method, `fetch_page(window, start_index)`, returning normalized, source-agnostic records plus per-record failures, and declares its maximum window, overlap, attribution and terms. Source-specific code lives in `ingestion/sources/`; the domain package has no source knowledge.
- A shared HTTP client enforces an HTTPS host allowlist, no redirects, connect and read timeouts, a response size cap (decoded bytes), client-side request spacing, and bounded retries with exponential backoff, jitter and `Retry-After` (capped) for timeouts, connection errors, 403, 429 and 5xx. Errors carry status codes and application text only.

NVD connector:

- Endpoint `https://services.nvd.nist.gov/rest/json/cves/2.0`, queried by `lastModStartDate`/`lastModEndDate` (at most 120 days) with `startIndex`/`resultsPerPage` pagination. The optional API key is sent in the `apiKey` header. Requests are spaced 6 s apart without a key and 1 s with one (public limits: 5 and 50 requests per rolling 30 s). Rejected CVEs are fetched so later rejections are recorded.
- Each record is validated independently against a strict schema (types, lengths, list sizes, CVE ID format, timestamp strings); a malformed record is counted and sampled as a failure without blocking the run.
- An empty page whose `startIndex` is still below `totalResults` is retried at the same position with bounded backoff. If it persists, the connector raises a retryable `incomplete_response` error, so the window is never closed while the source reports unread records. An empty page at or past `totalResults` (including an empty window) completes the window. NUL characters are removed because PostgreSQL cannot store them; `javascript:` and other non-HTTP(S) references are dropped from the evidence tables (they remain in the stored payload, which the API does not serve). An oversized response retries the same page with smaller page sizes down to 50.
- NVD has no titles; `title` stays unknown. The terms-of-use notice is exposed by the API and documentation.

Synchronization engine:

- Storage errors are classified. Only permanent data errors caused by the record (`IntegrityError`, `DataError`, canonical identifier conflicts) skip that record. Any other database error rolls back the whole page with its checkpoint and fails the run as retryable (`storage_unavailable`), so a transient failure can never advance the cursor past unstored records.
- Run statistics count only committed writes: each page adds its counts to the totals persisted on the run row and stores them in the same transaction as its records and checkpoint. The run row is the source of truth: finalizing a run never writes statistics, it reads them back for the result and logs. They stay right even when a commit succeeded but its acknowledgement was lost.
- One run takes a PostgreSQL session-level advisory lock per source on a dedicated connection. A concurrent run exits immediately. The database releases the lock if the worker dies. A partial unique index allows at most one `running` run row per source; rows left `running` by a dead worker are marked `interrupted` by the next run.
- The run covers `[cursor - overlap, run start]`, or the configured initial window on first use, in windows no longer than the source allows. Each new window is stored as the checkpoint (`window`, start index 0) before its first page is requested, and each page is committed together with the next checkpoint; the cursor (`synced_through`) advances only after a window completes. Failed and interrupted runs resume at the checkpoint, in the same window, including a first synchronization whose first page failed (otherwise the retry would recompute the initial window from a later clock and drop its oldest records). A one-hour overlap absorbs clock skew and late indexing; overlap duplicates resolve as unchanged.
- Each run has a time budget (default 30 min, at most 40 min). When it is spent, the run checkpoints, reports `more_work_remaining` and the task queues a continuation, so long histories never exceed Celery time limits (soft 3300 s, hard 3420 s, both below the 3600 s broker visibility timeout).
- Runs are persisted in `ingestion_runs` (trigger, status, window, pages, processed, created, updated, unchanged, failed, duration, sanitized error code and message, up to 20 failure samples). `ingestion_source_states` keeps the cursor, checkpoint, last attempt, last success, last failure and consecutive failures.

Scheduling and triggers:

- Celery beat schedules each enabled source at its interval (NVD default and minimum: 120 minutes, following NVD's guidance not to request updates more often than every two hours). Scheduled runs are skipped while data is younger than 90 % of the interval, so scheduler restarts cause no extra requests. A transient failure is retried twice by the task (5 then 10 minutes), after the HTTP client's own retries.
- Manual runs use an operator command line, `python -m threat_intelligence.cli sync <source>` (queued on the worker, or `--inline`). The authorization boundary is access to the application's configuration and database. The HTTP API is read-only for ingestion; there is no trigger endpoint.
- Sources are disabled unless `TI_NVD_ENABLED=true`, so tests and CI make no outbound requests. `.env.example` enables NVD for the local product experience; the CI end-to-end job overrides it to `false`.

API (all endpoints require a signed-in user; intelligence is shared, not user-owned):

- `GET /api/v1/vulnerabilities`: typed query model that rejects unknown parameters; CVE ID or prefix lookup, otherwise `websearch_to_tsquery` full-text search; filters for severity (including `unknown`), source, publication and modification ranges (inclusive, timezone required) and rejected records; sorts by publication, modification, severity score or identifier with the identifier as a tie-breaker; `page_size` at most 100 and `page * page_size` at most 10 000.
- `GET /api/v1/vulnerabilities/{identifier}`: canonical or CVE identifier, case-insensitive; all CVSS metrics, CWEs, references and source records with provenance and attribution; affected products capped at 1000 rows with a total and a truncation flag.
- `GET /api/v1/intelligence/sources` and `/sources/{source}`: status (`never_run`, `running`, `succeeded`, `partially_succeeded`, `failed`, `interrupted`), freshness (`fresh`, `stale` after two missed intervals, `unknown` before the first success), `synced_through`, timestamps, consecutive failures, record count, last run statistics and, for one source, the 20 most recent runs.

Dependencies: `httpx2` moves from a development to a runtime dependency (same locked version; no new package).

## Consequences and trade-offs

- Storing the raw payload preserves official data and allows re-normalization without re-fetching, at the cost of storage. NVD records are typically a few kilobytes; a full NVD history (over 250 000 CVEs) needs gigabytes. The default initial window is 30 days.
- The severity display rule prefers CVSS 4.0, which some sources assign only as a secondary (CNA) score. All metrics are shown, so users can see other assessments.
- Flattened CPE matches support vendor and product lookups for the upcoming watchlist work. Version matching is not implemented.
- Advisory locks are per database, so separate databases (for example tests and the local stack) do not block each other.
- The client-side rate limiter is per process. Only one synchronization per source can run at a time, which keeps the request rate within the source limit.
- Records skipped because their modification time moved past the window end during pagination are picked up by the next run's window; one run can miss them, two cannot.
- NVD documentation could not be re-read from the implementation environment (its network blocks the NVD hosts). Parameter names, limits and the attribution text follow the published CVE API 2.0 contract as known to the implementer and should be re-verified by the owner against https://nvd.nist.gov/developers before relying on them; the opt-in live test checks the request and response format.

## Security and operational implications

- Outbound requests: only to `services.nvd.nist.gov` over HTTPS, a URL fixed in code, never derived from data; redirects are refused. Reference URLs are never fetched or executed.
- Resource limits: 64 MiB per response, 2000 items per page, field length and list size limits per record, at most 100 000 CPE matches per record, bounded API pages and detail payloads, task time limits.
- Injection: all query input is bound as parameters; `websearch_to_tsquery` never fails on user syntax; CVE prefix search uses only digits and dashes.
- Logs and stored errors contain status codes, error categories and well-formed CVE identifiers only, never response bodies, record content, URLs with credentials or the API key (sent in a header and held as a secret setting).
- Unauthorized triggers: no HTTP trigger exists; tests assert the catalog and source routes are GET-only.
- A source failure leaves previously collected data available, increments `consecutive_failures` and marks freshness stale once two intervals pass.

## Validation or follow-up

Fixture-based tests cover normalization, malformed and missing data, persistence, duplicates, updates, stale payloads, conflicting assessments from two sources, incremental windows, pagination, incomplete pages, interruption and resume, transient and permanent storage failures (including recovery after the overlap has passed), failed page commits and run statistics, concurrent runs, time budgets, rate limiting, retries, oversize responses, redirects, task retries and continuations, the CLI, and API filters, sorting, pagination, authentication, validation errors that never echo input and read-only routes. A live NVD test is opt-in (`TI_LIVE_NVD_TESTS=1`) and never runs in CI.

Follow-ups: CISA KEV and EPSS enrichment (TI-004), additional sources, a web UI for the catalog and source status, retention for old run rows, an administrator role if a UI trigger is wanted, and re-verification of NVD terms and limits by the owner.

## Owner approval / reference

Phase 2 assignment ("Intelligence Engine") from the owner, 2026-12-14. Proposed in the intelligence engine PR; not accepted until the owner approves it after security review.
