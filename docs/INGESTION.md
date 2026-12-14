# Intelligence ingestion

How Threat Intelligence collects vulnerability data, and how to configure and operate it. Design decisions are in [ADR 0004](adr/0004-intelligence-ingestion-engine.md).

## Sources

| Source | Data | Credentials | Status |
| --- | --- | --- | --- |
| `nvd` | NIST National Vulnerability Database, CVE API 2.0: CVE records with descriptions, CVSS v2/v3.0/v3.1/v4.0 metrics, CWE, CPE applicability and references | Optional API key | Implemented |

CISA KEV, FIRST EPSS, OSV, GitHub Security Advisories, vendor advisories and RSS feeds are planned as later connectors.

This product uses data from the NVD API but is not endorsed or certified by the NVD. NVD's terms of use are at https://nvd.nist.gov/developers/terms-of-use. Keep this notice wherever NVD data is displayed. The API repeats it in every source record and in the source status (`attribution`).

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

Requests are spaced 6 seconds apart without an API key and 1 second apart with one, below NVD's public limits of 5 and 50 requests per rolling 30 seconds. A failed run is retried by the task twice (after 5 and 10 minutes) before waiting for the next scheduled run.

Restart the worker and beat after changing these values: `docker compose up --detach --wait worker beat`, or `make up`.

### Time and storage

Without an API key, each request takes at least 6 seconds. With the default 1000 records per page, a 30-day initial window (typically tens of thousands of modified CVEs) takes several minutes. A full NVD history (over 250 000 CVEs) takes hours without a key and needs several gigabytes, because the original payload of each record is stored for provenance.

## Operating

```sh
make up               # starts the stack; ingestion starts automatically when enabled
make ingest           # queue a manual NVD synchronization (SOURCE=nvd by default)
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

Signed-in users can read `GET /api/v1/intelligence/sources` (all sources) and `GET /api/v1/intelligence/sources/nvd` (one source with its last 20 runs).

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
- `sort`: `-published_at` (default), `published_at`, `-last_modified_at`, `last_modified_at`, `-severity`, `severity`, `canonical_id`, `-canonical_id`. Ties are broken by identifier.
- `page` and `page_size` (at most 100; `page * page_size` at most 10 000).

`GET /api/v1/vulnerabilities/{id}` accepts a canonical or CVE identifier and returns all CVSS metrics with their assessor, CWEs, references, affected products (up to 1000, with a total) and source records with timestamps and attribution. Missing values are `null`. The `severity` summary shows which metric represents the vulnerability: newest CVSS version, then primary over secondary assessment.

The full API is documented at http://localhost:8000/api/docs outside production.

## Testing

`make backend-test` (with `make test-services` running) covers ingestion with versioned synthetic fixtures (`backend/tests/fixtures/nvd/`) and mocked HTTP. No test contacts NVD unless explicitly requested:

```sh
cd backend
TI_LIVE_NVD_TESTS=1 uv run pytest tests/live -v     # optional: TI_NVD_API_KEY=...
```

The live test makes one request for the last two days and checks that records normalize. It needs outbound HTTPS to `services.nvd.nist.gov` and no credentials.

## Adding a source

1. Implement the `SourceConnector` protocol (`ingestion/connector.py`) in `ingestion/sources/<name>.py`: fetch one page for a time window through `JsonSourceClient` with the source's host allowlist, and normalize each record to `SourceVulnerability` independently, reporting failures as `RecordFailure`.
2. Add settings (`TI_<NAME>_ENABLED` defaulting to `false`, interval, credentials as `SecretStr`) and register a `SourceDefinition` in `ingestion/registry.py`. Set the source's priority in `vulnerabilities/store.py`.
3. Verify the source's terms, attribution and rate limits, and add fixtures and tests like `tests/test_nvd_*.py`.
