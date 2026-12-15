# Local development

How to run, configure and test Threat Intelligence locally. Architecture decisions are in [ADR 0002](adr/0002-application-stack-and-layout.md) (stack and layout), [ADR 0003](adr/0003-authentication-and-user-isolation.md) (authentication and isolation) and [ADR 0004](adr/0004-intelligence-ingestion-engine.md) (intelligence ingestion) and [ADR 0005](adr/0005-dashboard-enrichment-feed-and-watchlist.md) (enrichment, feeds, watchlists, dashboard and UI). Operating ingestion is described in [INGESTION.md](INGESTION.md).

## Prerequisites

- Docker Engine with the Compose plugin (v2.20 or later, for `up --wait`)
- GNU Make and Python 3.10+ (harness checks and the smoke test use only the standard library)
- For running checks outside containers: [uv](https://docs.astral.sh/uv/) 0.11.32+ and Node.js 22.12+ with Corepack (pnpm is pinned in `frontend/package.json`)

## Run the stack

```sh
make up      # creates .env from .env.example if missing, builds images, waits until healthy
make smoke   # end-to-end check of the running stack
```

Open http://localhost:3000, create an account and sign in. `make up` is equivalent to `cp .env.example .env` (once) followed by `docker compose up --build --detach --wait`.

| Service | Purpose | Host address |
| --- | --- | --- |
| `web` | Next.js frontend; proxies `/api/*` to the API | http://localhost:3000 |
| `api` | FastAPI; OpenAPI docs at `/api/docs` outside production | http://localhost:8000 |
| `worker` | Celery worker | — |
| `beat` | Celery scheduler (exactly one instance) | — |
| `migrate` | One-shot `alembic upgrade head`, runs before `api`, `worker` and `beat` | — |
| `db` | PostgreSQL 16, data in the `db-data` volume | 127.0.0.1:5432 |
| `redis` | Redis 7 broker with append-only persistence in `redis-data` | 127.0.0.1:6379 |

All published ports bind to `127.0.0.1` only. Other commands: `make ps`, `make logs`, `make down` (keeps data) and `make clean` (deletes the volumes).

Health endpoints: `GET /health/live` (process up) and `GET /health/ready` (database reachable with the schema at the migration head, and Redis reachable). Responses report only `ok`, `unavailable` or `pending_migrations`; details go to the logs. Signed-in users can see dependency and worker heartbeat status at `GET /api/v1/system/status` and on the overview page. A worker that has not reported is shown as unknown, never as healthy.

## Configuration

Compose reads `.env` (never committed). `.env.example` documents every variable and contains only local placeholders. The API and worker read `TI_*` variables:

| Variable | Default | Notes |
| --- | --- | --- |
| `TI_ENVIRONMENT` | `development` | `development`, `test` or `production`. Production disables API docs and requires secure cookies. |
| `TI_DATABASE_URL` | required | Set by Compose from the `POSTGRES_*` values. |
| `TI_REDIS_URL` | required | Set by Compose. |
| `TI_LOG_LEVEL` / `TI_LOG_FORMAT` | `INFO` / `json` | `console` gives human-readable logs. |
| `TI_SESSION_TTL_HOURS` | `168` | Absolute session lifetime (1–720). |
| `TI_SESSION_COOKIE_SECURE` | `true` | `.env.example` sets `false` for plain-HTTP localhost. |
| `TI_REGISTRATION_ENABLED` | `false` | `.env.example` sets `true`. Disable once your account exists. |
| `TI_TRUSTED_ORIGINS` | empty | Comma-separated `scheme://host[:port]` origins allowed to make cross-origin state-changing requests. Same-origin requests are always allowed. |
| `TI_WORKER_HEARTBEAT_INTERVAL_SECONDS` | `60` | Scheduler heartbeat interval. The worker is reported stale after three missed intervals. |
| `TI_NVD_ENABLED` | `false` | `.env.example` sets `true`: the worker synchronizes NVD on a schedule. See [INGESTION.md](INGESTION.md) for this and the other `TI_NVD_*` and `TI_INGESTION_*` variables. |
| `TI_NVD_API_KEY` | empty | Optional NVD API key for higher rate limits. |
| `TI_KEV_ENABLED` | `false` | `.env.example` sets `true`: CISA KEV exploitation data (CC0). |
| `TI_EPSS_ENABLED` | `false` | FIRST EPSS scores; keep `false` until FIRST's terms are verified ([INGESTION.md](INGESTION.md#first-epss-epss)). |
| `TI_FEEDS` | empty | Comma-separated keys of vetted intelligence feeds; `.env.example` sets `nodejs_security`. |

The web image bakes the API address into its rewrites at build time (`API_INTERNAL_URL`, default `http://api:8000`). Rebuild the image after changing it.

## Checks

| Command | What it runs |
| --- | --- |
| `make harness` | Harness structure check and its unit tests (standard library only) |
| `make install` | `uv sync --frozen` and `pnpm install --frozen-lockfile` |
| `make test-services` | Starts disposable `test-db` and `test-redis` for backend tests |
| `make services` | Starts only the development `db` and `redis` |
| `make lint` | Ruff (lint and format check) and ESLint |
| `make typecheck` | mypy (strict) and `tsc` |
| `make test` | Harness tests, pytest (needs `make test-services`) and Vitest |
| `make check` | `harness-check`, `lint`, `typecheck` and `test` |
| `make audit` | pip-audit on locked runtime dependencies and `pnpm audit` |
| `make frontend-build` | Production Next.js build |
| `make smoke` | Smoke test of the running stack |
| `make e2e` | Playwright (desktop and mobile Chromium) against the running stack |
| `make e2e-seed` | Load synthetic CVE-2099 data into a **disposable** running stack (refuses a real catalog) |
| `make ingest` / `make ingest-status` | Queue a manual source synchronization / show source status (running stack) |

Each target also exists per component (for example `make backend-test` or `make frontend-lint`). CI runs the same targets ([.github/workflows/ci.yml](../.github/workflows/ci.yml)): backend and frontend jobs, then a job that starts the Compose stack from `.env.example` and runs the smoke and end-to-end tests.

Backend tests run against real PostgreSQL and Redis, by default the disposable `test-db` and `test-redis` services from `make test-services`. These use the Compose `test` profile, keep data on tmpfs, listen on `127.0.0.1:55432` and `127.0.0.1:56379`, and use test-only credentials that cannot authenticate against the development `db` and `redis`. Tests never contact external services: ingestion tests use synthetic NVD fixtures and mocked HTTP. The live NVD test in `tests/live` is opt-in (`TI_LIVE_NVD_TESTS=1`).

The suite resets the schema, truncates tables and flushes Redis, so these operations fail closed (`backend/tests/targets.py`) unless the target is dedicated to tests. Target identity is resolved with the drivers' own URL parsing (the SQLAlchemy psycopg dialect and `redis-py`'s `parse_url`), so the guard checks the server and database that would actually be used:

- **Database:** the URL must name the host and database explicitly, with no query parameters that override them (`dbname`, `host`, `port`, `service`, …). The name must end in `_test` and must not be the application's `TI_DATABASE_URL` database. On the live connection, `current_database()` must be that name, and the database must be empty or already marked by the suite. The suite marks a database it claims with a database comment.
- **Redis:** the database number must be a plain number in the path (`redis://host:port/N`), with no `db`, `host`, `port` or socket query parameters, because `redis-py` lets them override the URL. The target must not be the application's `TI_REDIS_URL` database, the client must be configured for exactly that target, and the database must be empty or already hold the suite's sentinel key.

If you override `TI_TEST_DATABASE_URL` or `TI_TEST_REDIS_URL`, point them at disposable resources only. A refused target raises `UnsafeTestTargetError` before anything is changed.

For Playwright, install a browser once with `cd frontend && corepack pnpm exec playwright install chromium`, or set `PLAYWRIGHT_CHROMIUM_EXECUTABLE` to an existing Chromium binary. `E2E_BASE_URL` defaults to `http://localhost:3000`. End-to-end tests and the smoke test create throwaway accounts in the running stack. Use them only against local stacks.

Most end-to-end tests need no intelligence data. The data journeys (`e2e/journeys.spec.ts`) run only with `E2E_SEEDED=1`, after `make e2e-seed` has loaded synthetic CVE-2099 records through the real ingestion engine with fixture connectors (no outbound requests). The seed refuses to run unless `TI_E2E_SEED=1` is set (the make target sets it), outside production, and when the catalog holds any record it did not create, so it cannot mix test data into a real catalog. CI runs it on its disposable stack:

```sh
TI_NVD_ENABLED=false TI_KEV_ENABLED=false TI_FEEDS= make up   # like CI: no outbound sources
make e2e-seed
E2E_SEEDED=1 make e2e
```

## Working on the backend

```sh
make services   # development db and redis (not the test services)
cd backend
uv sync
export TI_DATABASE_URL=postgresql+psycopg://ti:ti-dev-password@127.0.0.1:5432/threat_intelligence
export TI_REDIS_URL=redis://127.0.0.1:6379/0 TI_REGISTRATION_ENABLED=true TI_SESSION_COOKIE_SECURE=false
uv run alembic upgrade head
uv run uvicorn --factory threat_intelligence.app:create_app --reload
uv run celery --app=threat_intelligence.worker.app worker --loglevel=INFO
```

Layout (`backend/src/threat_intelligence/`): `api/` holds HTTP routes, schemas, dependencies and middleware. `accounts/` holds user and session models and service functions. `vulnerabilities/` holds the source-agnostic catalog: domain types, models, idempotent persistence and read queries. `ingestion/` holds the connector contract, the bounded HTTP client, the synchronization engine, run tracking and source-specific connectors in `ingestion/sources/`. `exploitation/` holds CISA KEV and FIRST EPSS models, stores and queries. `intelligence/` holds feed items (models, deduplication, store and queries). `watchlists/` holds user-owned watchlist entries, deterministic matching and technology search. `dashboard/` computes overview metrics. `system/` holds health checks and the migration helpers. `worker/` holds the Celery app and tasks. `cli.py` is the operator command line. `migrations/` holds the Alembic scripts. Add packages only when a feature needs them.

Migrations: change the models, then run `uv run alembic revision --autogenerate -m "describe change"`. Review the generated script, because autogenerate misses some changes. `tests/test_migrations.py` fails if the models and migrations disagree, or if a downgrade does not round-trip.

Rules for user-owned data are in ADR 0003. Take the owner from `CurrentUser`, filter by owner in the same statement, return 404 for other users' identifiers, and add negative cross-user tests (see `tests/test_isolation.py`). Celery tasks must be idempotent, because delivery is at least once.

## Working on the frontend

```sh
cd frontend
corepack pnpm install
API_INTERNAL_URL=http://localhost:8000 corepack pnpm dev
```

UI primitives in `src/components/ui` follow shadcn/ui (`components.json`), with lucide icons. Server components call the API through `src/lib/server-api.ts`, which forwards only the session cookie. Client components call the same-origin `/api/*` paths through `src/lib/api.ts`.

Layout: authenticated pages live in the `src/app/(app)` route group (overview, vulnerabilities, feed, watchlist, sources, settings), which checks the session and renders the shell (collapsible sidebar, mobile drawer, quick search with `/`). Each page has a `loading.tsx` skeleton; `error.tsx` and `not-found.tsx` give explicit states.

Conventions:

- Design tokens are in `src/app/globals.css`: dark is the default theme (the server renders the `ti_theme` cookie), light is optional. Severity colors (validated for color-vision deficiency and contrast in both themes) are always paired with a text label.
- Filter state lives in the URL (`src/lib/catalog-params.ts`, `src/lib/feed-params.ts`): parse and validate search params, drop invalid values, omit defaults.
- Unknown values use `UnknownValue` (never zero or blank); empty, stale and error states use the components in `src/components/states`.
- Source text is rendered as text, never HTML. External links go through `ExternalLink` (http(s) only, no opener or referrer).

## Known limitations

- Local development stack only. No production deployment, TLS termination, backups or monitoring.
- No login rate limiting, email verification, password reset or MFA (see ADR 0003 follow-ups).
- The frontend sets basic security headers but no Content Security Policy yet.
- NVD parameters, limits and the attribution notice were implemented from the published CVE API 2.0 contract; re-verify them against https://nvd.nist.gov/developers before relying on them (see ADR 0004).
- FIRST EPSS and the CISA and NCSC feeds could not be verified from the implementation environment and are disabled by default (see [INGESTION.md](INGESTION.md)). With the defaults, the intelligence feed contains only Node.js security announcements.
- Catalog history starts with the configured NVD window (30 days by default); KEV-listed CVEs older than that appear with KEV data only until NVD modifies them. There is no NVD backfill command for them yet.
- Watchlist matches are identifier or text matches against source data, not installed-version correlation (asset inventory is a later phase). No saved filters, notifications or administrator role; manual synchronization is an operator command.
