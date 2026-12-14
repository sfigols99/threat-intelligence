# Local development

How to run, configure and test Threat Intelligence locally. Architecture decisions are in [ADR 0002](adr/0002-application-stack-and-layout.md) (stack and layout), [ADR 0003](adr/0003-authentication-and-user-isolation.md) (authentication and isolation) and [ADR 0004](adr/0004-intelligence-ingestion-engine.md) (intelligence ingestion). Operating ingestion is described in [INGESTION.md](INGESTION.md).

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

The web image bakes the API address into its rewrites at build time (`API_INTERNAL_URL`, default `http://api:8000`). Rebuild the image after changing it.

## Checks

| Command | What it runs |
| --- | --- |
| `make harness` | Harness structure check and its unit tests (standard library only) |
| `make install` | `uv sync --frozen` and `pnpm install --frozen-lockfile` |
| `make services` | Starts only `db` and `redis`, for backend tests |
| `make lint` | Ruff (lint and format check) and ESLint |
| `make typecheck` | mypy (strict) and `tsc` |
| `make test` | Harness tests, pytest (needs `make services`) and Vitest |
| `make check` | `harness-check`, `lint`, `typecheck` and `test` |
| `make audit` | pip-audit on locked runtime dependencies and `pnpm audit` |
| `make frontend-build` | Production Next.js build |
| `make smoke` | Smoke test of the running stack |
| `make e2e` | Playwright (desktop and mobile Chromium) against the running stack |
| `make ingest` / `make ingest-status` | Queue a manual source synchronization / show source status (running stack) |

Each target also exists per component (for example `make backend-test` or `make frontend-lint`). CI runs the same targets ([.github/workflows/ci.yml](../.github/workflows/ci.yml)): backend and frontend jobs, then a job that starts the Compose stack from `.env.example` and runs the smoke and end-to-end tests.

Backend tests run against real PostgreSQL and Redis. They use the `threat_intelligence_test` database (created automatically and migrated from scratch on each run) and Redis database 15. Override the defaults with `TI_TEST_DATABASE_URL` and `TI_TEST_REDIS_URL`. Tests never contact external services: ingestion tests use synthetic NVD fixtures and mocked HTTP. The live NVD test in `tests/live` is opt-in (`TI_LIVE_NVD_TESTS=1`).

For Playwright, install a browser once with `cd frontend && corepack pnpm exec playwright install chromium`, or set `PLAYWRIGHT_CHROMIUM_EXECUTABLE` to an existing Chromium binary. `E2E_BASE_URL` defaults to `http://localhost:3000`. End-to-end tests and the smoke test create throwaway accounts in the running stack. Use them only against local stacks.

## Working on the backend

```sh
make services
cd backend
uv sync
export TI_DATABASE_URL=postgresql+psycopg://ti:ti-dev-password@127.0.0.1:5432/threat_intelligence
export TI_REDIS_URL=redis://127.0.0.1:6379/0 TI_REGISTRATION_ENABLED=true TI_SESSION_COOKIE_SECURE=false
uv run alembic upgrade head
uv run uvicorn --factory threat_intelligence.app:create_app --reload
uv run celery --app=threat_intelligence.worker.app worker --loglevel=INFO
```

Layout (`backend/src/threat_intelligence/`): `api/` holds HTTP routes, schemas, dependencies and middleware. `accounts/` holds user and session models and service functions. `vulnerabilities/` holds the source-agnostic catalog: domain types, models, idempotent persistence and read queries. `ingestion/` holds the connector contract, the bounded HTTP client, the synchronization engine, run tracking and source-specific connectors in `ingestion/sources/`. `system/` holds health checks and the migration helpers. `worker/` holds the Celery app and tasks. `cli.py` is the operator command line. `migrations/` holds the Alembic scripts. Add packages only when a feature needs them.

Migrations: change the models, then run `uv run alembic revision --autogenerate -m "describe change"`. Review the generated script, because autogenerate misses some changes. `tests/test_migrations.py` fails if the models and migrations disagree, or if a downgrade does not round-trip.

Rules for user-owned data are in ADR 0003. Take the owner from `CurrentUser`, filter by owner in the same statement, return 404 for other users' identifiers, and add negative cross-user tests (see `tests/test_isolation.py`). Celery tasks must be idempotent, because delivery is at least once.

## Working on the frontend

```sh
cd frontend
corepack pnpm install
API_INTERNAL_URL=http://localhost:8000 corepack pnpm dev
```

UI primitives in `src/components/ui` follow shadcn/ui (`components.json`). Server components call the API through `src/lib/server-api.ts`, which forwards only the session cookie. Client components call the same-origin `/api/*` paths through `src/lib/api.ts`.

## Known limitations

- Local development stack only. No production deployment, TLS termination, backups or monitoring.
- No login rate limiting, email verification, password reset or MFA (see ADR 0003 follow-ups).
- The frontend sets basic security headers but no Content Security Policy yet.
- One intelligence source (NVD) and an API-only catalog. No catalog UI, KEV/EPSS enrichment, news feeds or watchlists yet.
- NVD parameters, limits and the attribution notice were implemented from the published CVE API 2.0 contract; re-verify them against https://nvd.nist.gov/developers before relying on them (see ADR 0004).
