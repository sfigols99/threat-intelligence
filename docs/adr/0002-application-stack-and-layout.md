# ADR 0002 — Application stack, repository layout and local runtime

- Status: Proposed (technology baseline from the owner's Phase 1 kickoff instructions; implementation details below await owner approval through the bootstrap PR)
- Date: 2026-12-14

## Context and constraints

ADR 0001 accepted FastAPI and left the rest of the stack as a proposal. The owner's Phase 1 kickoff named the implementation baseline: Python, FastAPI, Pydantic, SQLAlchemy 2.x, Alembic, PostgreSQL, Celery and Redis, Uvicorn, uv, pytest, HTTPX, Ruff and mypy for the backend; Next.js, TypeScript, Tailwind CSS, shadcn/ui, pnpm, Vitest and Playwright for the frontend; Docker, Docker Compose and GitHub Actions for infrastructure.

Constraints: a modular monolith, minimal operational complexity, reproducible local development, strong typing, durable background jobs (ADR 0001 forbids relying on in-process FastAPI background tasks for ingestion) and no premature abstraction.

## Options considered

1. Database access: async SQLAlchemy (asyncpg or psycopg async) in the API with a separate sync path in Celery workers, or sync SQLAlchemy with psycopg 3 everywhere.
2. Repository layout: one repository with `backend/` and `frontend/`, or separate repositories.
3. Browser-to-API path: browser calls the API origin directly (CORS and cross-site cookies), or the Next.js server proxies `/api/*` to the API (same-origin).
4. Schema migrations: run on API startup, or a dedicated one-shot migration step.

## Decision

Repository layout (monorepo, no workspace tooling beyond each ecosystem's own):

```
backend/    FastAPI application, Alembic migrations, Celery worker (uv project)
frontend/   Next.js application (pnpm project)
compose.yaml, .env.example, Makefile, .github/workflows/
```

Backend:

- Python 3.13, FastAPI, Pydantic v2 and pydantic-settings for typed configuration from `TI_*` environment variables.
- SQLAlchemy 2.x with the synchronous psycopg 3 driver in both the API and the worker. API path operations that use the database are plain `def` functions, which FastAPI runs in its worker thread pool, so blocking I/O never runs on the event loop. One driver and one persistence code path serve the API and Celery.
- Alembic migrations live inside the Python package (`threat_intelligence/migrations`) and run as a one-shot `migrate` Compose service before the API and worker start. The readiness probe fails while the database schema is not at the migration head.
- Celery with Redis as the broker. JSON serialization only (no pickle), late acknowledgement, prefetch of one, task time limits and no result backend until a feature needs one. Celery beat is a single scheduler process. Redis runs with append-only persistence so queued work survives a Redis restart.
- Package layout separates concerns explicitly: `api/` (routes, request/response schemas, dependencies), domain modules such as `accounts/` (models and service functions), `db.py` (engine and sessions), `worker/` (Celery app and tasks) and `system/` (health and status checks). Packages for future areas are created only when they have code.
- Structured JSON logs on stdout using the standard library (no logging dependency), with a request ID propagated through `X-Request-ID`. Query strings, headers and bodies are never logged.
- Tooling: uv with a committed `uv.lock`; pytest with Starlette's `TestClient` for tests against a real PostgreSQL and Redis; Ruff for lint and format; mypy in strict mode. The HTTPX dependency is `httpx2`, the maintained continuation of HTTPX that Starlette 1.x's `TestClient` requires (plain `httpx` triggers a deprecation warning).

Frontend:

- Next.js (App Router) with TypeScript, Tailwind CSS v4 and shadcn/ui components copied into the repository (shadcn's intended model). pnpm with a committed lockfile, pinned through the `packageManager` field and Corepack.
- The Next.js server rewrites `/api/*` to the internal API URL, so the browser only talks to one origin. Session cookies stay first-party and no CORS policy is needed. Server components call the API directly over the internal network.
- Rewrites are resolved when the frontend is built, so `API_INTERNAL_URL` is a build argument of the web image. Changing it requires rebuilding the image.
- ESLint (with `eslint-config-next`), `tsc --noEmit`, Vitest with Testing Library for unit and component tests, and Playwright for end-to-end tests against the running Compose stack.

Infrastructure:

- Docker Compose runs `db` (PostgreSQL 16), `redis`, `migrate`, `api`, `worker`, `beat` and `web`, with health checks and dependency ordering. Only the web and API ports are published by default, and the database and Redis ports are published to `127.0.0.1` only, for host-run tests.
- Images are multi-stage, run as a non-root user and pin base images by digest. Base images are build arguments (`PYTHON_IMAGE`, `NODE_IMAGE`) so that environments with a TLS-intercepting proxy can supply a derived base image. uv is installed from PyPI at a pinned version inside the build stage. Application containers (backend and web) run with a read-only root filesystem, no capabilities and `no-new-privileges`.
- GitHub Actions runs harness, backend, frontend and Compose end-to-end jobs. Third-party actions are pinned by commit SHA with read-only permissions.

Versions (December 2026), pinned through lockfiles and image digests:

| Component | Version | Note |
| --- | --- | --- |
| Python / uv | 3.13 / 0.11.32 | |
| FastAPI / SQLAlchemy / Alembic / Celery | 0.168 / 2.1 / 1.20 / 5.7 | |
| PostgreSQL / Redis images | 16.16 / 7.4.12 (Alpine) | Supported majors; moving to PostgreSQL 18 and Redis 8 is a deliberate follow-up with a data upgrade path |
| Node.js / pnpm | 24 LTS / 12.29 (via Corepack) | |
| Next.js / React | 16.5 / 19.3 | |
| TypeScript / ESLint | 6.0 / 9.39 | Highest versions allowed by the `eslint-config-next` and `typescript-eslint` peer ranges; ESLint 9 is marked deprecated upstream |
| Tailwind CSS / Vitest / Playwright | 4.3 / 5.1 / 1.66 | |

## Consequences and trade-offs

- Sync database access keeps one code path for the API and workers. Concurrency is bounded by the thread pool and the connection pool, which is ample for individual users. If profiling shows thread-pool saturation, async access can be introduced in a later ADR.
- A monorepo keeps a single PR for cross-cutting changes. Each ecosystem keeps its own lockfile and tooling rather than adding a monorepo build tool.
- The Next.js proxy adds a hop for browser API calls in exchange for same-origin cookies and no CORS surface.
- Celery and Redis add two long-running processes (worker and beat) that must be monitored. They are required for durable scheduled ingestion in Phase 2.
- Pinning image digests and action SHAs requires deliberate updates (for example through Dependabot, if the owner enables it).
- Redis 7.4 and later are distributed under source-available licenses (RSALv2/SSPLv1; Redis 8 adds AGPLv3). Using an unmodified Redis server as an internal broker fits the planned SaaS. If the owner prefers a permissively licensed server, Valkey is protocol-compatible and needs no code changes. This is an owner decision before hosted beta.

## Security and operational implications

- Containers run as non-root. Secrets come only from environment variables; `.env.example` contains development placeholders, never real credentials.
- Celery accepts only JSON payloads, which avoids deserialization of arbitrary objects.
- Readiness distinguishes a running process (`/health/live`) from a usable service (`/health/ready`: database reachable, schema at head, Redis reachable) without exposing error details.
- The database and Redis are only reachable from the Compose network and the local host loopback.

## Validation or follow-up

Bootstrap PR: `docker compose up` brings the stack to healthy, migrations apply, and backend, frontend, end-to-end and isolation tests run in CI. Follow-ups: dependency update automation, image vulnerability scanning and a production deployment ADR before hosted beta.

## Owner approval / reference

Stack baseline from the owner's Phase 1 kickoff instructions (2026-12-14). Implementation details are proposed in the bootstrap PR and become accepted when the owner approves it.
