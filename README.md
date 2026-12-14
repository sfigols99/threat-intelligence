# Threat Intelligence

A web-based threat intelligence and vulnerability management platform for individual cybersecurity professionals.

The project targets a commercial hosted SaaS, starts with local Docker-based development, and is licensed under [MIT](LICENSE). It is independent of Army.

## Status

Phase 1 bootstrap: a local Docker Compose stack with a FastAPI API, Next.js web app, PostgreSQL, Celery worker and scheduler on Redis, email/password sign-in with server-side sessions, health checks and CI. No intelligence sources, external scanning or production deployment exist yet.

## Product documentation

- [Product definition](docs/PRODUCT.md)
- [MVP requirements](docs/MVP.md)
- [Roadmap](docs/ROADMAP.md)
- [Security boundaries](docs/SECURITY-BOUNDARIES.md)

## Quick start

Requires Docker with the Compose plugin, GNU Make and Python 3.10+.

```sh
make up      # copy .env.example to .env if missing, build, start and wait until healthy
make smoke   # verify the running stack end to end
```

Then open http://localhost:3000 and create an account. Stop with `make down`.

## Development

Read [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). Codex and Claude Code share repository instructions, without any custom orchestrator.

```sh
make help    # list targets
make check   # harness, lint, type checks and tests (backend tests need `make test-services`)
```

Architecture decisions are recorded in [docs/adr](docs/adr/README.md).
