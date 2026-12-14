# Threat Intelligence

A web-based threat intelligence and vulnerability management platform for individual cybersecurity professionals.

The project targets a commercial hosted SaaS, starts with local Docker-based development, and is licensed under [MIT](LICENSE). It is independent of Army.

## Status

Local Docker Compose stack with a FastAPI API, Next.js web app, PostgreSQL, Celery worker and scheduler on Redis, email/password sign-in with server-side sessions, health checks and CI. The intelligence engine collects CVE records from the NVD CVE API 2.0 on a schedule and exposes them through the API, with source provenance and freshness ([docs/INGESTION.md](docs/INGESTION.md)). There is no catalog UI, external scanning or production deployment yet.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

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

Then open http://localhost:3000 and create an account. With the example configuration, the worker starts collecting NVD data right away (no API key needed); check progress with `make ingest-status`. Stop with `make down`.

## Development

Read [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). Codex and Claude Code share repository instructions, without any custom orchestrator.

```sh
make help    # list targets
make check   # harness, lint, type checks and tests (backend tests need `make test-services`)
```

Architecture decisions are recorded in [docs/adr](docs/adr/README.md).
