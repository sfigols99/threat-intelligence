# Threat Intelligence

A web-based threat intelligence and vulnerability management platform for individual cybersecurity professionals.

The project targets a commercial hosted SaaS, starts with local Docker-based development, and is licensed under [MIT](LICENSE). It is independent of Army.

## Status

Local Docker Compose stack with a FastAPI API, Next.js web app, PostgreSQL, Celery worker and scheduler on Redis, email/password sign-in with server-side sessions, health checks and CI.

The web app is a daily intelligence radar:

- **Overview**: defined metrics (new, critical, known exploited, high EPSS, watchlist matches), publication trend, severity distribution, latest KEV additions, intelligence and source health, for 24 hours to 90 days.
- **Vulnerabilities**: search and filter the catalog (CVE, text, vendor and product, dates, severity, CVSS and EPSS ranges, KEV, source, watchlist) with shareable URLs; detail pages with every CVSS assessment, exploitation evidence, remediation, CWE, affected products and versions, references and provenance.
- **Intelligence Feed**: advisories and announcements from vetted feeds, deduplicated, attributed and linked to CVEs.
- **Technology Watchlist**: follow vendors, products, ecosystems and keywords; matches are labelled as identifier or potential text matches.
- **Intelligence Sources**: synchronization status, freshness and run history.

Sources: NVD CVE API 2.0, CISA Known Exploited Vulnerabilities, FIRST EPSS (disabled until its terms are verified) and selected RSS/Atom feeds ([docs/INGESTION.md](docs/INGESTION.md)). There is no asset inventory, external scanning or production deployment yet.

This product uses data from the NVD API but is not endorsed or certified by the NVD. KEV data comes from the CISA Known Exploited Vulnerabilities Catalog (CC0 1.0); its use does not imply endorsement by CISA or DHS.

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

Then open http://localhost:3000 and create an account. With the example configuration, the worker starts collecting NVD, CISA KEV and the Node.js security feed right away (no API key needed); check progress on the Intelligence Sources page or with `make ingest-status`. Stop with `make down`.

## Development

Read [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). Codex and Claude Code share repository instructions, without any custom orchestrator.

```sh
make help    # list targets
make check   # harness, lint, type checks and tests (backend tests need `make test-services`)
```

Architecture decisions are recorded in [docs/adr](docs/adr/README.md).
