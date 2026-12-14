# Threat Intelligence

A web-based threat intelligence and vulnerability management platform for individual cybersecurity professionals.

The project targets a commercial hosted SaaS, starts with local Docker-based development, and is licensed under [MIT](LICENSE). It is independent of Army.

## Status

Product definition and lightweight development harness. No application functionality, Docker services or external scanning is implemented yet.

## Product documentation

- [Product definition](docs/PRODUCT.md)
- [MVP requirements](docs/MVP.md)
- [Roadmap](docs/ROADMAP.md)
- [Security boundaries](docs/SECURITY-BOUNDARIES.md)

## Development

Read [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md). Codex and Claude Code share repository instructions, without any custom orchestrator.

Prerequisites for the harness only: Python 3.10+ and GNU Make.

```sh
make check
```

This checks the harness structure and runs its unit tests. Application setup and checks will be introduced in the bootstrap phase.
