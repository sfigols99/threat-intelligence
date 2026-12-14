# Contributing

Read [AGENTS.md](AGENTS.md) for the canonical development workflow, scope, testing and safety rules. Contributions use focused branches and pull requests with owner approval before merge.

## Setup and checks

Follow [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md). Before opening a PR, run:

```sh
make test-services   # disposable PostgreSQL and Redis for backend tests
make check      # harness, lint, type checks and tests
make up && make smoke && make e2e   # full stack, when the change affects runtime behavior
```

Record the commands you ran and their actual results in the PR. CI runs the same targets.

Use English for code and repository documentation. Reference relevant requirement IDs or existing tracker tickets. Never commit credentials or perform unapproved external testing.
