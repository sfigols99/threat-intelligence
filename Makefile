PYTHON ?= python3
UV ?= uv
PNPM ?= corepack pnpm
COMPOSE ?= docker compose
SOURCE ?= nvd

export COREPACK_ENABLE_DOWNLOAD_PROMPT := 0
export NEXT_TELEMETRY_DISABLED := 1

.DEFAULT_GOAL := help

.PHONY: help harness-check harness-test harness \
	backend-install backend-lint backend-format backend-typecheck backend-test backend-audit \
	frontend-install frontend-lint frontend-typecheck frontend-test frontend-build frontend-audit \
	install lint typecheck test audit check \
	env services test-services up down clean logs ps smoke e2e e2e-seed ingest ingest-status

help: ## List available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-20s %s\n", $$1, $$2}'

# --- Harness (Python standard library only) ---------------------------------

harness-check: ## Validate repository harness files and required context
	$(PYTHON) scripts/check_harness.py

harness-test: ## Run harness unit tests
	$(PYTHON) -m unittest discover -s tests/harness -v

harness: harness-check harness-test ## Run all harness checks

# --- Backend -----------------------------------------------------------------

backend-install: ## Install backend dependencies from uv.lock
	cd backend && $(UV) sync --frozen

backend-lint: ## Ruff lint and format check
	cd backend && $(UV) run ruff check . && $(UV) run ruff format --check .

backend-format: ## Apply Ruff fixes and formatting
	cd backend && $(UV) run ruff check --fix . && $(UV) run ruff format .

backend-typecheck: ## mypy (strict)
	cd backend && $(UV) run mypy

backend-test: ## pytest against disposable PostgreSQL and Redis (start them with `make test-services`)
	cd backend && $(UV) run pytest

backend-audit: ## Check locked runtime dependencies for known vulnerabilities
	cd backend && $(UV) export --frozen --no-dev --no-emit-project --format requirements-txt \
		--output-file .audit-requirements.txt --quiet \
		&& $(UV) tool run pip-audit==2.10.1 --strict --disable-pip --requirement .audit-requirements.txt; \
		status=$$?; rm -f .audit-requirements.txt; exit $$status

# --- Frontend ----------------------------------------------------------------

frontend-install: ## Install frontend dependencies from pnpm-lock.yaml
	cd frontend && $(PNPM) install --frozen-lockfile

frontend-lint: ## ESLint
	cd frontend && $(PNPM) lint

frontend-typecheck: ## TypeScript type check
	cd frontend && $(PNPM) typecheck

frontend-test: ## Vitest unit and component tests
	cd frontend && $(PNPM) test

frontend-build: ## Production build
	cd frontend && $(PNPM) build

frontend-audit: ## Check frontend dependencies for known vulnerabilities
	cd frontend && $(PNPM) audit --audit-level moderate

# --- Aggregates --------------------------------------------------------------

install: backend-install frontend-install ## Install all dependencies

lint: backend-lint frontend-lint ## Lint everything

typecheck: backend-typecheck frontend-typecheck ## Type-check everything

test: harness-test backend-test frontend-test ## Run all unit and integration tests (needs `make test-services`)

audit: backend-audit frontend-audit ## Dependency vulnerability audit

check: harness-check lint typecheck test ## Everything CI runs before end-to-end tests

# --- Local stack -------------------------------------------------------------

env: ## Create .env from .env.example if missing
	@test -f .env || (cp .env.example .env && echo "Created .env from .env.example")

services: env ## Start only the development PostgreSQL and Redis
	$(COMPOSE) up --detach --wait db redis

test-services: env ## Start disposable PostgreSQL and Redis for backend tests (tmpfs, test-only credentials)
	$(COMPOSE) --profile test up --detach --wait test-db test-redis

up: env ## Build and start the full stack, waiting until healthy
	$(COMPOSE) up --build --detach --wait

down: ## Stop the stack and test services (keeps data volumes)
	$(COMPOSE) --profile test down

clean: ## Stop everything and delete the data volumes
	$(COMPOSE) --profile test down --volumes

logs: ## Follow logs from all services
	$(COMPOSE) logs --follow

ps: ## Show service status
	$(COMPOSE) ps

smoke: ## End-to-end smoke test against the running stack
	$(PYTHON) scripts/smoke_test.py

e2e: ## Playwright tests against the running stack (data journeys need E2E_SEEDED=1 after e2e-seed)
	cd frontend && $(PNPM) e2e

e2e-seed: ## Load synthetic CVE-2099 test data into a DISPOSABLE running stack (refuses real catalogs)
	$(COMPOSE) exec -T -e TI_E2E_SEED=1 worker python - < scripts/seed_e2e_data.py

ingest: ## Queue a manual synchronization of SOURCE (default nvd) on the running stack
	$(COMPOSE) exec worker python -m threat_intelligence.cli sync $(SOURCE)

ingest-status: ## Show intelligence source status and freshness
	$(COMPOSE) exec worker python -m threat_intelligence.cli sources
