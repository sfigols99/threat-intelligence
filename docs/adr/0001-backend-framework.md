# ADR 0001 — Backend framework: FastAPI

- Status: Accepted (backend framework only)
- Date: 2026-12-14

## Context

Threat Intelligence is an API-driven web application with periodic ingestion, vulnerability correlation, user-scoped data and optional AI enrichment. No application code exists yet. The initial framework proposal was Django with Django REST Framework.

## Options considered

- Django + Django REST Framework: integrated ORM, authentication and admin, with a larger framework surface.
- FastAPI: typed API contracts, OpenAPI generation, explicit dependency injection and support for asynchronous I/O, with persistence and authentication selected separately.

## Decision

Use Python and FastAPI for the backend. Do not bootstrap Django or Django REST Framework. Keep a modular monolith and separate API routes, service/domain logic, persistence and background jobs. Use Pydantic request/response models and explicit authorization dependencies.

## Proposed implementation details (not yet approved)

- SQLAlchemy 2.x and Alembic for PostgreSQL persistence and migrations.
- pytest and HTTPX for API and integration testing.
- Uvicorn as the ASGI server.
- Next.js/TypeScript for the frontend; Celery/Redis for durable background tasks; Docker Compose for local development.

Choose sync/async database access deliberately; avoid blocking the event loop. Do not rely on in-process FastAPI background tasks for durable scheduled ingestion.

## Consequences and security

Authentication, migrations, session management and administrative workflows require explicit implementation choices rather than relying on Django defaults. Enforce server-side ownership checks and test cross-user isolation from bootstrap. FastAPI does not by itself provide tenant isolation or secure authorization. Preserve the existing product security boundaries.

## Validation and follow-up

Bootstrap must demonstrate a working local ASGI API, health checks, database migrations, authentication and isolation tests. No application dependencies are introduced by this ADR.

Owner approval: explicit request to use FastAPI instead of Django. Remaining stack and authentication details are proposals.
