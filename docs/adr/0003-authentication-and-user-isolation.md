# ADR 0003 — Authentication, sessions and user isolation foundations

- Status: Proposed (security-sensitive; requires explicit security review and owner approval)
- Date: 2026-12-14

## Context and constraints

The authentication mechanism is an open product decision (docs/PRODUCT.md). TI-002 requires that an authenticated user owns user-scoped data, and that tests prevent access by another user. ADR 0001 requires explicit dependency-based authorization in FastAPI. The first deployment is local Docker for one owner, and the target is a hosted SaaS for individuals. The bootstrap must not depend on paid or external services, and must work without email delivery.

## Options considered

1. External identity provider (hosted auth service or self-hosted Keycloak): mature features, but adds a paid dependency or a heavy extra service to the local stack.
2. Stateless JWT access tokens: no session lookup, but revocation and logout need extra machinery, and long-lived tokens in browsers are hard to protect.
3. Email and password with server-side opaque sessions in PostgreSQL, delivered in an HttpOnly cookie: simple, revocable and dependency-light; email verification and password reset need to be built later.

## Decision

Option 3.

- Passwords: Argon2id via `argon2-cffi` with the library's RFC 9106 default parameters. Length 12–128 characters with no composition rules (NIST SP 800-63B). Hashes are upgraded on login when parameters change. Unknown emails still run a password verification against a fixed dummy hash, to reduce timing differences.
- Emails are trimmed and lowercased before storage and lookup. A database constraint enforces both uniqueness and the lowercase form.
- Sessions: a random 256-bit token (`secrets.token_urlsafe(32)`) is returned only in the cookie. The database stores its SHA-256 digest, the owner, the creation time, an absolute expiry (`TI_SESSION_TTL_HOURS`, default 168) and a revocation time. Logout and session revocation take effect immediately. No signing secret is needed.
- Cookie `ti_session`: `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` unless `TI_SESSION_COOKIE_SECURE=false` (allowed only outside production, for plain-HTTP localhost).
- Cross-site request forgery: every unsafe method (anything except GET, HEAD and OPTIONS) passes a cross-origin check modelled on Go's `net/http.CrossOriginProtection`. Requests with `Sec-Fetch-Site: same-origin` or `none` are allowed. Other browser requests are allowed only when `Origin` is in `TI_TRUSTED_ORIGINS` (or, without `Sec-Fetch-Site`, matches the `Host`). Requests with neither header come from non-browser clients and are allowed. Together with `SameSite=Lax` and JSON-only request bodies, this blocks cross-site form and fetch submissions, including login CSRF, without per-request tokens.
- Registration is disabled unless `TI_REGISTRATION_ENABLED=true`. The example configuration enables it for local development.
- API: `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`, `GET /api/v1/auth/sessions` and `DELETE /api/v1/auth/sessions/{id}`. Authentication failures return a generic 401.
- Validation errors (422) are produced by a central handler that returns only the error location, error type and a fixed message, plus schema limits such as `min_length`. Submitted values, including passwords and whole request bodies, are never echoed. FastAPI's default handler includes them in `detail[].input`.

User isolation convention (applies to every future user-owned resource, such as watchlists, assets and findings):

- Routes obtain the caller through the `CurrentUser` dependency, never from a request parameter.
- Service functions take the owner explicitly and filter by owner in the same SQL statement that selects or changes the row (`WHERE id = :id AND user_id = :owner`).
- A resource that does not exist and a resource owned by someone else both return 404, so identifiers cannot be probed.
- Each user-owned endpoint has negative cross-user tests, including guessed identifiers. The bootstrap applies this to user sessions.
- Background jobs that act on user data carry the owner ID and re-check ownership when they run.

## Consequences and trade-offs

- Every authenticated request reads one indexed session row. This is acceptable at the expected scale, and a cache can be added if measurements justify it.
- No email verification, password reset, multi-factor authentication or login rate limiting yet. These are required before any hosted or internet-exposed deployment, and are tracked as follow-ups.
- `POST /register` returns 409 for an existing email, which reveals that the account exists. That is acceptable while registration is off by default and the app is local; the hosted flow must move to verified-email registration with uniform responses.
- The cross-origin check relies on the `Sec-Fetch-Site` and `Origin` headers that current browsers send. Very old browsers that send neither are not protected beyond `SameSite=Lax`.
- Isolation is enforced in application queries rather than PostgreSQL row-level security. Row-level security can be added later as defense in depth.

## Security and operational implications

Session tokens and password hashes are never logged or returned by the API. Expired and revoked sessions remain in the table until a cleanup job is added. A retention job is a follow-up before hosted beta. Authentication changes require explicit security review under the repository security policy.

## Validation or follow-up

Tests cover registration rules, validation responses that never echo submitted passwords, login failures, session expiry and revocation, logout, cookie attributes, cross-origin rejection, and cross-user denial for session listing and revocation with guessed identifiers. Follow-ups before hosted beta: login and registration rate limiting, verified-email registration, password reset, optional MFA, session cleanup, and an account deletion flow.

## Owner approval / reference

Proposed in the bootstrap PR. Not accepted until the owner approves it after security review.
