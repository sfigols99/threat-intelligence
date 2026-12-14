# Development policy

- Prefer a modular monolith and a single repository until a documented ADR justifies separation. Do not add a custom agent runtime or Army dependency.
- Use small, coherent commits and descriptive branches such as feat/ti-003-cve-catalog or fix/ti-009-ingestion-retry. Use Conventional Commits style.
- Before a change, inspect the affected code, existing tests, and requirement acceptance criteria. Keep unrelated refactors separate.
- Keep module boundaries explicit: ingestion/normalization, intelligence catalog, watchlist/inventory, findings/risk, optional AI, optional scanning, API/UI. These are conceptual boundaries, not a requirement to create empty packages.
- Prefer stable identifiers, database constraints, transactions, explicit time zones and reproducible dependency lockfiles once the stack exists.
- Record new architecture decisions in docs/adr using its template. Proposed decisions are not accepted until the owner approves them.
- Use Linear task identifiers when available; otherwise reference product requirement IDs. Never invent tracker tickets or modify unrelated project records.
- Do not change main, merge, deploy or alter repository settings without owner approval. Do not discard worktree changes or rewrite shared history.
- If a requested action cannot be performed safely, explain the blocker and propose a bounded alternative.
