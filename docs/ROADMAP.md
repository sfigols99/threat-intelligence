# Product roadmap

Status: proposed sequencing, not a calendar estimate. Ship thin end-to-end slices; no Army dependency.

| Phase | Deliverable | Exit gate |
| --- | --- | --- |
| 0 — Definition | Product scope, MVP, roadmap and safety boundaries | Owner reviews and approves |
| 1 — Lightweight harness | AGENTS.md, CLAUDE.md compatibility, repo policies, PR template, basic validation conventions | Agents can work with shared instructions; no custom orchestrator |
| 2 — Bootstrap | Local Docker stack, authenticated web/API, database and CI | Reproducible start and basic isolation tests |
| 3 — Intelligence vertical slice | One vulnerability connector, normalization, storage, catalog and detail view | Real source data flows end-to-end; fixtures verify behavior |
| 4 — Daily radar MVP | Additional exploitation enrichment, selected news feeds, watchlist, dashboard and freshness indicators | All P0 requirements pass; first daily-use release |
| 5 — Personal vulnerability management | Assets, version matching, triage, contextual priority, in-app alerts | P1 requirements pass; own-asset workflow usable |
| 6 — AI enrichment | Optional provider adapter and grounded summaries | P2 TI-016 passes; no dependence for core workflows |
| 7 — Authorized assessment | Authorization, isolated scan execution, bounded profiles, audit | Security design reviewed; lab-only tests and abuse-prevention gate passed before external use |
| 8 — Commercial SaaS beta | Hosted deployment, isolation, quotas, backups, account lifecycle, monitoring, privacy and billing | Security and operational readiness review, source terms validated, pricing approved |

## Working approach

Use small pull requests with acceptance criteria, tests, and an independent review when practical. Human approval before merge. Avoid building a framework around the product. Proposed architecture is a modular monolith; document significant changes via ADRs. Track work in Linear if the owner confirms the project setup. No Linear issues are created as part of this definition.

Next work: review this definition, create the lightweight development harness, then implement the local bootstrap and the first intelligence vertical slice. Keep AI, scanning and payment dependencies out of the first useful release.
