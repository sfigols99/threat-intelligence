# Threat Intelligence — Product definition

Status: v0.1 proposal for review (2026-12-14).

## Vision

Give individual cybersecurity professionals a daily, actionable view of emerging threats, vulnerabilities and their own technology exposure, without requiring a SOC or manually monitoring dozens of feeds. The product answers: What happened? Why does it matter? Could it affect me? What should I do next?

## Confirmed decisions

| Area | Decision |
| --- | --- |
| Audience | Individual cybersecurity professionals |
| Business model | Commercial hosted SaaS |
| Scope | Threat intelligence and vulnerability management |
| Collection | Public sources and authorized active scanning |
| AI | Provider-agnostic |
| Initial environment | Local Docker-based development |
| Interface | Web application |
| Backend framework | FastAPI ([ADR 0001](adr/0001-backend-framework.md)) |
| Source license | MIT (license file to be added during bootstrap) |
| Agent development | Lightweight repository harness; no Army integration |

A commercial hosted service and MIT-licensed source are compatible. Hosting, operational services and support may be monetized; pricing is not yet decided.

## Audience and jobs to be done

Primary persona: a security practitioner, security engineer or technically skilled individual who monitors public advisories and their own systems. The initial product owner is also the first user. Secondary audiences, enterprise SOCs and managed security providers are not initial targets.

- Start the day with a concise, prioritized briefing.
- Search a vulnerability or campaign and inspect its source evidence.
- Follow products, vendors and technologies of interest.
- Register owned assets and software versions, identify possible exposure and track remediation.
- Receive useful alerts rather than indiscriminate notifications.
- Run a bounded, non-destructive assessment against an explicitly authorized asset (later release).

## Product principles

- Evidence before inference: original source links, publication/update timestamps and provenance are first-class.
- Distinguish observed facts, source claims, deterministic matches and AI-generated assessments.
- Preserve official scores and their source/version. Contextual priority is a separate field, not a rewritten CVSS score.
- Unknown is not safe: incomplete version or asset evidence must remain unknown or potentially affected.
- Fast daily workflow, low operational overhead, minimal configuration.
- Privacy, tenant isolation and authorization are requirements from the first user-owned data model.
- Useful without an AI provider. AI should enrich the workflow, never be required for ingestion, filtering or basic risk tracking.
- English repository documentation; UI language initially English is a proposal, not a finalized localization decision.

## Product areas

| Area | Purpose | Delivery |
| --- | --- | --- |
| Daily radar | New CVEs, advisories, exploited vulnerabilities, incidents and news | MVP |
| Vulnerability catalog | Search, filters, source evidence, CVSS, KEV, EPSS where available | MVP |
| Watchlist | Follow technologies/vendors and save filters | MVP |
| Asset inventory | Owned assets, software versions and exposure context | Personal beta |
| Vulnerability management | Correlate inventory, triage findings, record remediation | Personal beta |
| Notifications and reports | In-app alerts and daily/weekly summaries; optional delivery channels | Personal beta |
| AI analyst | Evidence-linked summaries and risk explanation | After core data |
| Active scanning | Bounded authorized assessments, findings and audit | After safety gate |
| SaaS operations | Account lifecycle, quotas, subscription and hosting | Public beta |

## Non-goals

No SIEM, endpoint agent, full SOAR, exploit execution, credential attacks, internet-wide scanning, enterprise SOC management, native mobile app or autonomous remediation in the first releases. No dependency on Army. No claim that any catalog or scan provides complete vulnerability coverage.

## Key terminology

- Intelligence item: a normalized advisory, news item or incident report, with provenance.
- Vulnerability: a canonical vulnerability identity (e.g. CVE), with one or more source records.
- Watchlist: user-selected technology, vendor or saved filter.
- Asset: a user-owned or explicitly authorized system; software components may be recorded separately.
- Finding: an observation or potential/confirmed match against a particular asset, with evidence, status and confidence.
- Contextual priority: a transparent recommendation using exploit evidence, applicability and asset context; not an official severity score.

## Success measures (proposed)

Measure first-use time to useful dashboard, daily briefing usefulness, ingestion freshness per source, duplicate rate, alert relevance, false-positive rate of version matches and remediation workflow completion. For the first private release, success means the owner can replace manual daily feed checks with the product and open source evidence in one click. Quantitative targets and pricing require real usage data.

## Open decisions

Authentication mechanism, UI localization, notification delivery channels, source licensing/redistribution terms, retention, AI provider credentials and cost model, scanning profiles and supported deployment targets. Pricing, quotas, paid tiers and commercial terms remain unconfirmed. FastAPI is the confirmed backend framework. Proposed remaining stack: Next.js/TypeScript, PostgreSQL, Celery/Redis and Docker Compose; confirm implementation choices before bootstrap.

See [MVP requirements](MVP.md), [roadmap](ROADMAP.md) and [security boundaries](SECURITY-BOUNDARIES.md).
