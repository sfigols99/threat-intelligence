# Product security and trust boundaries

Status: proposed minimum controls; implementation and verification are future work. This document does not authorize any actual scan.

## Data and trust

Public source content is untrusted. Keep source provenance, timestamps, attribution and original URLs. Sanitize rendered text; do not execute fetched content. Fetch only configured sources with bounded responses, timeouts and controlled outbound network access. Respect source licensing and rate limits. Protect API keys and private inventory; do not include sensitive asset data in public feeds or AI prompts by default.

All user-owned objects, jobs, reports and findings require server-side authorization and isolation. Public intelligence may be shared; user inventory and preferences may not. Include negative cross-user tests from bootstrap. Define retention/deletion policies before hosted beta. Secrets must not be stored in Git or logs.

## AI

Treat source text as data, not instructions. The summarizer has no shell, arbitrary network, scan or write permissions. Validate structured responses, cite original source evidence, distinguish inference from facts, and preserve official scoring. Missing evidence is explicitly unknown. Use opt-in configuration for external providers and minimize sensitive data sent to them. Provider failure must not block basic intelligence functionality.

## Active assessment

Only explicitly authorized assets may be assessed. Registration, a publicly reachable endpoint or a checkbox alone does not establish authorization. Require appropriate ownership/control or documented delegated permission, scope and expiration. Apply target verification appropriate to the target type before enabling any external scan.

Scan jobs must be isolated from the application and database, constrained to validated target scope, approved low-impact profiles, bounded concurrency/time/rate, and auditable execution. Revalidate authorization at execution time and on scope changes; support cancellation and revocation. Block unintended network destinations, including cloud metadata and internal service endpoints; a private lab mode, if later supported, must be separately isolated and explicitly configured. Do not follow redirects or resolution changes outside authorized scope. Do not implement arbitrary command execution, exploit chains, credential attacks, stealth, or indiscriminate scanning. Default to disabled; test with controlled lab targets.

## Hosted release gate

Before public SaaS availability: threat model, authorization/isolation tests, abuse prevention, dependency and secret checks, security logging, incident response, backups/restore, privacy/retention policy, user deletion, source terms review and operational quotas. Require explicit security review before enabling hosted active scanning. Findings represent bounded observations and do not guarantee security.
