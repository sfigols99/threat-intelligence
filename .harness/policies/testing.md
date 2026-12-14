# Testing policy

## Baseline (harness only)

Run make check from the repository root with Python 3.10+ and GNU Make. No third-party packages are needed. It validates required non-empty files and selected instruction references, then runs harness unit tests.

## When application components are introduced

- Add real unit and integration checks in the same PR as each component. Cover successful paths, malformed inputs, missing data and failures.
- Ingestion tests must use versioned public/synthetic fixtures by default; test duplicate imports, retries, timestamps, partial failures and source provenance. Network-dependent tests must be opt-in.
- Test authentication and cross-user isolation, including access by guessed identifiers and asynchronous processing.
- Test supported version matching and unknown/ambiguous states. Do not treat missing CVSS/EPSS as zero.
- UI tests must cover loading, empty, stale and error states; check accessibility and responsive behavior.
- Add appropriate linting, formatting, type checks, dependency/secret scanning and smoke tests when the corresponding code exists. Extend make check and CI rather than introducing fake successful placeholders.
- AI and scan tests use mocked providers and isolated local fixtures. Never require production credentials or external target access for CI.
- Record commands and actual results in the PR; mark skipped checks with reasons. A failing applicable check blocks readiness for merge.
