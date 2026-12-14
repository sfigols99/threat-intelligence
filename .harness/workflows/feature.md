# Feature workflow

1. Read AGENTS.md, the product requirement and affected design/security documents.
2. Define scope, acceptance criteria, risks, and a short implementation plan. Record decisions requiring owner approval.
3. Create or use an authorized dedicated branch. Implement the smallest useful vertical slice with tests.
4. Run make check and component-specific checks if available. Fix failures within scope; disclose remaining blockers.
5. Update relevant documentation and ADRs. Open a PR with evidence, limitations and security impact when authorized.
6. Request an independent review when available. Resolve findings. Owner approves merge.
