# Security policy

Read docs/SECURITY-BOUNDARIES.md before designing or implementing security-sensitive features.

- Least privilege by default. Keep credentials outside Git, fixtures, logs and prompts. Never expose real user asset data in examples or test snapshots.
- Treat fetched content and AI outputs as untrusted. Validate inputs and outputs, sanitize displayed content, use bounded requests, and enforce outbound network policy.
- Authenticate and authorize all user-owned resources server-side, including asynchronous jobs. Test cross-user denial and avoid relying on UI controls.
- Preserve provenance and official severity values. Unknown evidence is not a negative finding. Do not turn model suggestions into executable operations.
- Active scanning is disabled until the security design and authorization gate are approved. Only approved local lab fixtures are allowed in development. No external scans, exploitation, credential attacks or arbitrary command execution.
- Changes to permissions, authentication, tenant isolation, outbound requests, scanning, secret handling, dependencies or CI require explicit security review.
- Report security vulnerabilities privately through an owner-approved channel; never publish credentials or exploit details in public issues or PRs.
- Agent instructions are not enforcement. Use real permissions, isolation, CI and owner-controlled repository protections as they become available. Do not claim a control exists until verified.
