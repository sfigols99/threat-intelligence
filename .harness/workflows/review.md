# Review workflow

Review the actual diff and relevant context against the requirement, security boundaries and architecture. Prefer a reviewer independent of the author.

Prioritize correctness, security, data isolation, regressions, missing validation and maintainability. Verify test evidence; do not assume CI passed. Distinguish blocking findings from suggestions.

Return findings ordered by severity, with file/line, impact and a concrete correction. If none are found, say so and identify residual risks or untested behavior. Do not approve on behalf of the owner or merge without authorization.
