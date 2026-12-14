# NVD CVE API 2.0 fixtures

Synthetic records in the NVD CVE API 2.0 response format, used by the ingestion tests.
They are not real CVE records: identifiers use the reserved-looking `CVE-2099-*` range,
vendors and products are fictional, and URLs use `example.*` domains. Each file holds one
element of the API's `vulnerabilities` array.

- `cve_full.json`: every field the connector reads, including CVSS v4.0, v3.1 (primary and
  secondary), v3.0 and v2 metrics, CWE weaknesses, a two-node AND configuration with a
  non-vulnerable platform, references (including one with a `javascript:` URL that must be
  dropped), a non-English description and a NUL character.
- `cve_minimal.json`: identifier, dates, status and description only (no scores).
- `cve_rejected.json`: a rejected identifier.
