# EPSS fixtures

Synthetic response in the format of the FIRST EPSS API (`GET /data/v1/epss?cve=...`):
an envelope with `status`, `status-code`, `total`, `offset`, `limit` and `data`, whose
items carry `cve`, `epss` (probability), `percentile` and `date` as strings. The format
was implemented from the API as known to the implementer; re-verify it against
https://www.first.org/epss/api before enabling the source.
