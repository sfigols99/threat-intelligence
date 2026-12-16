"""Include affected vendor and product names in the vulnerability search document.

Data-only migration: recomputes ``vulnerabilities.search_vector`` so that searching for
"apache http server" finds vulnerabilities whose CPE applicability names
``apache:http_server``. The document matches ``vulnerabilities.store.refresh_vulnerability``:
identifier, CVE identifier, title, description, then up to 50 distinct vendor/product
pairs stated as vulnerable (excluding negated nodes) ordered by the database, with CPE
underscores read as spaces.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-15 15:30:00+00:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# concat_ws skips NULLs; NULLIF turns an empty term list into NULL, like the store does.
_WITH_PRODUCTS = """
UPDATE vulnerabilities v SET search_vector = to_tsvector(
    'english'::regconfig,
    concat_ws(' ', v.canonical_id, v.cve_id, v.title, v.description, NULLIF((
        SELECT string_agg(replace(p.vendor, '_', ' ') || ' ' || replace(p.product, '_', ' '), ' '
                          ORDER BY p.vendor, p.product)
        FROM (
            SELECT DISTINCT ap.vendor, ap.product
            FROM vulnerability_affected_products ap
            JOIN vulnerability_source_records sr ON sr.id = ap.source_record_id
            WHERE sr.vulnerability_id = v.id
              AND ap.vulnerable
              AND NOT ap.node_negate
              AND ap.vendor IS NOT NULL
              AND ap.product IS NOT NULL
            ORDER BY ap.vendor, ap.product
            LIMIT 50
        ) p
    ), ''))
)
"""

_WITHOUT_PRODUCTS = """
UPDATE vulnerabilities v SET search_vector = to_tsvector(
    'english'::regconfig, concat_ws(' ', v.canonical_id, v.cve_id, v.title, v.description)
)
"""


def upgrade() -> None:
    op.execute(_WITH_PRODUCTS)


def downgrade() -> None:
    op.execute(_WITHOUT_PRODUCTS)
