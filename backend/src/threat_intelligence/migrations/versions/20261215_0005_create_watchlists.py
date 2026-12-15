"""Create technology watchlists and record the CPE target software of affected products.

``target_software`` (CPE ``target_sw``, e.g. ``node.js``) lets watchlists follow software
ecosystems. Existing rows are backfilled by splitting the stored CPE string on unescaped
colons, like ``nvd.cpe23_components``; ``*`` and ``-`` mean no specific environment.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-15 15:39:15.284005+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_BACKFILL_TARGET_SOFTWARE = r"""
UPDATE vulnerability_affected_products ap
SET target_software = parts.target_sw
FROM (
    SELECT id, (regexp_split_to_array(cpe, '(?<!\\):'))[11] AS target_sw
    FROM vulnerability_affected_products
    WHERE cpe LIKE 'cpe:2.3:%'
) parts
WHERE ap.id = parts.id
  AND array_length(regexp_split_to_array(ap.cpe, '(?<!\\):'), 1) = 13
  AND parts.target_sw NOT IN ('', '*', '-')
"""


def upgrade() -> None:
    op.create_table(
        "watchlist_entries",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("product", sa.String(length=255), nullable=True),
        sa.Column("ecosystem", sa.String(length=255), nullable=True),
        sa.Column("keyword", sa.String(length=100), nullable=True),
        sa.Column("key", sa.String(length=600), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "(kind = 'vendor' AND vendor IS NOT NULL AND product IS NULL"
            " AND ecosystem IS NULL AND keyword IS NULL)"
            " OR (kind = 'product' AND vendor IS NOT NULL AND product IS NOT NULL"
            " AND ecosystem IS NULL AND keyword IS NULL)"
            " OR (kind = 'ecosystem' AND ecosystem IS NOT NULL AND vendor IS NULL"
            " AND product IS NULL AND keyword IS NULL)"
            " OR (kind = 'keyword' AND keyword IS NOT NULL AND vendor IS NULL"
            " AND product IS NULL AND ecosystem IS NULL)",
            name=op.f("ck_watchlist_entries_kind_fields"),
        ),
        sa.CheckConstraint(
            "kind IN ('vendor', 'product', 'ecosystem', 'keyword')",
            name=op.f("ck_watchlist_entries_kind"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_watchlist_entries_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_watchlist_entries")),
        sa.UniqueConstraint("user_id", "key", name=op.f("uq_watchlist_entries_user_id")),
    )
    op.create_index(
        op.f("ix_watchlist_entries_user_id"), "watchlist_entries", ["user_id"], unique=False
    )
    op.add_column(
        "vulnerability_affected_products",
        sa.Column("target_software", sa.String(length=255), nullable=True),
    )
    op.create_index(
        "ix_vulnerability_affected_products_target_software",
        "vulnerability_affected_products",
        ["target_software"],
        unique=False,
    )
    op.execute(_BACKFILL_TARGET_SOFTWARE)


def downgrade() -> None:
    op.drop_index(
        "ix_vulnerability_affected_products_target_software",
        table_name="vulnerability_affected_products",
    )
    op.drop_column("vulnerability_affected_products", "target_software")
    op.drop_index(op.f("ix_watchlist_entries_user_id"), table_name="watchlist_entries")
    op.drop_table("watchlist_entries")
