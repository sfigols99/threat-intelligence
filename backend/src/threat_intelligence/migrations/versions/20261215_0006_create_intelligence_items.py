"""Create the intelligence feed item table.

Items are public (not user-owned). The same story from several feeds shares a
``dedup_key`` (SHA-256 of the normalized URL) and is shown once with every source.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-15 15:47:47.507795+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "intelligence_items",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("item_key", sa.String(length=512), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("dedup_key", sa.String(length=64), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("category", sa.String(length=16), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("source_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sort_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "cve_ids",
            postgresql.ARRAY(sa.String(length=32)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("search_vector", postgresql.TSVECTOR(), nullable=True),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("last_fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "category IN ('advisory', 'vendor', 'threat', 'incident', 'news')",
            name=op.f("ck_intelligence_items_category"),
        ),
        sa.CheckConstraint("url ~* '^https?://'", name=op.f("ck_intelligence_items_url_scheme")),
        sa.CheckConstraint(
            "length(content_hash) = 64", name=op.f("ck_intelligence_items_content_hash_length")
        ),
        sa.CheckConstraint(
            "length(dedup_key) = 64", name=op.f("ck_intelligence_items_dedup_key_length")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_intelligence_items")),
        sa.UniqueConstraint("source", "item_key", name=op.f("uq_intelligence_items_source")),
    )
    op.create_index(
        "ix_intelligence_items_cve_ids",
        "intelligence_items",
        ["cve_ids"],
        unique=False,
        postgresql_using="gin",
    )
    op.create_index(
        "ix_intelligence_items_dedup_key", "intelligence_items", ["dedup_key"], unique=False
    )
    op.create_index(
        "ix_intelligence_items_search_vector",
        "intelligence_items",
        ["search_vector"],
        unique=False,
        postgresql_using="gin",
    )
    op.create_index(
        "ix_intelligence_items_sort_at", "intelligence_items", ["sort_at"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_intelligence_items_sort_at", table_name="intelligence_items")
    op.drop_index(
        "ix_intelligence_items_search_vector",
        table_name="intelligence_items",
        postgresql_using="gin",
    )
    op.drop_index("ix_intelligence_items_dedup_key", table_name="intelligence_items")
    op.drop_index(
        "ix_intelligence_items_cve_ids", table_name="intelligence_items", postgresql_using="gin"
    )
    op.drop_table("intelligence_items")
