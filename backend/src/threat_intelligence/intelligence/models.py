"""Intelligence feed items. Public, shared by all users; never user-owned."""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, Index, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import ARRAY, TSVECTOR
from sqlalchemy.orm import Mapped, mapped_column

from threat_intelligence.db import Base

CATEGORY_VALUES = "('advisory', 'vendor', 'threat', 'incident', 'news')"


class IntelligenceItem(Base):
    """One item of one feed, as permitted by that feed's terms (see the feed catalog)."""

    __tablename__ = "intelligence_items"
    __table_args__ = (
        UniqueConstraint("source", "item_key"),
        CheckConstraint("url ~* '^https?://'", name="url_scheme"),
        CheckConstraint(f"category IN {CATEGORY_VALUES}", name="category"),
        CheckConstraint("length(content_hash) = 64", name="content_hash_length"),
        CheckConstraint("length(dedup_key) = 64", name="dedup_key_length"),
        Index("ix_intelligence_items_sort_at", "sort_at"),
        Index("ix_intelligence_items_dedup_key", "dedup_key"),
        Index("ix_intelligence_items_cve_ids", "cve_ids", postgresql_using="gin"),
        Index("ix_intelligence_items_search_vector", "search_vector", postgresql_using="gin"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(32))
    # The feed's stable identifier for the item (guid/id), or its link.
    item_key: Mapped[str] = mapped_column(String(512))
    url: Mapped[str] = mapped_column(String(2048))
    # SHA-256 of the normalized URL: the same story from several feeds is shown once.
    dedup_key: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(Text)
    # Plain-text excerpt, stored only when the feed's terms permit it.
    summary: Mapped[str | None] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(16))
    published_at: Mapped[datetime | None]
    source_updated_at: Mapped[datetime | None]
    # Publication time, or first collection time when the feed gives none (for ordering).
    sort_at: Mapped[datetime]
    cve_ids: Mapped[list[str]] = mapped_column(ARRAY(String(32)), server_default=text("'{}'"))
    search_vector: Mapped[object | None] = mapped_column(TSVECTOR)
    content_hash: Mapped[str] = mapped_column(String(64))
    first_seen_at: Mapped[datetime] = mapped_column(server_default=func.now())
    last_fetched_at: Mapped[datetime]
    last_changed_at: Mapped[datetime]
