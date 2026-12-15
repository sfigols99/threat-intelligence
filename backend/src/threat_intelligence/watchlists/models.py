"""Watchlist entries. User-owned: every query filters by ``user_id`` (ADR 0003)."""

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import CheckConstraint, ForeignKey, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from threat_intelligence.db import Base


class WatchKind(StrEnum):
    # CPE vendor name, e.g. "apache".
    VENDOR = "vendor"
    # CPE vendor and product names, e.g. "apache" + "http_server".
    PRODUCT = "product"
    # CPE target software, the environment a product runs in, e.g. "node.js", "wordpress".
    ECOSYSTEM = "ecosystem"
    # Free text matched against descriptions and titles: a potential match only.
    KEYWORD = "keyword"


class WatchlistEntry(Base):
    __tablename__ = "watchlist_entries"
    __table_args__ = (
        UniqueConstraint("user_id", "key"),
        CheckConstraint("kind IN ('vendor', 'product', 'ecosystem', 'keyword')", name="kind"),
        CheckConstraint(
            "(kind = 'vendor' AND vendor IS NOT NULL AND product IS NULL"
            " AND ecosystem IS NULL AND keyword IS NULL)"
            " OR (kind = 'product' AND vendor IS NOT NULL AND product IS NOT NULL"
            " AND ecosystem IS NULL AND keyword IS NULL)"
            " OR (kind = 'ecosystem' AND ecosystem IS NOT NULL AND vendor IS NULL"
            " AND product IS NULL AND keyword IS NULL)"
            " OR (kind = 'keyword' AND keyword IS NOT NULL AND vendor IS NULL"
            " AND product IS NULL AND ecosystem IS NULL)",
            name="kind_fields",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(String(16))
    vendor: Mapped[str | None] = mapped_column(String(255))
    product: Mapped[str | None] = mapped_column(String(255))
    ecosystem: Mapped[str | None] = mapped_column(String(255))
    keyword: Mapped[str | None] = mapped_column(String(100))
    # Normalized identity, unique per user (prevents duplicates of the same technology).
    key: Mapped[str] = mapped_column(String(600))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
