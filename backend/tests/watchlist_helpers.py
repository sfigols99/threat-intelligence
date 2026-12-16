"""Catalog fixtures with CPE applicability for watchlist tests."""

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from tests.ingestion_helpers import make_item
from threat_intelligence.ingestion.sources.nvd import normalize_item
from threat_intelligence.vulnerabilities.store import upsert_source_vulnerability

NOW = datetime.now(UTC)


def cpe_match(criteria: str, *, vulnerable: bool = True) -> dict[str, Any]:
    return {"vulnerable": vulnerable, "criteria": criteria}


def item_with_products(
    cve_id: str,
    matches: list[dict[str, Any]],
    *,
    description: str = "Synthetic test vulnerability.",
    published: datetime | None = None,
    negate: bool = False,
) -> dict[str, Any]:
    item = make_item(
        cve_id,
        description=description,
        published=published or NOW - timedelta(days=2),
        last_modified=published or NOW - timedelta(days=1),
    )
    item["cve"]["configurations"] = [
        {"nodes": [{"operator": "OR", "negate": negate, "cpeMatch": matches}]}
    ]
    return item


def store_catalog(db: Session) -> None:
    """Five vulnerabilities covering every matching rule."""
    items = [
        item_with_products(
            "CVE-2099-2001",
            [cpe_match("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")],
            description="Request smuggling in the Apache HTTP Server.",
        ),
        item_with_products(
            "CVE-2099-2002",
            [cpe_match("cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*")],
            published=NOW - timedelta(days=30),
        ),
        item_with_products(
            "CVE-2099-2003",
            [cpe_match("cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*")],
            description="Prototype pollution in lodash.",
        ),
        # Apache appears only as a platform (vulnerable = false): not affected.
        item_with_products(
            "CVE-2099-2004",
            [
                cpe_match("cpe:2.3:a:example:plugin:*:*:*:*:*:*:*:*"),
                cpe_match("cpe:2.3:a:apache:http_server:-:*:*:*:*:*:*:*", vulnerable=False),
            ],
            description="Cross-site scripting in a log4j viewer plugin.",
        ),
        # A negated node excludes the product: not affected.
        item_with_products(
            "CVE-2099-2005",
            [cpe_match("cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*")],
            negate=True,
        ),
    ]
    for item in items:
        upsert_source_vulnerability(db, normalize_item(item), NOW)
    db.commit()
