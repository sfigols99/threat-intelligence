"""Load synthetic intelligence data into a disposable stack for end-to-end tests.

Runs inside the worker container (the application package is installed there):

    docker compose exec -T -e TI_E2E_SEED=1 worker python - < scripts/seed_e2e_data.py

Data flows through the real synchronization engine and page stores, with in-memory
fixture connectors instead of network sources: runs, checkpoints, statistics and
freshness are recorded exactly as for real sources, and no request leaves the stack.

Safety: refuses unless TI_E2E_SEED=1, outside production, and only when the catalog
contains nothing but this script's own synthetic records (CVE-2099-*), so it can never
mix test data into a real catalog. Every identifier uses the year 2099, every host the
reserved .example domain, and every text says it is synthetic.
"""

import os
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select

from threat_intelligence.config import get_settings
from threat_intelligence.db import create_db_engine, create_session_factory
from threat_intelligence.exploitation.domain import EpssRecord
from threat_intelligence.ingestion.connector import SourcePage, SyncWindow
from threat_intelligence.ingestion.engine import SyncOptions, synchronize_source
from threat_intelligence.ingestion.models import RunTrigger
from threat_intelligence.ingestion.sources.kev import normalize_entry
from threat_intelligence.ingestion.sources.nvd import normalize_item
from threat_intelligence.ingestion.storage import (
    store_epss_page,
    store_feed_page,
    store_kev_page,
    store_vulnerability_page,
)
from threat_intelligence.intelligence.domain import Category, FeedItemRecord
from threat_intelligence.vulnerabilities.models import Vulnerability

NOW = datetime.now(UTC)
PREFIX = "CVE-2099-"


def refuse(reason: str) -> None:
    sys.stderr.write(f"Refusing to seed end-to-end data: {reason}\n")
    raise SystemExit(2)


@dataclass
class FixtureConnector:
    """Serves one fixed page for any window, like a snapshot source."""

    name: str
    page: SourcePage[Any]
    display_name: str = "End-to-end fixture"
    attribution: str = "Synthetic end-to-end test data."
    terms_url: str = "https://example.org/terms"
    max_window: timedelta = timedelta(days=36_500)
    window_overlap: timedelta = timedelta(0)

    def fetch_page(self, window: SyncWindow, start_index: int) -> SourcePage[Any]:
        return self.page

    def close(self) -> None:
        return None


def nvd_item(
    number: int,
    *,
    days_ago: float,
    description: str,
    score: float | None,
    severity: str | None,
    cpe: str,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    cve_id = f"{PREFIX}{number}"
    published = NOW - timedelta(days=days_ago)
    stamp = published.strftime("%Y-%m-%dT%H:%M:%S.000")
    metrics: dict[str, Any] = {}
    if score is not None:
        metrics["cvssMetricV31"] = [
            {
                "source": "nvd@nist.gov",
                "type": "Primary",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseScore": score,
                    "baseSeverity": severity,
                },
            }
        ]
    return {
        "cve": {
            "id": cve_id,
            "sourceIdentifier": "cna@vendor.example",
            "published": stamp,
            "lastModified": stamp,
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": f"[Synthetic test data] {description}"}],
            "metrics": metrics,
            "weaknesses": [
                {"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-89"}]}
            ],
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "OR",
                            "negate": False,
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": cpe,
                                    "versionStartIncluding": "2.0",
                                    "versionEndExcluding": "2.4.7",
                                }
                            ],
                        }
                    ]
                }
            ],
            "references": [
                {
                    "url": f"https://advisories.vendor.example/{cve_id}",
                    "source": "cna@vendor.example",
                    "tags": tags or ["Vendor Advisory"],
                }
            ],
        }
    }


def main() -> None:
    if os.environ.get("TI_E2E_SEED") != "1":
        refuse("set TI_E2E_SEED=1 to confirm this stack is disposable")
    settings = get_settings()
    if settings.is_production:
        refuse("TI_ENVIRONMENT is production")
    engine = create_db_engine(settings.database_url.get_secret_value())
    session_factory = create_session_factory(engine)
    with session_factory() as db:
        foreign = db.scalar(
            select(func.count())
            .select_from(Vulnerability)
            .where(Vulnerability.canonical_id.not_like(f"{PREFIX}%"))
        )
    if foreign:
        refuse("the catalog already contains records that this script did not create")

    vulnerabilities = [
        nvd_item(
            7101,
            days_ago=0.2,
            description="SQL injection in the Example Widget Server admin console allows remote attackers to read data.",
            score=9.8,
            severity="CRITICAL",
            cpe="cpe:2.3:a:example_vendor:widget_server:*:*:*:*:*:*:*:*",
            tags=["Vendor Advisory", "Patch"],
        ),
        nvd_item(
            7102,
            days_ago=2,
            description="Prototype pollution in the example-merge package for Node.js.",
            score=7.5,
            severity="HIGH",
            cpe="cpe:2.3:a:example_org:example_merge:*:*:*:*:*:node.js:*:*",
        ),
        nvd_item(
            7103,
            days_ago=4,
            description="Cross-site scripting in the Example Portal search page.",
            score=5.4,
            severity="MEDIUM",
            cpe="cpe:2.3:a:example_vendor:example_portal:*:*:*:*:*:*:*:*",
            tags=["Exploit"],
        ),
        nvd_item(
            7104,
            days_ago=10,
            description="Awaiting analysis: denial of service in the Example Gateway.",
            score=None,
            severity=None,
            cpe="cpe:2.3:o:example_networks:example_gateway_os:*:*:*:*:*:*:*:*",
        ),
    ]
    kev_entries = [
        {
            "cveID": f"{PREFIX}7101",
            "vendorProject": "Example Vendor",
            "product": "Widget Server",
            "vulnerabilityName": "Example Vendor Widget Server SQL Injection Vulnerability",
            "dateAdded": NOW.date().isoformat(),
            "shortDescription": "[Synthetic test data] SQL injection in the admin console.",
            "requiredAction": "Apply mitigations per vendor instructions or discontinue use of the product.",
            "dueDate": (NOW + timedelta(days=21)).date().isoformat(),
            "knownRansomwareCampaignUse": "Known",
            "notes": "https://advisories.vendor.example/2099/7101",
            "cwes": ["CWE-89"],
        }
    ]
    feed_items = (
        FeedItemRecord(
            source="e2e_fixture_feed",
            item_key="e2e-advisory-7101",
            url="https://advisories.vendor.example/2099/7101",
            title="[Synthetic] Example Widget Server exploited in the wild (CVE-2099-7101)",
            summary="Synthetic end-to-end test item. Apply the vendor's mitigations.",
            category=Category.ADVISORY,
            published_at=NOW - timedelta(hours=3),
            source_updated_at=None,
            cve_ids=(f"{PREFIX}7101",),
        ),
    )

    def run(name: str, records: Any, store: Any, **page: Any) -> None:
        result = synchronize_source(
            engine=engine,
            session_factory=session_factory,
            connector=FixtureConnector(name, SourcePage(records=tuple(records), **page)),
            options=SyncOptions(
                trigger=RunTrigger.MANUAL,
                initial_window=timedelta(days=30),
                budget_seconds=120,
            ),
            store=store,
        )
        print(f"{name}: {result.status}, {result.counters.processed} processed")
        if result.status not in {"succeeded", "partially_succeeded"}:
            raise SystemExit(1)

    run("nvd", [normalize_item(item) for item in vulnerabilities], store_vulnerability_page)
    run(
        "cisa_kev",
        [normalize_entry(entry, "2099.01.01") for entry in kev_entries],
        store_kev_page,
        complete_snapshot=False,
    )
    run(
        "epss",
        [EpssRecord(f"{PREFIX}7101", Decimal("0.91"), Decimal("0.995"), NOW.date())],
        store_epss_page,
    )
    run("e2e_fixture_feed", feed_items, store_feed_page)
    engine.dispose()


main()
