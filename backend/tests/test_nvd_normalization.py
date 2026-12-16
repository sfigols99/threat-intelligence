"""NVD record normalization: field mapping, unknown values and malformed input."""

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import pytest

from tests.ingestion_helpers import fixture_item, make_item
from threat_intelligence.ingestion.sources.nvd import (
    RecordValidationError,
    format_timestamp,
    normalize_item,
    parse_cpe23,
)
from threat_intelligence.vulnerabilities.domain import (
    AssessorType,
    CvssVersion,
    Severity,
    content_hash,
)


def test_full_record_is_normalized_with_provenance() -> None:
    record = normalize_item(fixture_item("cve_full"))

    assert record.source == "nvd"
    assert record.canonical_id == record.cve_id == record.source_record_id == "CVE-2099-0001"
    assert record.source_url == "https://nvd.nist.gov/vuln/detail/CVE-2099-0001"
    assert record.source_status == "Analyzed"
    assert record.assigner == "security@example-vendor.test"
    assert record.is_rejected is False
    # English description only; the NUL character is removed.
    assert record.description is not None
    assert record.description.startswith("SQL injection in the Example Widget Server")
    assert "\x00" not in record.description
    # NVD timestamps carry no offset and are UTC.
    assert record.published_at == datetime(2099, 1, 10, 15, 15, 8, 427000, tzinfo=UTC)
    assert record.last_modified_at == datetime(2099, 2, 1, 9, 30, 0, 120000, tzinfo=UTC)
    # NVD has no titles: unknown, not invented.
    assert record.title is None


def test_all_cvss_versions_and_assessors_are_preserved() -> None:
    metrics = normalize_item(fixture_item("cve_full")).cvss_metrics

    summary = [
        (m.version, m.assessor, m.assessor_type, m.base_score, m.base_severity) for m in metrics
    ]
    assert summary == [
        (
            CvssVersion.V4_0,
            "security@example-vendor.test",
            AssessorType.SECONDARY,
            Decimal("8.7"),
            Severity.HIGH,
        ),
        (CvssVersion.V3_1, "nvd@nist.gov", AssessorType.PRIMARY, Decimal("9.8"), Severity.CRITICAL),
        (
            CvssVersion.V3_1,
            "security@example-vendor.test",
            AssessorType.SECONDARY,
            Decimal("4.9"),
            Severity.MEDIUM,
        ),
        (CvssVersion.V3_0, "nvd@nist.gov", AssessorType.PRIMARY, Decimal("9.8"), Severity.CRITICAL),
        # CVSS v2 severity is read from outside cvssData.
        (CvssVersion.V2_0, "nvd@nist.gov", AssessorType.PRIMARY, Decimal("7.5"), Severity.HIGH),
    ]
    nvd_v31 = metrics[1]
    assert nvd_v31.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert nvd_v31.exploitability_score == Decimal("3.9")
    assert nvd_v31.impact_score == Decimal("5.9")
    # A score without exploitability/impact subscores keeps them unknown.
    assert metrics[0].exploitability_score is None


def test_weaknesses_keep_assessor_and_drop_invalid_values() -> None:
    weaknesses = normalize_item(fixture_item("cve_full")).weaknesses

    assert [(w.cwe_id, w.assessor, w.assessor_type) for w in weaknesses] == [
        ("CWE-89", "nvd@nist.gov", AssessorType.PRIMARY),
        ("CWE-89", "security@example-vendor.test", AssessorType.SECONDARY),
        ("NVD-CWE-noinfo", "security@example-vendor.test", AssessorType.SECONDARY),
    ]


def test_configurations_are_flattened_without_losing_structure() -> None:
    products = normalize_item(fixture_item("cve_full")).affected_products

    assert len(products) == 3
    first, second, platform = products
    assert (first.configuration_index, first.configuration_operator) == (0, "AND")
    assert (first.node_index, first.node_operator, first.node_negate) == (0, "OR", False)
    assert first.vulnerable is True
    assert (first.part, first.vendor, first.product, first.version) == (
        "a",
        "example_vendor",
        "widget_server",
        "*",
    )
    assert first.version_start_including == "2.0.0"
    assert first.version_end_excluding == "2.4.7"
    assert first.version_end_including is None
    assert first.match_criteria_id == "11111111-2222-3333-4444-555555555555"
    # Escaped colons stay inside the product component.
    assert second.product == "widget\\:server_plus"
    assert second.version == "3.0"
    assert (platform.node_index, platform.vulnerable, platform.part) == (1, False, "o")


def test_references_skip_non_http_urls() -> None:
    references = normalize_item(fixture_item("cve_full")).references

    assert [(r.url, r.assessor, r.tags) for r in references] == [
        (
            "https://advisories.example-vendor.test/2099/0001",
            "security@example-vendor.test",
            ("Vendor Advisory", "Patch"),
        ),
        ("http://www.example.org/archive/widget-sqli.txt", "cve@example.org", ()),
    ]


def test_raw_payload_is_preserved_except_nul_characters() -> None:
    item = fixture_item("cve_full")

    record = normalize_item(item)

    assert record.raw["references"][2]["url"] == "javascript:alert(document.cookie)"
    assert "\x00" not in record.raw["descriptions"][0]["value"]
    assert record.raw["descriptions"][1]["lang"] == "es"
    assert record.content_hash == content_hash(record.raw)
    assert len(record.content_hash) == 64


def test_minimal_record_keeps_missing_values_unknown() -> None:
    record = normalize_item(fixture_item("cve_minimal"))

    assert record.cvss_metrics == ()
    assert record.weaknesses == ()
    assert record.references == ()
    assert record.affected_products == ()
    assert record.source_status == "Awaiting Analysis"


def test_record_without_dates_or_english_description_is_accepted_as_unknown() -> None:
    item = fixture_item("cve_minimal")
    del item["cve"]["published"]
    del item["cve"]["lastModified"]
    item["cve"]["descriptions"] = [{"lang": "fr", "value": "Description en français."}]

    record = normalize_item(item)

    assert record.published_at is None
    assert record.last_modified_at is None
    assert record.description is None


def test_rejected_record_is_flagged() -> None:
    record = normalize_item(fixture_item("cve_rejected"))

    assert record.is_rejected is True
    assert record.source_status == "Rejected"


def test_timestamp_with_offset_is_converted_to_utc() -> None:
    item = make_item("CVE-2099-0100")
    item["cve"]["lastModified"] = "2099-01-01T02:00:00.000+02:00"

    assert normalize_item(item).last_modified_at == datetime(2099, 1, 1, 0, 0, tzinfo=UTC)


def _mutate(path: list[str | int], value: Any) -> dict[str, Any]:
    item = fixture_item("cve_full")
    target: Any = item["cve"]
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return item


@pytest.mark.parametrize(
    ("item", "expected_id", "reason_fragment"),
    [
        ("not an object", None, "no cve object"),
        ({"cve": "string"}, None, "no cve object"),
        ({"other": {}}, None, "no cve object"),
        (_mutate(["id"], "NOT-A-CVE"), None, "invalid field id"),
        (_mutate(["id"], 12345), None, "invalid field id"),
        (_mutate(["published"], 1700000000), "CVE-2099-0001", "invalid field published"),
        (_mutate(["lastModified"], "yesterday"), "CVE-2099-0001", "invalid field lastModified"),
        (
            _mutate(["metrics", "cvssMetricV31", 0, "cvssData", "baseScore"], 11.0),
            "CVE-2099-0001",
            "invalid field metrics.cvssMetricV31.0.cvssData.baseScore",
        ),
        (
            _mutate(["metrics", "cvssMetricV31", 0, "cvssData", "baseScore"], "high"),
            "CVE-2099-0001",
            "invalid field metrics",
        ),
        (_mutate(["descriptions"], "text"), "CVE-2099-0001", "invalid field descriptions"),
        (
            _mutate(["descriptions", 0, "value"], "x" * 100_001),
            "CVE-2099-0001",
            "invalid field descriptions.0.value",
        ),
        (_mutate(["references", 0, "url"], None), "CVE-2099-0001", "invalid field references"),
    ],
)
def test_malformed_records_are_rejected_without_echoing_content(
    item: Any, expected_id: str | None, reason_fragment: str
) -> None:
    with pytest.raises(RecordValidationError) as error:
        normalize_item(item)

    assert error.value.record_id == expected_id
    assert reason_fragment in error.value.reason
    # The reason never contains source content.
    assert "SQL injection" not in error.value.reason
    assert "xxxx" not in error.value.reason


def test_metric_with_unexpected_version_or_precision_is_skipped() -> None:
    item = fixture_item("cve_full")
    item["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]["version"] = "3.0"
    item["cve"]["metrics"]["cvssMetricV31"][1]["cvssData"]["baseScore"] = 4.95

    versions = [(m.version, m.base_score) for m in normalize_item(item).cvss_metrics]

    assert (CvssVersion.V3_1, Decimal("9.8")) not in versions
    assert (CvssVersion.V3_1, Decimal("4.9")) not in versions
    assert len(versions) == 3


def test_unknown_fields_are_ignored_but_kept_in_raw() -> None:
    item = fixture_item("cve_minimal")
    item["cve"]["futureField"] = {"nested": True}

    record = normalize_item(item)

    assert record.raw["futureField"] == {"nested": True}


@pytest.mark.parametrize(
    ("cpe", "expected"),
    [
        ("cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*", ("a", "vendor", "product", "1.0")),
        ("cpe:2.3:h:vendor:device:-:*:*:*:*:*:*:*", ("h", "vendor", "device", "-")),
        ("cpe:2.3:a:ven\\:dor:pro\\\\duct:*:*:*:*:*:*:*:*", ("a", "ven\\:dor", "pro\\\\duct", "*")),
        ("cpe:/a:vendor:product:1.0", (None, None, None, None)),
        ("cpe:2.3:a:vendor:product", (None, None, None, None)),
        ("cpe:2.3:x:vendor:product:1:*:*:*:*:*:*:*", (None, None, None, None)),
    ],
)
def test_parse_cpe23(cpe: str, expected: tuple[str | None, ...]) -> None:
    assert parse_cpe23(cpe) == expected


def test_format_timestamp_uses_explicit_utc_offset() -> None:
    value = datetime(2099, 1, 2, 3, 4, 5, 678901, tzinfo=UTC)

    assert format_timestamp(value) == "2099-01-02T03:04:05.678+00:00"


@pytest.mark.parametrize(
    ("cpe", "expected"),
    [
        ("cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*", "node.js"),
        ("cpe:2.3:a:vendor:a\\:b:*:*:*:*:*:wordpress:*:*", "wordpress"),
        ("cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*", None),
        ("cpe:2.3:a:vendor:product:*:*:*:*:*:-:*:*", None),
        ("cpe:2.3:a:too:few", None),
        ("not a cpe", None),
    ],
)
def test_cpe23_target_software(cpe: str, expected: str | None) -> None:
    from threat_intelligence.ingestion.sources.nvd import cpe23_target_software

    assert cpe23_target_software(cpe) == expected
