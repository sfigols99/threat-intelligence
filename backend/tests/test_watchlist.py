"""Technology watchlists: management, validation, isolation, matching and statistics."""

import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from tests.helpers import TRUSTED_ORIGIN, ClientFactory, register_and_login
from tests.watchlist_helpers import store_catalog
from threat_intelligence.vulnerabilities.models import VulnerabilityAffectedProduct
from threat_intelligence.watchlists import service
from threat_intelligence.watchlists.technologies import like_pattern

WATCHLIST = "/api/v1/watchlist"
CATALOG = "/api/v1/vulnerabilities"
TECHNOLOGIES = "/api/v1/technologies"


@pytest.fixture
def alice(client_factory: ClientFactory) -> TestClient:
    client = client_factory()
    register_and_login(client, "alice@example.com")
    return client


@pytest.fixture
def bob(client_factory: ClientFactory) -> TestClient:
    client = client_factory()
    register_and_login(client, "bob@example.com")
    return client


@pytest.fixture
def catalog(db: Session) -> None:
    store_catalog(db)


def _add(client: TestClient, **entry: str) -> dict[str, Any]:
    response = client.post(WATCHLIST, json=entry)
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def _ids(response: Any) -> list[str]:
    assert response.status_code == 200, response.text
    return sorted(item["canonical_id"] for item in response.json()["items"])


# --- Management and validation ----------------------------------------------------------


def test_add_list_and_remove_entries(alice: TestClient, catalog: None) -> None:
    vendor = _add(alice, kind="vendor", vendor=" Apache ")
    keyword = _add(alice, kind="keyword", keyword="  log4j   viewer ")

    assert (vendor["vendor"], vendor["match_type"]) == ("apache", "identifier")
    assert (keyword["keyword"], keyword["match_type"]) == ("log4j viewer", "text")
    entries = alice.get(WATCHLIST).json()["entries"]
    assert [entry["id"] for entry in entries] == [vendor["id"], keyword["id"]]

    assert alice.delete(f"{WATCHLIST}/{vendor['id']}").status_code == 204
    assert [entry["id"] for entry in alice.get(WATCHLIST).json()["entries"]] == [keyword["id"]]
    assert alice.delete(f"{WATCHLIST}/{vendor['id']}").status_code == 404


@pytest.mark.parametrize(
    "payload",
    [
        {"kind": "vendor"},
        {"kind": "vendor", "vendor": "apache", "product": "http_server"},
        {"kind": "product", "vendor": "apache"},
        {"kind": "ecosystem", "vendor": "apache"},
        {"kind": "keyword", "keyword": "x"},
        {"kind": "keyword", "keyword": "x" * 101},
        {"kind": "keyword", "keyword": "bad\x00word"},
        {"kind": "vendor", "vendor": "two words"},
        {"kind": "unknown", "vendor": "apache"},
        {"kind": "vendor", "vendor": "apache", "user_id": str(uuid.uuid4())},
    ],
)
def test_invalid_entries_are_rejected(alice: TestClient, payload: dict[str, str]) -> None:
    response = alice.post(WATCHLIST, json=payload)

    assert response.status_code == 422
    assert "bad\x00word" not in response.text


def test_duplicates_and_limit(alice: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _add(alice, kind="keyword", keyword="Log4j")
    duplicate = alice.post(WATCHLIST, json={"kind": "keyword", "keyword": "log4J"})
    assert (duplicate.status_code, duplicate.json()["detail"]) == (409, "Already in your watchlist")

    monkeypatch.setattr(service, "MAX_ENTRIES_PER_USER", 2)
    _add(alice, kind="vendor", vendor="apache")
    full = alice.post(WATCHLIST, json={"kind": "vendor", "vendor": "lodash"})
    assert (full.status_code, full.json()["detail"]) == (409, "Watchlist limit reached")


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", WATCHLIST),
        ("post", WATCHLIST),
        ("delete", f"{WATCHLIST}/{uuid.uuid4()}"),
        ("get", f"{TECHNOLOGIES}?q=apache"),
    ],
)
def test_watchlist_requires_authentication(client: TestClient, method: str, path: str) -> None:
    kwargs: dict[str, Any] = {"json": {"kind": "vendor", "vendor": "x"}} if method == "post" else {}
    assert getattr(client, method)(path, **kwargs).status_code == 401


def test_cross_site_changes_are_rejected(alice: TestClient) -> None:
    response = alice.post(
        WATCHLIST,
        json={"kind": "vendor", "vendor": "apache"},
        headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"},
    )
    assert response.status_code == 403
    allowed = alice.post(
        WATCHLIST,
        json={"kind": "vendor", "vendor": "apache"},
        headers={"Origin": TRUSTED_ORIGIN, "Sec-Fetch-Site": "same-site"},
    )
    assert allowed.status_code == 201


# --- Isolation ---------------------------------------------------------------------------


def test_users_see_and_change_only_their_own_entries(
    alice: TestClient, bob: TestClient, catalog: None
) -> None:
    entry = _add(alice, kind="vendor", vendor="apache")

    assert bob.get(WATCHLIST).json()["entries"] == []
    # Another user's identifier behaves exactly like a missing one.
    response = bob.delete(f"{WATCHLIST}/{entry['id']}")
    assert (response.status_code, response.json()) == (404, {"detail": "Entry not found"})
    assert [e["id"] for e in alice.get(WATCHLIST).json()["entries"]] == [entry["id"]]
    # Bob may follow the same technology independently.
    assert _add(bob, kind="vendor", vendor="apache")["id"] != entry["id"]


def test_matches_use_only_the_callers_watchlist(
    alice: TestClient, bob: TestClient, catalog: None
) -> None:
    _add(alice, kind="vendor", vendor="apache")

    assert _ids(alice.get(CATALOG, params={"watchlist": "true"})) == [
        "CVE-2099-2001",
        "CVE-2099-2002",
    ]
    assert _ids(bob.get(CATALOG, params={"watchlist": "true"})) == []
    assert alice.get(f"{CATALOG}/CVE-2099-2001").json()["watchlist_matches"] != []
    assert bob.get(f"{CATALOG}/CVE-2099-2001").json()["watchlist_matches"] == []
    bob_items = bob.get(CATALOG).json()["items"]
    assert not any(item["watchlist_match"] for item in bob_items)


def test_guessed_and_malformed_entry_ids(alice: TestClient) -> None:
    assert alice.delete(f"{WATCHLIST}/{uuid.uuid4()}").status_code == 404
    assert alice.delete(f"{WATCHLIST}/not-a-uuid").status_code == 422


# --- Matching ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        # Platform (vulnerable = false) and negated entries never match.
        ({"kind": "vendor", "vendor": "apache"}, ["CVE-2099-2001", "CVE-2099-2002"]),
        (
            {"kind": "product", "vendor": "apache", "product": "http_server"},
            ["CVE-2099-2001"],
        ),
        ({"kind": "product", "vendor": "lodash", "product": "http_server"}, []),
        ({"kind": "ecosystem", "ecosystem": "node.js"}, ["CVE-2099-2003"]),
        ({"kind": "keyword", "keyword": "log4j"}, ["CVE-2099-2004"]),
        ({"kind": "keyword", "keyword": "http server"}, ["CVE-2099-2001"]),
    ],
)
def test_catalog_watchlist_filter(
    alice: TestClient, catalog: None, entry: dict[str, str], expected: list[str]
) -> None:
    _add(alice, **entry)

    assert _ids(alice.get(CATALOG, params={"watchlist": "true"})) == expected
    flagged = sorted(
        item["canonical_id"]
        for item in alice.get(CATALOG).json()["items"]
        if item["watchlist_match"]
    )
    assert flagged == expected


def test_an_empty_watchlist_matches_nothing(alice: TestClient, catalog: None) -> None:
    response = alice.get(CATALOG, params={"watchlist": "true"})
    assert response.json()["total"] == 0


def test_detail_reports_evidence_and_match_type(alice: TestClient, catalog: None) -> None:
    vendor = _add(alice, kind="vendor", vendor="apache")
    keyword = _add(alice, kind="keyword", keyword="smuggling")
    _add(alice, kind="ecosystem", ecosystem="node.js")

    detail = alice.get(f"{CATALOG}/CVE-2099-2001").json()

    assert detail["watchlist_match"] is True
    matches = {match["entry_id"]: match for match in detail["watchlist_matches"]}
    assert set(matches) == {vendor["id"], keyword["id"]}
    assert matches[vendor["id"]]["match_type"] == "identifier"
    assert matches[vendor["id"]]["evidence"] == "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"
    assert (matches[keyword["id"]]["match_type"], matches[keyword["id"]]["evidence"]) == (
        "text",
        "smuggling",
    )


def test_target_software_is_parsed_from_cpe(db: Session, catalog: None) -> None:
    values = set(db.scalars(select(VulnerabilityAffectedProduct.target_software)))
    assert values == {None, "node.js"}


# --- Statistics and technology search ----------------------------------------------------


def test_entry_statistics(alice: TestClient, catalog: None) -> None:
    _add(alice, kind="vendor", vendor="apache")
    _add(alice, kind="keyword", keyword="lodash")
    _add(alice, kind="product", vendor="nobody", product="nothing")

    entries = {
        (entry["kind"], entry["vendor"] or entry["keyword"]): entry
        for entry in alice.get(WATCHLIST).json()["entries"]
    }
    apache = entries[("vendor", "apache")]
    # CVE-2099-2002 was published 30 days ago: matched, but not new.
    assert (apache["matching_vulnerabilities"], apache["new_last_7_days"]) == (2, 1)
    assert entries[("keyword", "lodash")]["matching_vulnerabilities"] == 1
    assert entries[("product", "nobody")]["matching_vulnerabilities"] == 0


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"q": "apache", "kind": "vendor"}, [("apache", None, None, 2)]),
        (
            {"q": "http serv", "kind": "product"},
            [("apache", "http_server", None, 1)],
        ),
        (
            {"q": "apache", "kind": "product"},
            [("apache", "http_server", None, 1), ("apache", "tomcat", None, 1)],
        ),
        ({"q": "node", "kind": "ecosystem"}, [(None, None, "node.js", 1)]),
        # LIKE wildcards in the input match literally.
        ({"q": "%%", "kind": "vendor"}, []),
        ({"q": "a_c", "kind": "vendor"}, []),
    ],
)
def test_technology_search(
    alice: TestClient, catalog: None, params: dict[str, str], expected: list[tuple[Any, ...]]
) -> None:
    response = alice.get(TECHNOLOGIES, params=params)

    assert response.status_code == 200, response.text
    assert [
        (item["vendor"], item["product"], item["ecosystem"], item["vulnerability_count"])
        for item in response.json()
    ] == expected


@pytest.mark.parametrize(
    "params", [{"q": "a"}, {"q": "apache", "kind": "keyword"}, {"q": "apache", "limit": "51"}]
)
def test_invalid_technology_queries(alice: TestClient, params: dict[str, str]) -> None:
    assert alice.get(TECHNOLOGIES, params=params).status_code == 422


def test_like_pattern_escapes_wildcards() -> None:
    assert like_pattern(" HTTP server ") == "%http\\_server%"
    assert like_pattern("50%_\\") == "%50\\%\\_\\\\%"
