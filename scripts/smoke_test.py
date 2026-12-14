"""Smoke-test a running local stack (``make up``) end to end, using only the standard library.

Checks API readiness, the web app, sign-up/sign-in through the web proxy, the
scheduler -> broker -> worker heartbeat, the vulnerability catalog and intelligence
source status endpoints, sign-out and cross-origin rejection. It does not require any
source to have been synchronized (CI runs with ingestion disabled).
Creates one throwaway account. Only for local stacks; never point it at production.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from typing import Any


class SmokeTestError(Exception):
    pass


class Client:
    def __init__(self, base_url: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any]:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(  # noqa: S310 - URL comes from the operator's arguments
            f"{self.base_url}{path}", data=data, method=method, headers=headers or {}
        )
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            with self.opener.open(request, timeout=10) as response:
                return response.status, _decode(response.read())
        except urllib.error.HTTPError as error:
            return error.code, _decode(error.read())


def _decode(raw: bytes) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return raw.decode(errors="replace")


Response = tuple[int, Any]


def expect(step: str, response: Response, expected: int) -> Any:
    status, body = response
    if status != expected:
        raise SmokeTestError(f"{step}: expected HTTP {expected}, got {status}: {body!r}")
    print(f"ok   {step}")
    return body


def wait_for(step: str, timeout: float, check: Callable[[], bool]) -> None:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            if check():
                print(f"ok   {step}")
                return
        except (urllib.error.URLError, ConnectionError, TimeoutError) as error:
            last_error = error
        time.sleep(2)
    raise SmokeTestError(f"{step}: not satisfied within {timeout:.0f}s (last error: {last_error})")


def run(api_url: str, web_url: str, timeout: float) -> None:
    api, web = Client(api_url), Client(web_url)

    def api_ready() -> bool:
        return api.request("GET", "/health/ready")[0] == 200

    def worker_ok() -> bool:
        status, body = web.request("GET", "/api/v1/system/status")
        return status == 200 and body["worker"]["status"] == "ok"

    wait_for("API readiness (database at head, Redis reachable)", timeout, api_ready)
    expect("web serves the sign-in page", web.request("GET", "/login"), 200)

    email = f"smoke-{uuid.uuid4().hex[:12]}@example.com"
    credentials = {"email": email, "password": f"smoke-{uuid.uuid4().hex}"}
    response = web.request("POST", "/api/v1/auth/register", credentials)
    if response[0] == 403:
        raise SmokeTestError("registration is disabled; set TI_REGISTRATION_ENABLED=true")
    expect("register through the web proxy", response, 201)
    expect("sign in", web.request("POST", "/api/v1/auth/login", credentials), 200)
    me = expect("session cookie authenticates", web.request("GET", "/api/v1/auth/me"), 200)
    if me.get("email") != email:
        raise SmokeTestError(f"unexpected user: {me!r}")

    wait_for("scheduler -> broker -> worker heartbeat", timeout, worker_ok)

    catalog = expect(
        "vulnerability catalog responds",
        web.request("GET", "/api/v1/vulnerabilities?page_size=5"),
        200,
    )
    if not isinstance(catalog.get("total"), int) or not isinstance(catalog.get("items"), list):
        raise SmokeTestError(f"unexpected catalog response: {catalog!r}")
    sources = expect(
        "intelligence source status responds",
        web.request("GET", "/api/v1/intelligence/sources"),
        200,
    )
    nvd = next((source for source in sources if source.get("source") == "nvd"), None)
    if nvd is None or nvd.get("freshness") not in {"fresh", "stale", "unknown"}:
        raise SmokeTestError(f"unexpected source status: {sources!r}")
    print(
        f"info NVD enabled={nvd['enabled']} status={nvd['status']} "
        f"freshness={nvd['freshness']} records={nvd['record_count']}"
    )

    cross_site = {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}
    expect(
        "cross-origin POST is rejected",
        web.request("POST", "/api/v1/auth/logout", headers=cross_site),
        403,
    )
    expect("sign out", web.request("POST", "/api/v1/auth/logout"), 204)
    expect("session is revoked", web.request("GET", "/api/v1/auth/me"), 401)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api-url", default="http://127.0.0.1:8000")
    parser.add_argument("--web-url", default="http://127.0.0.1:3000")
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()
    try:
        run(args.api_url, args.web_url, args.timeout)
    except SmokeTestError as error:
        print(f"FAIL {error}", file=sys.stderr)
        return 1
    print("Smoke test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
