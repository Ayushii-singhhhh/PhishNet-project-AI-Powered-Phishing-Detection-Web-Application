"""HTTP API: rate limits, headers, bulk export and history."""

from __future__ import annotations

import csv
import io

import pytest
from fastapi.testclient import TestClient

from app import main, scanner


@pytest.fixture
def client(web, monkeypatch: pytest.MonkeyPatch, tmp_path):
    for name in ("RENDER", "CLIENT_IP_HEADER", "SITE_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PHISHNET_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("PHISHNET_API_KEYS", "secret")
    main._rate_buckets.clear()
    with TestClient(main.app) as test_client:
        yield test_client


def scan_codes(client: TestClient, headers: list[dict]) -> list[int]:
    return [
        client.post("/api/scan", json={"url": "https://example.com"}, headers=h).status_code
        for h in headers
    ]


def test_fake_forwarded_header_does_not_bypass_the_limit(client) -> None:
    codes = scan_codes(client, [{"X-Forwarded-For": f"1.2.3.{i}"} for i in range(10)])
    assert codes == [200] * 8 + [429] * 2


def test_visitors_on_render_are_limited_separately(client, monkeypatch) -> None:
    monkeypatch.setenv("RENDER", "true")
    assert scan_codes(client, [{"True-Client-IP": "9.9.9.9"}] * 9)[-1] == 429
    assert scan_codes(client, [{"True-Client-IP": "8.8.8.8"}]) == [200]


def test_one_ipv6_network_shares_a_limit(client, monkeypatch) -> None:
    monkeypatch.setenv("CLIENT_IP_HEADER", "true-client-ip")
    codes = scan_codes(client, [{"True-Client-IP": f"2606:4700:1:2::{i}"} for i in range(1, 10)])
    assert codes[-1] == 429


def test_old_rate_limit_entries_are_freed(client, monkeypatch) -> None:
    monkeypatch.setattr(main, "_RATE_SWEEP_SIZE", 3)
    for i in range(3):
        main._rate_buckets[f"old-{i}"].append(-1000.0)
    main._check_rate_limit("new")
    assert set(main._rate_buckets) == {"new"}


@pytest.mark.parametrize("path", ["/api/health", "/robots.txt", "/api/report/missing"])
def test_security_headers(client, path: str) -> None:
    headers = client.get(path).headers
    assert headers["X-Frame-Options"] == "DENY"
    assert "script-src 'self'" in headers["Content-Security-Policy"]


def test_other_sites_cannot_send_credentials(client) -> None:
    headers = client.get("/api/health", headers={"Origin": "http://localhost:3000"}).headers
    assert "access-control-allow-credentials" not in headers


def test_bulk_csv_neutralises_formulas(client) -> None:
    response = client.post(
        "/api/bulk?format=csv",
        json={"urls": ['=HYPERLINK("http://evil")', "@SUM(1)", "https://example.com"]},
        headers={"X-API-Key": "secret"},
    )
    rows = list(csv.reader(io.StringIO(response.text)))[1:]
    assert [r[0][:2] for r in rows] == ["'=", "'@", "ht"]


def test_bulk_does_not_leak_internal_errors(client, monkeypatch) -> None:
    def explode(_url):
        raise RuntimeError("secret path C:/internal")

    monkeypatch.setattr(scanner, "scan", explode)
    body = client.post(
        "/api/bulk", json={"urls": ["https://a.com"]}, headers={"X-API-Key": "secret"}
    ).json()
    assert body["results"][0]["error"] == "This link could not be checked."


def test_bulk_needs_a_key(client) -> None:
    assert client.post("/api/bulk", json={"urls": []}).status_code == 401


def test_report_and_history_round_trip(client) -> None:
    mine = {"X-Client-Id": "a" * 20}
    report = client.post("/api/scan", json={"url": "https://example.com/?t=1"}, headers=mine).json()
    assert client.get(f"/api/report/{report['id']}").json() == report
    assert [i["id"] for i in client.get("/api/history", headers=mine).json()["items"]] == [report["id"]]
    assert client.get("/api/history", headers={"X-Client-Id": "b" * 20}).json() == {"items": []}


def test_model_metrics_describe_phishing(client) -> None:
    assert client.get("/api/model-info").json()["positive_class"] == "phishing"
