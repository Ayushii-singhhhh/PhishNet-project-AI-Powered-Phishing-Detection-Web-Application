"""HTTP API: rate limits, headers, bulk export and history."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import re

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import db, main, scanner


@pytest.fixture
def client(web, monkeypatch: pytest.MonkeyPatch, tmp_path):
    for name in ("RENDER", "CLIENT_IP_HEADER", "SITE_URL", "DATABASE_URL", "CONTACT_EMAIL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PHISHNET_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("PHISHNET_API_KEYS", "secret")
    monkeypatch.setattr(db, "_retry_at", 0.0)
    monkeypatch.setattr(db, "_working", True)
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
    main._check_rate_limit("new", 8)
    assert set(main._rate_buckets) == {"scans:new"}


@pytest.mark.parametrize("path", ["/api/health", "/robots.txt", "/api/report/missing"])
def test_security_headers(client, path: str) -> None:
    headers = client.get(path).headers
    assert headers["X-Frame-Options"] == "DENY"
    assert "script-src 'self'" in headers["Content-Security-Policy"]


def test_huge_requests_are_refused(client) -> None:
    response = client.post("/api/scan", json={"url": "a" * main._MAX_REQUEST_BYTES})
    assert response.status_code == 413
    assert response.headers["X-Frame-Options"] == "DENY"


def test_huge_requests_are_not_read_to_the_end() -> None:
    parts_read = 0

    async def receive() -> dict:
        nonlocal parts_read
        parts_read += 1
        return {"type": "http.request", "body": b" " * 100_000, "more_body": True}

    async def read_everything(_scope, receive, _send) -> None:
        while True:
            await receive()

    with pytest.raises(HTTPException) as refused:
        asyncio.run(main.LimitRequestSize(read_everything)({"type": "http"}, receive, None))
    assert (refused.value.status_code, parts_read) == (413, 11)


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
    assert report.pop("saved") is True
    assert client.get(f"/api/report/{report['id']}").json() == report
    assert [i["id"] for i in client.get("/api/history", headers=mine).json()["items"]] == [report["id"]]
    assert client.get("/api/history", headers={"X-Client-Id": "b" * 20}).json() == {"items": []}


LIVE = {"Accept": "text/event-stream", "X-Client-Id": "a" * 20}


def test_live_progress_ends_with_the_saved_report(client) -> None:
    response = client.post("/api/scan", json={"url": "https://example.com"}, headers=LIVE)
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "no-store" in response.headers["cache-control"]
    events = [json.loads(e.removeprefix("data: ")) for e in response.text.split("\n\n") if e]
    assert {e["step"] for e in events[:-1]} == {"address", "lists", "age", "certificate", "page"}
    report = events[-1]["report"]
    assert report.pop("saved") is True
    assert client.get(f"/api/report/{report['id']}").json() == report
    assert len(client.get("/api/history", headers=LIVE).json()["items"]) == 1


def test_live_progress_has_the_same_limits(client) -> None:
    bad = client.post("/api/scan", json={"url": "mailto:a@b.com"}, headers=LIVE)
    assert bad.status_code == 422 and "http" in bad.json()["detail"]
    assert bad.json()["code"] == "not_web"
    assert scan_codes(client, [LIVE] * 8) == [200] * 7 + [429]


def test_cancelled_scan_is_not_saved(client) -> None:
    events = main._scan_events("https://example.com", "a" * 20)
    next(events)
    events.close()
    assert client.get("/api/history", headers=LIVE).json() == {"items": []}


def test_delete_one_check(client) -> None:
    mine, other = {"X-Client-Id": "a" * 20}, {"X-Client-Id": "b" * 20}
    ids = [
        client.post("/api/scan", json={"url": "https://example.com"}, headers=mine).json()["id"]
        for _ in range(2)
    ]
    path = f"/api/history/{ids[0]}"
    assert client.delete(path, headers=other).status_code == 404
    assert client.delete(path, headers=mine).json() == {"ok": True}
    assert client.delete(path, headers=mine).status_code == 404
    assert [i["id"] for i in client.get("/api/history", headers=mine).json()["items"]] == [ids[1]]


def test_nobody_can_delete_a_bulk_scan(client) -> None:
    pro = {"X-API-Key": "secret"}
    bulk = client.post("/api/bulk", json={"urls": ["https://a.com"]}, headers=pro).json()
    scan_id = bulk["results"][0]["id"]
    assert client.delete(f"/api/history/{scan_id}").status_code == 404
    assert client.get(f"/api/report/{scan_id}").status_code == 200


def test_contact_address_comes_from_the_settings(client, monkeypatch) -> None:
    assert client.get("/api/contact").json() == {"email": ""}
    monkeypatch.setenv("CONTACT_EMAIL", " help@example.com ")
    assert client.get("/api/contact").json() == {"email": "help@example.com"}


def test_sitemap_lists_the_public_pages(client) -> None:
    xml = client.get("/sitemap.xml").text
    assert "<loc>http://testserver/</loc>" in xml
    assert "/privacy</loc>" in xml and "/contact</loc>" in xml
    assert "/bulk" not in xml


def test_feedback(client) -> None:
    scan_id = client.post("/api/scan", json={"url": "https://example.com"}).json()["id"]
    path = f"/api/report/{scan_id}/feedback"
    assert client.post(path, json={"label": "phishing", "comment": "fake shop"}).json() == {"ok": True}
    assert client.post(path, json={"label": "something"}).status_code == 422
    assert client.post(path, json={"label": "unsure", "comment": "x" * 1001}).status_code == 422
    assert client.post("/api/report/missing/feedback", json={"label": "unsure"}).status_code == 404


def test_feedback_has_its_own_limit(client) -> None:
    codes = [
        client.post("/api/report/missing/feedback", json={"label": "unsure"}).status_code
        for _ in range(11)
    ]
    assert codes == [404] * 10 + [429]
    assert client.post("/api/scan", json={"url": "https://example.com"}).status_code == 200


def test_shared_report_has_its_own_preview(client) -> None:
    scan = client.post("/api/scan", json={"url": "https://example.com"}).json()
    page = client.get(f"/r/{scan['id']}")
    assert "<title>No strong warning signs: example.com" in page.text
    assert f'content="http://testserver/r/{scan["id"]}"' in page.text
    assert 'content="http://testserver/og/safe.png"' in page.text
    assert page.headers["X-Robots-Tag"] == "noindex"
    unknown = client.get("/r/unknown1")
    assert unknown.status_code == 200 and "<title>PhishNet" in unknown.text
    assert "X-Robots-Tag" not in client.get("/").headers


def test_link_shared_in_hindi_has_a_hindi_preview(client) -> None:
    scan = client.post("/api/scan", json={"url": "https://example.com"}).json()
    page = client.get(f"/r/{scan['id']}?lang=hi").text
    assert '<html lang="hi">' in page and "<title>खतरे का कोई बड़ा संकेत नहीं: example.com" in page
    assert f'content="http://testserver/r/{scan["id"]}?lang=hi"' in page
    image = re.search(r'content="http://testserver(/og/safe-hi.png)"', page)[1]
    assert client.get(image).headers["content-type"] == "image/png"


def test_every_verdict_has_a_hindi_name() -> None:
    verdicts = [scanner._verdict(*case) for case in [(0, False), (30, False), (60, False), (0, True)]]
    assert {v["id"] for v in verdicts} == set(main._HINDI_VERDICTS)


def test_preview_text_is_escaped() -> None:
    report = {"id": "x", "risk": 90, "domain": '"><script>x</script>',
              "verdict": {"id": "phishing", "label": "Likely phishing"}}
    html = '<title>a</title><meta property="og:title" content="a" />'
    assert "<script>" not in main._with_share_preview(html, report, "https://p")


def test_scans_still_work_when_nothing_can_be_saved(client, monkeypatch) -> None:
    mine = {"X-Client-Id": "a" * 20}
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:hunter2@127.0.0.1:1/none")
    scan = client.post("/api/scan", json={"url": "https://example.com"}, headers=mine)
    assert scan.status_code == 200 and scan.json()["saved"] is False
    assert client.get("/api/health").json() == {"status": "ok", "saving": "failing"}
    for response in (
        client.get(f"/api/report/{scan.json()['id']}"),
        client.get("/api/history", headers=mine),
        client.delete("/api/history", headers=mine),
    ):
        assert response.status_code == 503 and "hunter2" not in response.text
        assert response.headers["X-Frame-Options"] == "DENY"


def test_model_metrics_describe_phishing(client) -> None:
    assert client.get("/api/model-info").json()["positive_class"] == "phishing"
