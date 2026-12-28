"""Feature extraction and registry lookups."""

from __future__ import annotations

import time

import pytest

from app import features, netsafe, rdap
from tests.conftest import GOOD_TLS, OLD_DOMAIN


def extract(html: str) -> dict:
    url = "https://example.com/"
    return features.extract(
        url,
        fetch=netsafe.FetchResult(True, None, url, 200, html, []),
        tls=GOOD_TLS,
        rdap=OLD_DOMAIN,
        dns_ok=True,
    )["evidence"]


def test_ordinary_javascript_is_not_an_email_form() -> None:
    page = "<script>function validateEmail(e){return sendmail(e)}</script><form action='/go'></form>"
    assert extract(page)["InfoEmail"]["value"] == 1


def test_form_that_sends_to_an_email_address_is_flagged() -> None:
    assert extract("<form action='mailto:a@evil.top'></form>")["InfoEmail"]["value"] == -1


@pytest.mark.parametrize("link", ["https://[broken/", "https://a\u2100.top/", "https://a..b.top/"])
def test_a_broken_link_in_a_page_does_not_stop_the_check(link: str) -> None:
    page = f"<a href='{link}'>x</a><a href='https://evil.top'>y</a><img src='{link}'>"
    assert extract(page)["AnchorURL"]["value"] == 0  # one of the two leads elsewhere


def test_a_page_cannot_keep_us_busy() -> None:
    """Python needs many minutes to read a link with this many accents in its name."""
    accents = "\u0301\u0316" * 300_000
    started = time.monotonic()
    extract(f"<a href='https://a{accents}.top/'>x</a>")
    assert time.monotonic() - started < 10


class _NotFound:
    status_code = 404


@pytest.mark.parametrize(
    ("base", "found"),
    [(rdap.FALLBACK_RDAP_BASE, None), ("https://rdap.registry.example", False)],
)
def test_missing_record_only_counts_when_the_registry_publishes_them(
    monkeypatch: pytest.MonkeyPatch, base: str, found: bool | None
) -> None:
    monkeypatch.setattr(rdap, "_domain_cache", {})
    monkeypatch.setattr(rdap, "_get_rdap_base", lambda tld: base)
    monkeypatch.setattr(rdap.requests, "get", lambda *a, **k: _NotFound())
    assert rdap.lookup("some-site.io")["found"] is found
