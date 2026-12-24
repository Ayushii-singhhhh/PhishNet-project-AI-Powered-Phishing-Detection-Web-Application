"""Feature extraction and registry lookups."""

from __future__ import annotations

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
        popularity={"known": False, "rank": None, "list_loaded": False, "blocklist_loaded": False},
        blocked=False,
    )["evidence"]


def test_ordinary_javascript_is_not_an_email_form() -> None:
    page = "<script>function validateEmail(e){return sendmail(e)}</script><form action='/go'></form>"
    assert extract(page)["InfoEmail"]["value"] == 1


def test_form_that_sends_to_an_email_address_is_flagged() -> None:
    assert extract("<form action='mailto:a@evil.top'></form>")["InfoEmail"]["value"] == -1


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
