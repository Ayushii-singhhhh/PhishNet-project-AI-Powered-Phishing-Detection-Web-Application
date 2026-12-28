"""Shared fixtures. Unit tests never touch the network."""

from __future__ import annotations

import pytest

from app import feeds, netsafe, rdap, scanner

GOOD_TLS = {
    "reachable": True, "verified": True, "invalid": False, "issuer": "Test CA", "age_days": 60, "error": None,
}  # fmt: skip
OLD_DOMAIN = {"found": True, "age_days": 4000, "expires_in_days": 700}
PAGE = "<html><body><a href='/about'>About</a><p>Hello</p></body></html>"


class FakeWeb:
    """Stands in for DNS, TLS, RDAP and HTTP so each test describes its own internet."""

    def __init__(self) -> None:
        self.redirects: dict[str, list[str]] = {}
        self.pages: dict[str, str] = {}
        self.ages: dict[str, dict] = {}
        self.statuses: dict[str, int] = {}
        self.types: dict[str, str] = {}
        self.down: set[str] = set()
        self.fetched: list[str] = []
        self.age_lookups: list[str] = []

    def fetch(self, url: str, redirects: list[str], forwards_to, **_kwargs) -> netsafe.FetchResult:
        self.fetched.append(url)
        final = url
        for hop in self.redirects.get(url, []):
            redirects += [hop, *forwards_to(hop)]
            final = redirects[-1]
        if final in self.down:
            return netsafe.FetchResult(False, "unreachable", None, None, "", redirects)
        page, status = self.pages.get(final, PAGE), self.statuses.get(final, 200)
        return netsafe.FetchResult(
            True, None, final, status, page, redirects, self.types.get(final, "text/html")
        )

    def lookup(self, domain: str) -> dict:
        self.age_lookups.append(domain)
        return dict(self.ages.get(domain, OLD_DOMAIN))


@pytest.fixture
def web(monkeypatch: pytest.MonkeyPatch) -> FakeWeb:
    fake = FakeWeb()
    monkeypatch.setattr(netsafe, "dns_resolves", lambda host: True)
    monkeypatch.setattr(netsafe, "tls_info", lambda host, port=443: dict(GOOD_TLS))
    monkeypatch.setattr(netsafe, "safe_fetch", fake.fetch)
    monkeypatch.setattr(rdap, "lookup", fake.lookup)
    monkeypatch.setattr(feeds, "_by_source", {})
    monkeypatch.setenv("PHISHNET_FEEDS", "0")
    scanner.get_model()
    return fake
