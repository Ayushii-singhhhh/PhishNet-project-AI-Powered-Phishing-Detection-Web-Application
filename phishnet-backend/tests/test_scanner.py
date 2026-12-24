"""End-to-end scoring with a fake internet."""

from __future__ import annotations

import pytest

from app import knowledge, scanner

SCAM = "https://paypal-login.top/signin"
LOGIN_PAGE = "<form action='#'><input type='password'></form>"


def keys(report: dict) -> set[str]:
    return {s["key"] for s in report["signals"]}


@pytest.fixture
def scam(web):
    web.pages[SCAM] = LOGIN_PAGE
    web.ages["paypal-login.top"] = {"found": True, "age_days": 3, "expires_in_days": 362}
    return web


def test_scam_page_is_phishing(scam) -> None:
    assert scanner.scan(SCAM)["verdict"]["id"] == "phishing"


def test_redirect_from_trusted_site_is_scored_on_its_destination(scam) -> None:
    scam.redirects["https://google.com/amp/x"] = [SCAM]
    report = scanner.scan("https://google.com/amp/x")
    assert report["verdict"]["id"] == "phishing"
    assert report["destination"]["domain"] == "paypal-login.top"
    assert "cross_domain_redirect" in keys(report)


def test_google_forwarding_link_is_scored_on_its_destination(scam) -> None:
    report = scanner.scan(f"https://www.google.com/url?q={SCAM}")
    assert report["verdict"]["id"] == "phishing"
    assert scam.fetched == [SCAM]


def test_destination_that_blocks_us_is_still_scored(scam) -> None:
    scam.redirects["https://google.com/x"] = [SCAM]
    scam.down.add(SCAM)
    assert scanner.scan("https://google.com/x")["destination"]["risk"] >= 60


def test_short_link_takes_the_score_of_where_it_leads(scam) -> None:
    scam.redirects["https://bit.ly/good"] = ["https://www.wikipedia.org/"]
    scam.redirects["https://bit.ly/bad"] = [SCAM]
    good, bad = scanner.scan("https://bit.ly/good"), scanner.scan("https://bit.ly/bad")
    assert (good["verdict"]["id"], bad["verdict"]["id"]) == ("safe", "phishing")


def test_blocklisted_address_in_the_middle_of_a_redirect(web, monkeypatch) -> None:
    monkeypatch.setattr(knowledge, "BLOCKLIST", {"evil.top"})
    web.redirects["https://example.com/"] = ["https://evil.top/x", "https://www.wikipedia.org/"]
    report = scanner.scan("https://example.com/")
    assert (report["risk"], report["verdict"]["id"]) == (100, "phishing")


def test_redirect_between_one_brands_sites_is_not_a_warning(web) -> None:
    web.redirects["https://google.co.in/"] = ["https://www.google.com/"]
    report = scanner.scan("https://google.co.in/")
    assert report["verdict"]["id"] == "safe"
    assert "cross_domain_redirect" not in keys(report)


def test_redirect_to_a_page_anyone_can_make_leaves_the_trusted_site(web) -> None:
    web.redirects["https://google.com/x"] = ["https://sites.google.com/view/evil"]
    report = scanner.scan("https://google.com/x")
    assert report["destination"]["host"] == "sites.google.com"
    assert "well_known_site" not in keys(report)


def test_free_hosted_page_does_not_inherit_the_platforms_reputation(web) -> None:
    report = scanner.scan("https://evil.github.io/")
    assert web.age_lookups == []
    assert report["technical"]["domain_age_days"] is None
    assert report["domain"] == "evil.github.io"
    assert not keys(report) & {"domain_established", "well_known_site", "feat_WebsiteTraffic"}


def test_recent_domain_using_a_brands_exact_name_is_a_strong_signal(web) -> None:
    def points(report: dict) -> int:
        return next(s["points"] for s in report["signals"] if s["key"] == "brand_same_name")

    assert points(scanner.scan("https://paypal.co.za/")) == 15
    web.ages["paypal.co.za"] = {"found": True, "age_days": 20, "expires_in_days": 345}
    assert points(scanner.scan("https://paypal.co.za/")) == 40


@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "mailto:a@b.com", "data:text/html,x", "ftp://a.com", "file:///etc/x"]
)
def test_non_web_links_get_a_clear_message(url: str) -> None:
    with pytest.raises(scanner.InvalidUrl, match="Only http"):
        scanner.normalize(url)


def test_address_with_port_and_no_scheme_is_accepted() -> None:
    assert scanner.normalize("example.com:8080/a") == "https://example.com:8080/a"
