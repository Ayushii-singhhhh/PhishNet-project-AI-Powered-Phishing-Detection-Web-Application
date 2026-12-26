"""End-to-end scoring with a fake internet."""

from __future__ import annotations

import time

import pytest

from app import feeds, knowledge, netsafe, scanner

SCAM = "https://paypal-login.top/signin"
LOGIN_PAGE = "<title>PayPal</title><form action='#'><input type='password'></form>"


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


def test_short_link_that_hides_its_destination_is_not_called_safe(web) -> None:
    assert scanner.scan("https://bit.ly/gone")["verdict"]["id"] == "unreachable"
    assert scanner.scan("https://tinyurl.com/")["verdict"]["id"] == "safe"  # its own home page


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


def test_reported_link_is_phishing_whatever_it_looks_like(web, monkeypatch) -> None:
    index = feeds.build_index(["https://quiet-site.com/hidden/page?x=1"], "OpenPhish")
    monkeypatch.setattr(feeds, "_by_source", {"OpenPhish": index})
    report = scanner.scan("http://www.quiet-site.com/hidden/page/")
    assert (report["risk"], report["verdict"]["id"]) == (100, "phishing")
    assert any("OpenPhish" in s["title"] for s in report["signals"])
    assert "reported_elsewhere" in keys(scanner.scan("https://quiet-site.com/other"))


def test_warning_page_from_the_hosting_company(web) -> None:
    web.pages["https://abc.pages.dev/"] = "<title>Suspected phishing site | Cloudflare</title>"
    assert "host_warning" in keys(scanner.scan("https://abc.pages.dev/"))


def test_fake_brand_page_on_free_hosting_is_phishing(web) -> None:
    web.pages["https://abc123.pages.dev/"] = "<title>Facebook</title>"
    assert scanner.scan("https://abc123.pages.dev/")["verdict"]["id"] == "phishing"


def test_otp_form_on_a_new_site(web) -> None:
    web.pages["https://new-shop.com/"] = "<form><input name='upi_pin'></form>"
    web.ages["new-shop.com"] = {"found": True, "age_days": 5, "expires_in_days": 360}
    assert "password_young_domain" in keys(scanner.scan("https://new-shop.com/"))


def test_model_alone_cannot_raise_the_alarm(web, monkeypatch) -> None:
    monkeypatch.setattr(scanner.get_model(), "phishing_probability", lambda evidence: 0.99)
    assert scanner.scan("https://ordinary-business.com/")["risk"] == 25


def test_a_fairly_young_domain_does_not_back_up_the_model(web, monkeypatch) -> None:
    monkeypatch.setattr(scanner.get_model(), "phishing_probability", lambda evidence: 0.99)
    web.ages["ordinary-business.com"] = {"found": True, "age_days": 60, "expires_in_days": 305}
    report = scanner.scan("https://ordinary-business.com/")
    assert "domain_new" in keys(report) and report["verdict"]["id"] != "phishing"


def test_strongest_reason_comes_first(scam) -> None:
    points = [s["points"] for s in scanner.scan(SCAM)["signals"] if s["level"] == "bad"]
    assert points[0] > 0 and points == sorted(points, reverse=True)


def test_fully_non_english_address_is_ordinary(web) -> None:
    report = scanner.scan("https://xn--d1aqf.xn--p1ai/")
    assert report["verdict"]["id"] == "safe" and "punycode" not in keys(report)


def test_brand_name_in_foreign_letters_is_phishing(web) -> None:
    # Looks exactly like apple.com, but every letter is Russian.
    report = scanner.scan("https://www.xn--80ak6aa92e.com/")
    assert report["verdict"]["id"] == "phishing"
    assert {"brand_impersonation", "punycode"} <= keys(report)


def test_accented_address_is_ordinary(web) -> None:
    assert scanner.scan("https://xn--mnchen-3ya.de/")["verdict"]["id"] == "safe"


def test_non_english_input_is_converted() -> None:
    assert scanner.normalize("https://m\u00fcnchen.de/x") == "https://xn--mnchen-3ya.de/x"


def test_slow_site_does_not_hold_up_the_scan(web, monkeypatch) -> None:
    monkeypatch.setattr(scanner, "_SCAN_BUDGET_SECONDS", 0.5)

    def slow(url, **_kwargs):
        time.sleep(1.5)
        return netsafe.FetchResult(True, None, url, 200, "late", [])

    monkeypatch.setattr(netsafe, "safe_fetch", slow)
    started = time.monotonic()
    report = scanner.scan("https://example.com/")
    assert time.monotonic() - started < 1.2
    assert report["features"]["Favicon"]["verified"] is False


def test_findings_carry_the_facts_the_website_needs(scam) -> None:
    report = scanner.scan(SCAM)
    facts = {s["key"]: s["facts"] for s in report["signals"]}
    assert facts["brand_impersonation"] == {"brand": "PayPal", "official": "paypal.com"}
    assert facts["domain_very_new"] == {"days": 3}
    assert facts["password_young_domain"] == {"password": True}
    assert report["judged"] == "paypal-login.top"


def test_findings_name_the_site_they_describe(scam) -> None:
    scam.redirects["https://bit.ly/x"] = [SCAM]
    report = scanner.scan("https://bit.ly/x")
    assert (report["domain"], report["judged"]) == ("bit.ly", "paypal-login.top")


def test_real_site_is_named(web) -> None:
    signals = scanner.scan("https://www.amazon.in/")["signals"]
    assert [s["facts"]["brand"] for s in signals if s["key"] == "well_known_site"] == ["Amazon"]


def steps(url: str) -> dict[str, dict]:
    """Every live progress step of a scan, with the last word on each."""
    *progress, last = scanner.scan_steps(url)
    assert "report" in last and all("report" not in event for event in progress)
    return {event.pop("step"): event for event in progress}


def test_progress_of_an_ordinary_site(web) -> None:
    done = {"status": "done"}
    assert steps("https://example.com/") == {
        "address": done,
        "lists": done,
        "age": {"status": "done", "days": 4000},
        "certificate": done,
        "page": done,
    }


def test_progress_shows_what_is_wrong(scam, monkeypatch) -> None:
    monkeypatch.setattr(feeds, "match", lambda url: feeds.Match("OpenPhish", exact=True))
    monkeypatch.setattr(
        netsafe, "tls_info", lambda host, port=443: {"reachable": True, "verified": False}
    )
    scam.down.add(SCAM)
    assert steps(SCAM) == {
        "address": {"status": "done"},
        "lists": {"status": "bad"},
        "age": {"status": "warn", "days": 3},
        "certificate": {"status": "warn"},
        "page": {"status": "unknown"},
    }


def test_progress_follows_the_link_to_where_it_ends(scam) -> None:
    scam.redirects["https://bit.ly/x"] = [SCAM]
    events = [e for e in scanner.scan_steps("https://bit.ly/x") if "step" in e]
    assert [e["days"] for e in events if e["step"] == "age"] == [4000, 3]
    assert [e["step"] for e in events].count("page") == 1 and events[-1]["step"] == "page"


def test_slow_checks_do_not_hold_up_the_progress(web, monkeypatch) -> None:
    monkeypatch.setattr(scanner, "_SCAN_BUDGET_SECONDS", 0.6)
    monkeypatch.setattr(scanner.rdap, "lookup", lambda domain: time.sleep(2))
    started = time.monotonic()
    assert steps("https://example.com/")["age"] == {"status": "unknown"}
    assert time.monotonic() - started < 1.5
