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


def test_forwarding_link_to_a_page_with_a_space_is_scored_on_its_destination(scam) -> None:
    report = scanner.scan("https://www.google.com/url?q=https://paypal-login.top/sign%20in")
    assert report["destination"]["domain"] == "paypal-login.top"
    assert scam.fetched == ["https://paypal-login.top/sign in"]


def test_trusted_site_that_only_forwards_is_not_the_destination(scam) -> None:
    amp, notice = "https://www.google.com/amp/s/paypal-login.top", f"https://www.google.com/url?q={SCAM}"
    scam.redirects[amp] = [notice]
    report = scanner.scan(amp)
    assert report["verdict"]["id"] == "phishing"
    assert report["destination"]["domain"] == "paypal-login.top"
    assert len(report["technical"]["redirects"]) == 2


@pytest.mark.parametrize("page", ["sign in", "'", "?id=" + "a" * 3000])
def test_destination_with_an_odd_address_is_still_scored(scam, page: str) -> None:
    scam.redirects["https://google.com/x"] = [f"https://paypal-login.top/{page}"]
    report = scanner.scan("https://google.com/x")
    assert report["destination"]["domain"] == "paypal-login.top"
    assert report["verdict"]["id"] == "phishing"


@pytest.mark.parametrize(
    "link",
    [
        r"https://paypal-login.top\@www.google.com/",
        r"paypal-login.top\.google.com",
        "https:paypal-login.top/?https://www.google.com/",
        "https://www.google.com@paypal-login.top/",
        "https://www.google.com%2epaypal-login.top/",
    ],
)
def test_link_that_pretends_to_open_google(scam, link: str) -> None:
    report = scanner.scan(link)
    assert (report["domain"], report["verdict"]["id"]) == ("paypal-login.top", "phishing")


def test_destination_that_blocks_us_is_still_scored(scam) -> None:
    scam.redirects["https://google.com/x"] = [SCAM]
    scam.down.add(SCAM)
    assert scanner.scan("https://google.com/x")["destination"]["risk"] >= 60


def test_short_link_takes_the_score_of_where_it_leads(scam) -> None:
    scam.redirects["https://bit.ly/good"] = ["https://www.wikipedia.org/"]
    scam.redirects["https://bit.ly/bad"] = [SCAM]
    good, bad = scanner.scan("https://bit.ly/good"), scanner.scan("https://bit.ly/bad")
    assert (good["verdict"]["id"], bad["verdict"]["id"]) == ("safe", "phishing")


@pytest.mark.parametrize("status", [403, 404, 500])
def test_page_we_did_not_see_is_not_called_safe(web, status: int) -> None:
    web.statuses["https://example.com/"] = status
    assert scanner.scan("https://example.com/")["verdict"]["id"] == "unreachable"


def test_empty_page_is_not_called_safe(web) -> None:
    web.pages["https://example.com/"] = " "
    assert scanner.scan("https://example.com/")["verdict"]["id"] == "unreachable"


@pytest.mark.parametrize(
    ("page", "why"),
    [
        ("<title>Bank</title><noscript>Enable JavaScript</noscript><div id='root'></div>", "page_blank"),
        ("<title>Account Suspended</title><p>Contact your hosting provider.</p>", "site_suspended"),
        ("<title>Just a moment...</title><p>Checking your browser</p>", None),
        ("<p>This page is unavailable</p>", None),
    ],
)
def test_page_that_hides_its_content_is_not_called_safe(web, page: str, why: str | None) -> None:
    web.pages["https://example.com/"] = page
    report = scanner.scan("https://example.com/")
    assert report["verdict"]["id"] == "unreachable"
    assert keys(report) & {"page_blank", "site_suspended"} == ({why} if why else set())


def test_article_about_captchas_is_an_ordinary_page(web) -> None:
    web.pages["https://example.com/"] = f"<title>What is a CAPTCHA?</title>{'Real text. ' * 40}"
    assert scanner.scan("https://example.com/")["verdict"]["id"] == "safe"


@pytest.mark.parametrize("link", ["https://hidden.example.com/", "https://www.google.com/url?q=https://hidden.example.com/"])
def test_page_that_sends_our_check_to_google_is_suspicious(web, link: str) -> None:
    web.redirects["https://hidden.example.com/"] = ["https://www.google.com/"]
    report = scanner.scan(link)
    assert report["verdict"]["id"] == "suspicious"
    assert [s["facts"] for s in report["signals"] if s["key"] == "sent_away"] == [{"site": "google.com"}]


def test_googles_own_misspelled_address_hides_nothing(web) -> None:
    web.redirects["https://gogle.com/"] = ["https://www.google.com/"]
    assert "sent_away" not in keys(scanner.scan("https://gogle.com/"))


def test_short_link_to_google_is_ordinary(web) -> None:
    web.redirects["https://bit.ly/x"] = ["https://www.google.com/"]
    assert scanner.scan("https://bit.ly/x")["verdict"]["id"] == "safe"


def test_destination_we_did_not_see_is_not_called_safe(web) -> None:
    web.redirects["https://www.google.com/x"] = ["https://example.com/"]
    web.statuses["https://example.com/"] = 403
    assert scanner.scan("https://www.google.com/x")["verdict"]["id"] == "unreachable"


def test_every_address_of_a_known_site_is_known(web) -> None:
    signals = scanner.scan("https://netbanking.hdfcbank.com/")["signals"]
    known = [s["facts"] for s in signals if s["key"] == "well_known_site"]
    assert known == [{"brand": "HDFC Bank"}]
    assert "well_known_site" not in keys(scanner.scan("https://sites.google.com/view/x"))


@pytest.mark.parametrize(
    "site", ["www.irctc.co.in", "example.gov.in", "example.bank.in", "timesofindia.indiatimes.com"]
)
def test_address_that_proves_its_owner_is_enough(web, site: str) -> None:
    web.statuses[f"https://{site}/"] = 403
    assert scanner.scan(f"https://{site}/")["verdict"]["id"] == "safe"


def test_warning_signs_count_even_if_the_page_does_not_open(scam) -> None:
    scam.down.add(SCAM)
    assert scanner.scan(SCAM)["verdict"]["id"] == "phishing"


def test_page_is_not_held_against_a_site_that_only_forwards_to_it(web) -> None:
    web.redirects["https://old-shop.com/pay"] = ["https://www.paypal.com/"]
    web.pages["https://www.paypal.com/"] = LOGIN_PAGE
    report = scanner.scan("https://old-shop.com/pay")
    assert report["verdict"]["id"] == "safe" and "page_brand" not in keys(report)


def test_article_about_a_brand_is_not_a_copy(web) -> None:
    web.pages["https://example.com/openai-news"] = "<title>OpenAI: new office</title>Text"
    assert not keys(scanner.scan("https://example.com/openai-news")) & {"page_brand", "brand_in_path"}


def test_bad_certificate_is_a_warning(web, monkeypatch) -> None:
    bad = {"reachable": True, "verified": False, "invalid": True, "issuer": None, "age_days": None}
    monkeypatch.setattr(netsafe, "tls_info", lambda host, port=443: bad)
    report = scanner.scan("https://example.com/")
    assert report["verdict"]["id"] == "suspicious" and "bad_certificate" in keys(report)


def test_careless_government_office_is_not_suspicious(web, monkeypatch) -> None:
    bad = {"reachable": True, "verified": False, "invalid": True, "issuer": None, "age_days": None}
    monkeypatch.setattr(netsafe, "tls_info", lambda host, port=443: bad)
    report = scanner.scan("https://example.gov.in/")
    assert report["verdict"]["id"] == "safe" and "bad_certificate" in keys(report)


def test_address_without_http_is_opened_the_way_browsers_do(web, monkeypatch) -> None:
    bad = {"reachable": True, "verified": False, "invalid": True, "issuer": None, "age_days": None}
    monkeypatch.setattr(netsafe, "tls_info", lambda host, port=443: bad)
    assert scanner.scan("example.com")["url"] == "http://example.com/"
    web.down.add("http://example.com")
    report = scanner.scan("example.com")
    assert report["url"] == "https://example.com/" and "bad_certificate" in keys(report)


def test_certificate_shared_with_the_brand_proves_a_country_site(web, monkeypatch) -> None:
    names = ["*.paypal.co.za", "www.paypal.com"]
    shared = {"reachable": True, "verified": True, "issuer": "CA", "age_days": 60, "names": names}
    monkeypatch.setattr(netsafe, "tls_info", lambda host, port=443: shared)
    web.ages["paypal.co.za"] = {"found": None, "age_days": None, "expires_in_days": None}
    web.pages["https://paypal.co.za/"] = LOGIN_PAGE
    assert not keys(scanner.scan("https://paypal.co.za/")) & {"brand_same_name", "page_brand"}
    web.pages["https://paypal-login.com/"] = LOGIN_PAGE
    assert "brand_impersonation" in keys(scanner.scan("https://paypal-login.com/"))


def test_forgotten_issuer_is_not_a_warning(web, monkeypatch) -> None:
    odd = {"reachable": True, "verified": False, "invalid": False, "issuer": None, "age_days": None}
    monkeypatch.setattr(netsafe, "tls_info", lambda host, port=443: odd)
    report = scanner.scan("https://example.com/")
    assert report["verdict"]["id"] == "safe" and "bad_certificate" not in keys(report)


def test_android_app_from_outside_the_play_store(web) -> None:
    web.types["https://example.com/get"] = "application/vnd.android.package-archive"
    for link in ("https://example.com/yono.apk", "https://example.com/get"):
        report = scanner.scan(link)
        assert report["verdict"]["id"] == "suspicious" and "app_download" in keys(report)


def test_brand_new_site_is_never_called_safe(web) -> None:
    web.ages["example.com"] = {"found": True, "age_days": 4, "expires_in_days": 361}
    assert scanner.scan("https://example.com/")["verdict"]["id"] == "suspicious"


def test_nobody_can_check_who_runs_a_chat(web) -> None:
    report = scanner.scan("https://t.me/earn_daily")
    opens = [s["facts"] for s in report["signals"] if s["key"] == "opens_chat"]
    assert opens == [{"brand": "Telegram"}]
    assert report["verdict"]["id"] == "unreachable" and report["risk"] < 30
    front_page = scanner.scan("https://t.me/")
    assert front_page["verdict"]["id"] == "safe" and "opens_chat" not in keys(front_page)


def test_ending_that_only_banks_and_government_get(web) -> None:
    signals = scanner.scan("https://smalltown.bank.in/")["signals"]
    assert [s["facts"] for s in signals if s["key"] == "restricted_ending"] == [{"ending": ".bank.in"}]


def test_http_link_the_site_upgrades_itself_is_ordinary(web) -> None:
    web.redirects["http://example.com/"] = ["https://example.com/"]
    report = scanner.scan("http://example.com/")
    assert report["technical"]["https"] is True and report["verdict"]["id"] == "safe"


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
    # Where the age is a secret, the name is only trusted if it leads to the brand itself.
    web.ages["paypal.co.za"] = {"found": None, "age_days": None, "expires_in_days": None}
    assert points(scanner.scan("https://paypal.co.za/")) == 30
    web.redirects["https://paypal.co.za/"] = ["https://www.paypal.com/za/"]
    assert scanner.scan("https://paypal.co.za/")["verdict"]["id"] == "safe"


@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "mailto:a@b.com", "data:text/html,x", "ftp://a.com", "file:///etc/x"]
)
def test_non_web_links_get_a_clear_message(url: str) -> None:
    with pytest.raises(scanner.InvalidUrl, match="Only http"):
        scanner.normalize(url)


@pytest.mark.parametrize(
    "url",
    ["//a.com", r"\\a.com", "https://", "localhost", "https://a..com", "https://a.com:99999", "https://[a.com"],
)
def test_links_without_a_website_are_refused(url: str) -> None:
    with pytest.raises(scanner.InvalidUrl) as refused:
        scanner.normalize(url)
    assert refused.value.code == "not_an_address"


@pytest.mark.parametrize(
    ("typed", "url"),
    [
        ("example.com:8080/a", "https://example.com:8080/a"),
        ("example.com/?next=https://b.com", "https://example.com/?next=https://b.com"),
        ("HTTP:example.com#top", "http://example.com"),
    ],
)
def test_links_are_completed(typed: str, url: str) -> None:
    assert scanner.normalize(typed) == url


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


def test_slow_site_cannot_hide_behind_a_trusted_one(scam, monkeypatch) -> None:
    monkeypatch.setattr(scanner, "_SCAN_BUDGET_SECONDS", 0.5)

    def slow(url, redirects, **_kwargs):
        redirects.append(SCAM)
        time.sleep(1.5)
        return netsafe.FetchResult(True, None, SCAM, 200, "late", redirects)

    monkeypatch.setattr(netsafe, "safe_fetch", slow)
    report = scanner.scan("https://google.com/x")
    assert report["destination"]["domain"] == "paypal-login.top"
    assert report["verdict"]["id"] == "phishing"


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
    bad = {"reachable": True, "verified": False, "invalid": True}
    monkeypatch.setattr(netsafe, "tls_info", lambda host, port=443: bad)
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
