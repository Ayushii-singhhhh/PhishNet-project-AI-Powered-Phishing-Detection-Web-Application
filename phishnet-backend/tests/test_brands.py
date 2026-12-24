"""Brand impersonation: real sites must pass, copies must be caught."""

from __future__ import annotations

import pytest

from app import features, knowledge


def check(url: str) -> dict | None:
    host, _, path = url.partition("/")
    ext, registrable, subs = features.split_domain(host)
    label = ext.domain or registrable.split(".", 1)[0]
    return knowledge.brand_check(host, registrable, label, subs, f"/{path}")


@pytest.mark.parametrize(
    "url",
    [
        "google.co.in", "apple.co.uk", "paypal.me", "netflix.net", "amazon.in", "youtu.be",
        "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "onlinesbi.sbi.bank.in", "www.hdfc.bank.in",
        "www.icici.bank.in", "irctc.co.in", "incometax.gov.in", "uidai.gov.in",
        "octocat.github.io", "my-blog.wordpress.com", "gitlab.gnome.org", "zoom.university.edu",
        # Everyday words and near-misses that are not brands
        "start-ups.com", "pop-ups.in", "air-india.com", "visa-consultants.in", "apple-orchard.com",
        "chase-creek-farm.com", "tomato.com", "finance.com", "switch.com", "pcloud.com",
        "revolt.tv", "wikimedia.org", "example.com/pineapple-recipe",
    ],
)
def test_real_sites_are_not_flagged(url: str) -> None:
    assert check(url) is None


@pytest.mark.parametrize(
    ("url", "brand"),
    [
        ("sbi-kyc-update.xyz", "State Bank of India"),
        ("sbikyc.top", "State Bank of India"),
        ("sbi.account-verify.top", "State Bank of India"),
        ("hdfc-kyc.top", "HDFC Bank"),
        ("hdfcnetbanking.xyz", "HDFC Bank"),
        ("ups-tracking.top", "UPS"),
        ("dhl-parcel-redelivery.com", "DHL"),
        ("visa-verify.com", "Visa"),
        ("apple.com.id-check.top", "Apple"),
        ("paypal.com.account-verify.top", "PayPal"),
        ("onlinesbi.sbi.bank.in.kyc-update.top", "State Bank of India"),
        ("paypal-login.com", "PayPal"),
        ("paypallogin.com", "PayPal"),
        ("paypa1.com", "PayPal"),
        ("g00gle.com", "Google"),
        ("paypal.xyz", "PayPal"),
        ("paypal-login.github.io", "PayPal"),
        ("hdfc-kyc.vercel.app", "HDFC Bank"),
    ],
)
def test_lookalikes_are_flagged(url: str, brand: str) -> None:
    hit = check(url)
    assert hit is not None
    assert (hit["kind"], hit["name"]) == ("lookalike", brand)


def test_typosquat_is_flagged() -> None:
    hit = check("gooogle.com")
    assert hit is not None and hit["kind"] == "typosquat"


def test_same_name_on_ordinary_suffix_is_a_weak_signal() -> None:
    hit = check("google.co.za")
    assert hit is not None and hit["kind"] == "same-name"


def test_brand_in_path_is_a_weak_signal() -> None:
    hit = check("example.com/paypal/login")
    assert hit is not None and hit["kind"] == "path"


@pytest.mark.parametrize(
    ("host", "registrable"),
    [
        ("onlinesbi.sbi.bank.in", "sbi.bank.in"),
        ("www.hdfc.bank.in", "hdfc.bank.in"),
        ("onlinesbi.sbi.bank.in.kyc-update.top", "kyc-update.top"),
    ],
)
def test_indian_bank_domains_split_correctly(host: str, registrable: str) -> None:
    assert features.split_domain(host)[1] == registrable


@pytest.mark.parametrize(
    ("host", "shared"),
    [
        ("evil.github.io", True), ("sites.google.com", True), ("docs.google.com", True),
        ("evil.blogspot.com", True), ("github.io", False), ("www.wordpress.com", False),
        ("www.google.com", False), ("notgithub.io", False),
    ],
)
def test_shared_hosts(host: str, shared: bool) -> None:
    assert knowledge.is_shared_host(host) is shared


@pytest.mark.parametrize(
    ("url", "target"),
    [
        ("https://www.google.com/url?sa=t&q=https://evil.top/x", "https://evil.top/x"),
        ("https://l.facebook.com/l.php?u=https%3A%2F%2Fevil.top%2F&h=1", "https://evil.top/"),
        ("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.top", "https://evil.top"),
        ("https://www.google.com/search?q=https://evil.top", None),
        ("https://evilgoogle.com/url?q=https://a.top", None),
        ("https://www.google.com/url?q=javascript:alert(1)", None),
    ],
)
def test_redirector_targets(url: str, target: str | None) -> None:
    assert knowledge.redirector_target(url) == target
