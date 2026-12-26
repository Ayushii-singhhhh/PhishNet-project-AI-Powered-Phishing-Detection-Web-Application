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
        "revolt.tv", "wikimedia.org", "example.com/pineapple-recipe", "ebay.nl", "google.nl",
        "modern-learning.com", "savvy.com",
        # Real sites with a Russian, a Japanese and an accented name
        "xn--d1acpjx3f.xn--p1ai", "xn--pckua2a7gp15o89zb.com", "xn--mnchen-3ya.de",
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
        ("facebooklogin21.blogspot.com", "Facebook"),
        ("facebookloginreview.blogspot.com", "Facebook"),
        ("rnicrosoft.com", "Microsoft"),
        ("vvhatsapp-login.com", "WhatsApp"),
        ("xn--pypal-4ve.com", "PayPal"),  # Cyrillic a
        ("xn--80ak6aa92e.com", "Apple"),  # only Cyrillic letters
        ("xn--80ak6aa92e.com.id-check.top", "Apple"),
    ],
)
def test_lookalikes_are_flagged(url: str, brand: str) -> None:
    hit = check(url)
    assert hit is not None
    assert (hit["kind"], hit["name"]) == ("lookalike", brand)


def test_every_lookalike_letter_is_recognised() -> None:
    digits = {"0": "o", "1": "l", "3": "e", "4": "a", "7": "t"}
    for code, plain in knowledge.LOOKALIKE_LETTERS.items():
        letter = digits.get(plain, plain)
        name = next((n for n in knowledge.BRAND_BY_TOKEN if letter in n), None)
        if name:
            fake = name.replace(letter, chr(code)).encode("punycode").decode("ascii")
            hit = check(f"xn--{fake}.com")
            assert hit is not None and hit["brand"] == name, f"U+{code:04X} in {name}"


@pytest.mark.parametrize(
    ("label", "foreign"),
    [("paypal", False), ("xn--mnchen-3ya", False), ("xn--pypal-4ve", True)],
)
def test_accents_are_not_foreign_letters(label: str, foreign: bool) -> None:
    assert knowledge.has_foreign_letters(label) is foreign


@pytest.mark.parametrize("label", ["xn--", "xn---", "xn--a", "xn--99999999", "xn--zzzzzzzzzzzz"])
def test_broken_punycode_is_harmless(label: str) -> None:
    assert check(f"{label}.com") is None


def test_typosquat_is_flagged() -> None:
    hit = check("gooogle.com")
    assert hit is not None and hit["kind"] == "typosquat"


def test_same_name_on_ordinary_suffix_is_a_weak_signal() -> None:
    hit = check("paypal.co.za")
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


def test_brand_inside_an_invented_name_is_a_medium_signal() -> None:
    hit = check("coinbaseguard.com")
    assert hit is not None and hit["kind"] == "contains"


def claims(title: str, host: str = "some-site.com", sensitive: bool = False) -> str | None:
    registrable = features.split_domain(host)[1]
    brand = knowledge.page_brand((title,), host, registrable, sensitive)
    return brand.name if brand else None


@pytest.mark.parametrize(
    ("title", "brand"),
    [
        ("Instagram Login", "Instagram"),
        ("Sign in to your Microsoft account", "Microsoft"),
        ("PayPal", "PayPal"),
        ("KuC\u014din Login", "KuCoin"),
        ("Meta for Business | Page Appeal", "Facebook"),
    ],
)
def test_page_that_claims_to_be_a_brand(title: str, brand: str) -> None:
    assert claims(title) == brand


@pytest.mark.parametrize(
    "title",
    [
        "How to close a PayPal account",
        "Attention Required! | Cloudflare",
        "Apple pie recipes",
        "\u0427\u0442\u043e \u0442\u0430\u043a\u043e\u0435 Facebook",
        "",
    ],
)
def test_page_that_only_mentions_a_brand(title: str) -> None:
    assert claims(title) is None


def test_a_brands_own_page_is_not_a_false_claim() -> None:
    assert claims("PayPal Login", "www.paypal.com", sensitive=True) is None
