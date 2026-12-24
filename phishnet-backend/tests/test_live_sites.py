"""Golden list: well-known real sites must never score 30 or more. Uses the internet."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from app import scanner

REAL_SITES = """
google.com google.co.in youtube.com wikipedia.org amazon.in apple.co.uk paypal.me netflix.net
github.com octocat.github.io react.dev python.org bbc.co.uk microsoft.com whatsapp.com
onlinesbi.sbi.bank.in sbi.co.in www.hdfc.bank.in www.icici.bank.in irctc.co.in npci.org.in
incometax.gov.in uidai.gov.in paytm.com phonepe.com razorpay.com flipkart.com zerodha.com
thehindu.com ndtv.com airindia.com iitb.ac.in wordpress.org stackoverflow.com tomato.com
finance.yahoo.com gitlab.gnome.org itch.io about.me crates.io
""".split()


@pytest.mark.live
def test_real_sites_score_under_30() -> None:
    scanner._get_ensemble()
    with ThreadPoolExecutor(8) as pool:
        reports = list(pool.map(scanner.scan, (f"https://{site}" for site in REAL_SITES)))
    wrong = {
        site: (r["risk"], [(s["key"], s["points"]) for s in r["signals"] if s["points"]])
        for site, r in zip(REAL_SITES, reports, strict=True)
        if r["risk"] >= 30
    }
    assert wrong == {}
