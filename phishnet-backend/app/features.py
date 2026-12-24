"""Extract the 30 UCI Phishing Websites features with per-feature verification evidence."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import tldextract
from bs4 import BeautifulSoup

FEATURES: list[str] = [
    "UsingIP",
    "LongURL",
    "ShortURL",
    "Symbol@",
    "Redirecting//",
    "PrefixSuffix-",
    "SubDomains",
    "HTTPS",
    "DomainRegLen",
    "Favicon",
    "NonStdPort",
    "HTTPSDomainURL",
    "RequestURL",
    "AnchorURL",
    "LinksInScriptTags",
    "ServerFormHandler",
    "InfoEmail",
    "AbnormalURL",
    "WebsiteForwarding",
    "StatusBarCust",
    "DisableRightClick",
    "UsingPopupWindow",
    "IframeRedirection",
    "AgeofDomain",
    "DNSRecording",
    "WebsiteTraffic",
    "PageRank",
    "GoogleIndex",
    "LinksPointingToPage",
    "StatsReport",
]

SHORTENERS: set[str] = {
    "bit.ly",
    "goo.gl",
    "tinyurl.com",
    "t.co",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "tiny.cc",
    "shorturl.at",
    "rb.gy",
    "t.ly",
    "bl.ink",
    "lnkd.in",
    "fb.me",
    "adf.ly",
    "bit.do",
    "shorte.st",
    "v.gd",
    "s.id",
    "qr.ae",
    "trib.al",
    "soo.gd",
    "clck.ru",
    "x.co",
}

UNKNOWN_DEFAULT: dict[str, int] = {
    "PageRank": -1,
    "DomainRegLen": -1,
    "LinksPointingToPage": 0,
    "WebsiteTraffic": 0,
}

HAS_ZERO: set[str] = {
    "LongURL",
    "SubDomains",
    "HTTPS",
    "AnchorURL",
    "LinksInScriptTags",
    "ServerFormHandler",
    "WebsiteForwarding",
    "WebsiteTraffic",
    "LinksPointingToPage",
}

# The suffix list bundled with tldextract 5.4.0 predates India's bank.in and fin.in, so
# without these every Indian bank would share the single domain "bank.in".
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), extra_suffixes=("bank.in", "fin.in"))
_HEX_IP_RE = re.compile(r"^(0x[0-9a-f]+)(\.0x[0-9a-f]+)*$", re.IGNORECASE)
_DEC_IP_RE = re.compile(r"^\d{8,10}$")
_PASSWORD_RE = re.compile(r'type\s*=\s*["\']?password\b', re.IGNORECASE)
_STATUS_BAR_RE = re.compile(r"onmouseover\s*=[^\n\r]*window\.status", re.IGNORECASE)
_RIGHT_CLICK_RE = re.compile(
    r'event\.button\s*==\s*2|oncontextmenu\s*=\s*["\']?\s*return\s+false',
    re.IGNORECASE,
)

_PAGE_CONTENT_FEATURES = (
    "WebsiteForwarding",
    "Favicon",
    "RequestURL",
    "AnchorURL",
    "LinksInScriptTags",
    "ServerFormHandler",
    "InfoEmail",
    "AbnormalURL",
    "StatusBarCust",
    "DisableRightClick",
    "UsingPopupWindow",
    "IframeRedirection",
)


def _unknown(name: str) -> int:
    if name in UNKNOWN_DEFAULT:
        return UNKNOWN_DEFAULT[name]
    if name in HAS_ZERO:
        return 0
    return 1


def is_ip(host: str) -> bool:
    """Return True if host is a dotted IPv4/IPv6, 0x-hex IP, or 8-10 digit decimal IP."""
    h = (host or "").strip().strip("[]")
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    if _HEX_IP_RE.match(h):
        return True
    if _DEC_IP_RE.match(h):
        return True
    return False


def split_domain(host: str) -> tuple[Any, str, list[str]]:
    """Split host into (tldextract_result, registrable_domain, subdomain_labels_without_www)."""
    clean_host = (host or "").strip().lower().strip("[]")
    ext = _EXTRACTOR(clean_host)
    if is_ip(clean_host):
        return ext, clean_host, []
    registrable = (
        getattr(ext, "top_domain_under_public_suffix", "")
        or getattr(ext, "registered_domain", "")
        or (f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else ext.domain or clean_host)
    )
    sub_labels = [
        lbl for lbl in ext.subdomain.split(".") if lbl and lbl.lower() != "www"
    ]
    return ext, registrable, sub_labels


def _ev(value: int, verified: bool, note: str = "") -> dict[str, Any]:
    return {"value": value, "verified": verified, "note": note}


def _unverified(name: str, note: str = "not measured") -> dict[str, Any]:
    return {"value": _unknown(name), "verified": False, "note": note}


def extract(
    url: str,
    *,
    fetch: Any,
    tls: dict[str, Any],
    rdap: dict[str, Any],
    dns_ok: bool,
    popularity: dict[str, Any],
    blocked: bool,
) -> dict[str, Any]:
    """Extract all 30 UCI features, verification evidence, and metadata for a URL."""
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    _, registrable, sub_labels = split_domain(host)
    ip_host = is_ip(host)

    evidence: dict[str, dict[str, Any]] = {}

    # 1. URL-only features (always verified)
    evidence["UsingIP"] = _ev(-1 if ip_host else 1, True, "IP address host" if ip_host else "")
    url_len = len(url)
    if url_len < 54:
        evidence["LongURL"] = _ev(1, True, f"{url_len} chars")
    elif url_len <= 75:
        evidence["LongURL"] = _ev(0, True, f"{url_len} chars")
    else:
        evidence["LongURL"] = _ev(-1, True, f"{url_len} chars")

    is_short = registrable in SHORTENERS or host in SHORTENERS
    evidence["ShortURL"] = _ev(-1 if is_short else 1, True, "URL shortener" if is_short else "")
    has_at = "@" in url
    evidence["Symbol@"] = _ev(-1 if has_at else 1, True, "'@' in URL" if has_at else "")
    has_redir_slash = url.rfind("//") > 7
    evidence["Redirecting//"] = _ev(-1 if has_redir_slash else 1, True, "'//' after position 7" if has_redir_slash else "")
    has_dash = "-" in host
    evidence["PrefixSuffix-"] = _ev(-1 if has_dash else 1, True, "'-' in hostname" if has_dash else "")

    sub_count = len(sub_labels)
    if sub_count == 0:
        evidence["SubDomains"] = _ev(1, True, "0 subdomains")
    elif sub_count == 1:
        evidence["SubDomains"] = _ev(0, True, "1 subdomain")
    else:
        evidence["SubDomains"] = _ev(-1, True, f"{sub_count} subdomains")

    non_std_port = parsed.port not in (None, 80, 443)
    evidence["NonStdPort"] = _ev(-1 if non_std_port else 1, True, f"port {parsed.port}" if non_std_port else "")
    https_in_host = "https" in host
    evidence["HTTPSDomainURL"] = _ev(-1 if https_in_host else 1, True, "'https' in hostname" if https_in_host else "")

    # 2. Certificate / registration
    if scheme != "https":
        evidence["HTTPS"] = _ev(-1, True, "no HTTPS")
    elif tls.get("verified"):
        cert_age = tls.get("age_days")
        if cert_age is not None and cert_age < 7:
            evidence["HTTPS"] = _ev(0, True, f"{cert_age} days")
        else:
            note = f"{cert_age} days" if cert_age is not None else "verified TLS"
            evidence["HTTPS"] = _ev(1, True, note)
    elif tls.get("reachable"):
        evidence["HTTPS"] = _ev(0, True, "TLS unverified")
    elif not dns_ok:
        evidence["HTTPS"] = _ev(0, False, "site unreachable")
    elif tls.get("error") == "port-not-checked":
        evidence["HTTPS"] = _ev(0, False, "port not checked")
    else:
        evidence["HTTPS"] = _ev(-1, True, "HTTPS unreachable")

    if ip_host:
        evidence["DomainRegLen"] = _ev(-1, True, "IP host")
        evidence["AgeofDomain"] = _ev(-1, True, "IP host")
        evidence["DNSRecording"] = _ev(1 if dns_ok else -1, True, "DNS ok" if dns_ok else "no DNS")
    else:
        exp_days = rdap.get("expires_in_days")
        if exp_days is not None:
            evidence["DomainRegLen"] = _ev(-1 if exp_days <= 365 else 1, True, f"expires in {exp_days} days")
        else:
            evidence["DomainRegLen"] = _unverified("DomainRegLen", "RDAP expiration unavailable")

        age_days = rdap.get("age_days")
        if age_days is not None:
            evidence["AgeofDomain"] = _ev(1 if age_days >= 180 else -1, True, f"{age_days} days")
        else:
            evidence["AgeofDomain"] = _unverified("AgeofDomain", "RDAP age unavailable")

        rdap_found = rdap.get("found")
        if rdap_found is True:
            evidence["DNSRecording"] = _ev(1, True, "RDAP record found")
        elif rdap_found is False:
            evidence["DNSRecording"] = _ev(-1, True, "no RDAP record")
        else:
            evidence["DNSRecording"] = _ev(1 if dns_ok else -1, True, "DNS resolves" if dns_ok else "DNS failed")

    # 3. Popularity & blocklist
    if popularity.get("known"):
        for feat in ("WebsiteTraffic", "PageRank", "GoogleIndex", "LinksPointingToPage"):
            evidence[feat] = _ev(1, True, "curated well-known domain")
    elif popularity.get("rank") is not None:
        rank = int(popularity["rank"])
        val = 1 if rank <= 100_000 else 0
        evidence["WebsiteTraffic"] = _ev(val, True, f"Tranco #{rank}")
        evidence["PageRank"] = _ev(val, True, f"Tranco #{rank}")
        evidence["GoogleIndex"] = _unverified("GoogleIndex", "service retired")
        evidence["LinksPointingToPage"] = _unverified("LinksPointingToPage", "service retired")
    elif popularity.get("list_loaded"):
        evidence["WebsiteTraffic"] = _ev(-1, True, "not in Tranco top 1M")
        evidence["PageRank"] = _unverified("PageRank", "service retired")
        evidence["GoogleIndex"] = _unverified("GoogleIndex", "service retired")
        evidence["LinksPointingToPage"] = _unverified("LinksPointingToPage", "service retired")
    else:
        for feat in ("WebsiteTraffic", "PageRank", "GoogleIndex", "LinksPointingToPage"):
            evidence[feat] = _unverified(feat, "no traffic list loaded")

    blocklist_loaded = bool(popularity.get("blocklist_loaded"))
    evidence["StatsReport"] = _ev(
        -1 if blocked else 1,
        bool(blocked or blocklist_loaded),
        "blocklist match" if blocked else ("not on blocklist" if blocklist_loaded else "no blocklist loaded"),
    )

    # 4. Page content
    html = (getattr(fetch, "html", "") or "") if fetch else ""
    fetch_ok = bool(fetch and getattr(fetch, "ok", False) and html)
    redirects = list(getattr(fetch, "redirects", []) or []) if fetch else []
    has_password_field = bool(_PASSWORD_RE.search(html)) if html else False

    if fetch_ok:
        final_url = getattr(fetch, "final_url", None) or url
        final_host = (urlsplit(final_url).hostname or host).lower()
        _, base_reg, _ = split_domain(final_host)
        soup = BeautifulSoup(html, "lxml")

        def is_external(link: str | None) -> bool | None:
            raw = (link or "").strip()
            if not raw or raw.startswith("#"):
                return None
            low = raw.lower()
            if low.startswith(("javascript:", "mailto:", "tel:", "data:")):
                return None
            resolved = urljoin(final_url, raw)
            target_host = (urlsplit(resolved).hostname or "").lower()
            if not target_host:
                return None
            _, target_reg, _ = split_domain(target_host)
            return target_reg != base_reg

        # WebsiteForwarding
        n_red = len(redirects)
        if n_red <= 1:
            evidence["WebsiteForwarding"] = _ev(1, True, f"{n_red} redirects")
        elif n_red <= 3:
            evidence["WebsiteForwarding"] = _ev(0, True, f"{n_red} redirects")
        else:
            evidence["WebsiteForwarding"] = _ev(-1, True, f"{n_red} redirects")

        # Favicon
        ext_favicon = False
        for tag in soup.find_all("link"):
            rel_vals = tag.get("rel") or []
            if isinstance(rel_vals, str):
                rel_vals = [rel_vals]
            if any("icon" in r.lower() for r in rel_vals):
                if is_external(tag.get("href")) is True:
                    ext_favicon = True
                    break
        evidence["Favicon"] = _ev(-1 if ext_favicon else 1, True, "external favicon" if ext_favicon else "")

        # RequestURL
        req_total = 0
        req_ext = 0
        for tag in soup.find_all(["img", "video", "audio", "embed", "source"]):
            src = tag.get("src")
            ext_flag = is_external(src)
            if ext_flag is not None:
                req_total += 1
                if ext_flag:
                    req_ext += 1
        req_pct = (req_ext / req_total * 100.0) if req_total else 0.0
        if req_pct < 22:
            req_val = 1
        elif req_pct <= 61:
            req_val = 0
        else:
            req_val = -1
        evidence["RequestURL"] = _ev(req_val, True, f"{round(req_pct)}% external media" if req_total else "no media tags")

        # AnchorURL
        anchors = soup.find_all("a")
        if not anchors:
            evidence["AnchorURL"] = _ev(0, True, "no anchors")
        else:
            bad_anchors = 0
            for a in anchors:
                href = (a.get("href") or "").strip()
                if (
                    not href
                    or href == "#"
                    or href.lower().startswith("javascript:")
                    or is_external(href) is True
                ):
                    bad_anchors += 1
            anc_pct = bad_anchors / len(anchors) * 100.0
            if anc_pct < 31:
                anc_val = 1
            elif anc_pct <= 67:
                anc_val = 0
            else:
                anc_val = -1
            evidence["AnchorURL"] = _ev(anc_val, True, f"{round(anc_pct)}% of links are empty or external")

        # LinksInScriptTags
        ls_total = 0
        ls_ext = 0
        for tag in soup.find_all("script"):
            ext_flag = is_external(tag.get("src"))
            if ext_flag is not None:
                ls_total += 1
                if ext_flag:
                    ls_ext += 1
        for tag in soup.find_all("link"):
            ext_flag = is_external(tag.get("href"))
            if ext_flag is not None:
                ls_total += 1
                if ext_flag:
                    ls_ext += 1
        if ls_total == 0:
            evidence["LinksInScriptTags"] = _ev(1, True, "no script/link tags")
        else:
            ls_pct = ls_ext / ls_total * 100.0
            if ls_pct < 17:
                ls_val = 1
            elif ls_pct <= 81:
                ls_val = 0
            else:
                ls_val = -1
            evidence["LinksInScriptTags"] = _ev(ls_val, True, f"{round(ls_pct)}% external script/link")

        # ServerFormHandler
        forms = soup.find_all("form")
        sfh_val = 1
        sfh_note = ""
        for form in forms:
            action = (form.get("action") or "").strip()
            low_act = action.lower()
            if low_act in ("", "#", "about:blank") or low_act.startswith("javascript:"):
                sfh_val = -1
                sfh_note = "empty/javascript form action"
                break
            if is_external(action) is True:
                sfh_val = 0
                sfh_note = "external form action"
        evidence["ServerFormHandler"] = _ev(sfh_val, True, sfh_note)

        # InfoEmail
        mailto_form = any(
            (form.get("action") or "").strip().lower().startswith("mailto:")
            for form in forms
        )
        evidence["InfoEmail"] = _ev(
            -1 if mailto_form else 1, True, "form sends to an email address" if mailto_form else ""
        )

        # AbnormalURL (canonical / og:url mismatch)
        abnormal = False
        for tag in soup.find_all("link"):
            rel_vals = tag.get("rel") or []
            if isinstance(rel_vals, str):
                rel_vals = [rel_vals]
            if any(r.lower() == "canonical" for r in rel_vals):
                if is_external(tag.get("href")) is True:
                    abnormal = True
                    break
        if not abnormal:
            og_url = soup.find("meta", attrs={"property": "og:url"})
            if og_url and is_external(og_url.get("content")) is True:
                abnormal = True
        evidence["AbnormalURL"] = _ev(-1 if abnormal else 1, True, "canonical/og:url mismatch" if abnormal else "")

        # StatusBarCust
        status_cust = bool(_STATUS_BAR_RE.search(html))
        evidence["StatusBarCust"] = _ev(-1 if status_cust else 1, True, "window.status override" if status_cust else "")

        # DisableRightClick
        no_rc = bool(_RIGHT_CLICK_RE.search(html))
        evidence["DisableRightClick"] = _ev(-1 if no_rc else 1, True, "right-click disabled" if no_rc else "")

        # UsingPopupWindow
        popup_pw = ("window.open(" in html.lower()) and has_password_field
        evidence["UsingPopupWindow"] = _ev(-1 if popup_pw else 1, True, "popup with password field" if popup_pw else "")

        # IframeRedirection
        hidden_iframe = False
        for iframe in soup.find_all("iframe"):
            fb = str(iframe.get("frameborder", "")).strip()
            w = str(iframe.get("width", "")).strip().lower()
            h = str(iframe.get("height", "")).strip().lower()
            style = str(iframe.get("style", "")).lower().replace(" ", "")
            if (
                fb == "0"
                or w in ("0", "1", "0px", "1px")
                or h in ("0", "1", "0px", "1px")
                or "display:none" in style
                or "visibility:hidden" in style
            ):
                hidden_iframe = True
                break
        evidence["IframeRedirection"] = _ev(-1 if hidden_iframe else 1, True, "hidden/borderless iframe" if hidden_iframe else "")
    else:
        fetch_note = getattr(fetch, "error", None) or "page not fetched"
        for feat in _PAGE_CONTENT_FEATURES:
            evidence[feat] = _unverified(feat, fetch_note)

    vector = [evidence[name]["value"] for name in FEATURES]
    meta = {
        "host": host,
        "registrable_domain": registrable,
        "scheme": scheme,
        "subdomain_levels": len(sub_labels),
        "redirects": redirects,
        "has_password_field": has_password_field,
    }
    return {"vector": vector, "evidence": evidence, "meta": meta}
