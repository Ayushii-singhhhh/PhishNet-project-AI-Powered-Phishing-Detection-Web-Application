"""Scan orchestration, risk scoring, plain-English signals, and report assembly."""

from __future__ import annotations

import re
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app import features, knowledge, netsafe, rdap
from app.models import Ensemble

_ensemble_lock = threading.Lock()
_ensemble_instance: Ensemble | None = None

_LEVEL_ORDER = {"bad": 0, "warn": 1, "good": 2, "info": 3}

_DOMAIN_REG_GROUP = {"DomainRegLen", "AgeofDomain", "DNSRecording"}
_PAGE_CONTENT_GROUP = {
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
}
_POPULARITY_GROUP = {
    "WebsiteTraffic",
    "PageRank",
    "GoogleIndex",
    "LinksPointingToPage",
    "StatsReport",
}

_GOOD_FEATURE_SIGNALS = {"HTTPS", "AgeofDomain", "WebsiteTraffic"}

# (text for -1, text for +1 or None, text for 0 or None)
FEATURE_TEXT: dict[str, tuple[str | None, str | None, str | None]] = {
    "UsingIP": ("URL uses a raw IP address instead of a domain name", None, None),
    "LongURL": ("Unusually long URL", None, "Moderately long URL"),
    "ShortURL": ("Uses a URL shortening service that hides the destination", None, None),
    "Symbol@": ("Contains an '@' symbol, which can obscure the real host", None, None),
    "Redirecting//": ("Contains an extra '//' redirect pattern in the URL path", None, None),
    "PrefixSuffix-": ("Domain contains a hyphen, often used in lookalike domains", None, None),
    "SubDomains": ("Multiple subdomain levels in the hostname", None, "Uses a subdomain"),
    "HTTPS": ("Site does not use HTTPS", "Valid HTTPS certificate", "HTTPS certificate could not be fully verified"),
    "DomainRegLen": ("Domain registration expires within a year", None, None),
    "Favicon": ("Favicon is loaded from an external domain", None, None),
    "NonStdPort": ("URL specifies a non-standard network port", None, None),
    "HTTPSDomainURL": ("Hostname contains the text 'https' to appear secure", None, None),
    "RequestURL": ("Most page media is loaded from external domains", None, "Some page media is loaded from external domains"),
    "AnchorURL": ("Many page links are empty, JavaScript, or point externally", None, "Several page links are empty or point externally"),
    "LinksInScriptTags": ("Most scripts or stylesheets load from external domains", None, "Some scripts or stylesheets load from external domains"),
    "ServerFormHandler": ("Form submits to an empty, blank, or JavaScript target", None, "Form submits to an external domain"),
    "InfoEmail": ("Page appears to submit form data via email (mailto/mail)", None, None),
    "AbnormalURL": ("Canonical or Open Graph URL points to a different domain", None, None),
    "WebsiteForwarding": ("Page redirected 4 or more times", None, "Page redirected 2-3 times"),
    "StatusBarCust": ("Page attempts to customize the browser status bar", None, None),
    "DisableRightClick": ("Page attempts to disable right-click context menu", None, None),
    "UsingPopupWindow": ("Page opens popup windows alongside a password field", None, None),
    "IframeRedirection": ("Page embeds a hidden or borderless iframe", None, None),
    "AgeofDomain": ("Domain is less than 6 months old", "Domain has been registered for at least 6 months", None),
    "DNSRecording": ("Domain lacks an active DNS/RDAP registration record", None, None),
    "WebsiteTraffic": ("Domain is absent from top-traffic rankings", "Recognized in web traffic rankings", "Moderate web traffic ranking"),
    "PageRank": ("Low PageRank signal", None, None),
    "GoogleIndex": ("Not confirmed in search index", None, None),
    "LinksPointingToPage": ("Few external links pointing to this page", None, None),
    "StatsReport": ("Domain matched a known phishing or malware blocklist", None, None),
}


class InvalidUrl(ValueError):
    """Raised when a user-supplied URL fails validation."""


def _get_ensemble() -> Ensemble:
    global _ensemble_instance
    if _ensemble_instance is None:
        with _ensemble_lock:
            if _ensemble_instance is None:
                _ensemble_instance = Ensemble()
    return _ensemble_instance


def normalize(raw: str) -> str:
    """Validate and normalize a user-supplied URL, raising InvalidUrl on bad input."""
    text = (raw or "").strip()
    if not text:
        raise InvalidUrl("Please enter a URL to scan.")
    if len(text) > 2048:
        raise InvalidUrl("URL is too long (maximum 2048 characters).")
    if re.search(r"[\s'\"<>]", text):
        raise InvalidUrl("URL cannot contain spaces, quotes, or angle brackets.")

    if "://" not in text:
        if text.startswith("//"):
            raise InvalidUrl("Please enter a valid http:// or https:// URL.")
        text = f"https://{text}"

    try:
        parsed = urlsplit(text)
        _ = parsed.port
    except ValueError as exc:
        raise InvalidUrl("URL contains an invalid port.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidUrl("Only http:// and https:// URLs are supported.")

    host = (parsed.hostname or "").strip().lower()
    if not host or ("." not in host and not features.is_ip(host)):
        raise InvalidUrl("Please enter a valid domain name or IP address.")

    return urlunsplit((scheme, parsed.netloc, parsed.path, parsed.query, ""))


def display_url(url: str) -> str:
    """Format URL as scheme://host/path with any query replaced by '?...'."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if parsed.port and (
        (scheme == "http" and parsed.port != 80)
        or (scheme == "https" and parsed.port != 443)
    ):
        host_part = f"{host}:{parsed.port}"
    else:
        host_part = host
    path = parsed.path or "/"
    query_marker = "?..." if parsed.query else ""
    return f"{scheme}://{host_part}{path}{query_marker}"


def _add_signal(
    signals: list[dict[str, Any]],
    *,
    level: str,
    title: str,
    detail: str = "",
    points: int = 0,
    key: str,
) -> None:
    signals.append(
        {
            "level": level,
            "title": title,
            "detail": detail,
            "points": points,
            "key": key,
        }
    )


def _is_free_host(host: str, registrable: str) -> bool:
    if registrable in knowledge.FREE_HOSTS or host in knowledge.FREE_HOSTS:
        return True
    return any(host.endswith(f".{fh}") for fh in knowledge.FREE_HOSTS)


def scan(raw_url: str) -> dict[str, Any]:
    """Run a full phishing scan on raw_url and return the structured report JSON."""
    had_scheme = "://" in (raw_url or "").strip()
    url = normalize(raw_url)
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    ext, registrable, sub_labels = features.split_domain(host)
    ip_host = features.is_ip(host)
    tls_port = parsed.port if (scheme == "https" and parsed.port) else 443

    with ThreadPoolExecutor(max_workers=4) as pool:
        dns_fut = pool.submit(netsafe.dns_resolves, host)
        tls_fut = pool.submit(netsafe.tls_info, host, tls_port)
        rdap_fut = None if ip_host else pool.submit(rdap.lookup, registrable)

        dns_ok = dns_fut.result()
        if dns_ok:
            fetch_fut = pool.submit(netsafe.safe_fetch, url)
            fetch = fetch_fut.result()
        else:
            fetch = netsafe.FetchResult(
                ok=False,
                error="dns-failed",
                final_url=None,
                status=None,
                html="",
                redirects=[],
            )
        tls = tls_fut.result()
        rdap_data = (
            rdap_fut.result()
            if rdap_fut is not None
            else {"found": None, "age_days": None, "expires_in_days": None}
        )

    if not had_scheme and not tls.get("reachable") and dns_ok:
        url = f"http://{url[len('https://'):]}"
        parsed = urlsplit(url)
        scheme = "http"
        fetch = netsafe.safe_fetch(url)

    popularity = knowledge.popularity(registrable)
    blocked = knowledge.is_blocked(host, registrable)
    feat_result = features.extract(
        url,
        fetch=fetch,
        tls=tls,
        rdap=rdap_data,
        dns_ok=dns_ok,
        popularity=popularity,
        blocked=blocked,
    )
    evidence = feat_result["evidence"]
    meta = feat_result["meta"]
    probs = _get_ensemble().predict(feat_result["vector"])

    signals: list[dict[str, Any]] = []

    # 4a. Signals from verified features
    for name in features.FEATURES:
        ev = evidence[name]
        if not ev["verified"]:
            continue
        if ip_host and name in ("AgeofDomain", "DomainRegLen"):
            continue

        val = ev["value"]
        note = ev.get("note", "")
        neg_txt, pos_txt, zero_txt = FEATURE_TEXT[name]

        if name == "HTTPS" and val == -1 and scheme == "https":
            _add_signal(
                signals,
                level="bad",
                title="A secure HTTPS connection could not be established",
                detail="",
                points=0,
                key=f"feat_{name}",
            )
            continue

        if val == -1 and neg_txt:
            detail = "" if name in ("SubDomains", "LongURL", "WebsiteForwarding") else note
            _add_signal(
                signals,
                level="bad",
                title=neg_txt,
                detail=detail,
                points=0,
                key=f"feat_{name}",
            )
        elif val == 0 and zero_txt:
            detail = "" if name in ("SubDomains", "LongURL", "WebsiteForwarding") else note
            _add_signal(
                signals,
                level="warn",
                title=zero_txt,
                detail=detail,
                points=0,
                key=f"feat_{name}",
            )
        elif val == 1 and pos_txt and name in _GOOD_FEATURE_SIGNALS:
            _add_signal(
                signals,
                level="good",
                title=pos_txt,
                detail=note,
                points=0,
                key=f"feat_{name}",
            )

    # 4b. Rule signals with risk points
    if any(lbl.startswith("xn--") for lbl in host.split(".")):
        _add_signal(
            signals,
            level="bad",
            title="Internationalized (punycode) domain name",
            detail="Punycode domains can be used for homograph attacks",
            points=25,
            key="punycode",
        )

    domain_label = ext.domain or registrable.split(".", 1)[0]
    brand_hit = knowledge.brand_check(
        host, registrable, domain_label, sub_labels, parsed.path
    )
    if brand_hit:
        if brand_hit["kind"] in ("lookalike", "typosquat"):
            _add_signal(
                signals,
                level="bad",
                title=f"Possible impersonation of {brand_hit['domain']}",
                detail=f"Detected {brand_hit['kind']} in {brand_hit['where']}",
                points=40,
                key="brand_impersonation",
            )
        elif brand_hit["kind"] == "path":
            _add_signal(
                signals,
                level="warn",
                title=f"Brand name '{brand_hit['brand']}' appears in URL path",
                detail=f"Official domain is {brand_hit['domain']}",
                points=10,
                key="brand_in_path",
            )

    if _is_free_host(host, registrable):
        _add_signal(
            signals,
            level="warn",
            title="Hosted on a free-tier platform",
            detail=registrable,
            points=8,
            key="free_hosting",
        )

    tld = (ext.suffix.split(".")[-1].lower() if ext.suffix else "")
    if tld in knowledge.RISKY_TLDS:
        _add_signal(
            signals,
            level="warn",
            title=f"Uses a higher-risk TLD (.{tld})",
            detail="",
            points=8,
            key="risky_tld",
        )

    is_well_known = bool(
        popularity["known"] and (host == registrable or host == f"www.{registrable}")
    )
    kw_hits = knowledge.keyword_hits(host, parsed.path)
    if len(kw_hits) >= 2 and not popularity["known"]:
        _add_signal(
            signals,
            level="warn",
            title="Multiple sensitive keywords in URL",
            detail=", ".join(kw_hits[:5]),
            points=8,
            key="scam_keywords",
        )

    if registrable in features.SHORTENERS or host in features.SHORTENERS:
        _add_signal(
            signals,
            level="bad",
            title="Shortened URL obscures final destination",
            detail=registrable,
            points=25,
            key="shortener",
        )

    if ip_host:
        _add_signal(
            signals,
            level="bad",
            title="Direct IP address used instead of domain name",
            detail=host,
            points=30,
            key="ip_host",
        )

    if meta["has_password_field"] and scheme != "https":
        _add_signal(
            signals,
            level="bad",
            title="Password field on an unencrypted HTTP page",
            detail="",
            points=15,
            key="password_no_https",
        )

    if "@" in url:
        _add_signal(
            signals,
            level="warn",
            title="URL contains '@' character",
            detail="",
            points=8,
            key="at_symbol",
        )

    domain_age = rdap_data.get("age_days")
    if not ip_host and domain_age is not None:
        if domain_age < 30:
            _add_signal(
                signals,
                level="bad",
                title="Very newly registered domain",
                detail=f"{domain_age} days old",
                points=15,
                key="domain_very_new",
            )
        elif domain_age < 90:
            _add_signal(
                signals,
                level="warn",
                title="Recently registered domain",
                detail=f"{domain_age} days old",
                points=6,
                key="domain_new",
            )
        elif domain_age > 730:
            _add_signal(
                signals,
                level="good",
                title="Established domain (over 2 years old)",
                detail=f"{domain_age} days old",
                points=0,
                key="domain_established",
            )

    if tls.get("verified") and tls.get("age_days") is not None and tls["age_days"] < 7:
        _add_signal(
            signals,
            level="warn",
            title="TLS certificate issued less than 7 days ago",
            detail=f"{tls['age_days']} days old",
            points=4,
            key="new_cert",
        )

    if meta["has_password_field"] and not ip_host and (domain_age is None or domain_age < 90):
        _add_signal(
            signals,
            level="bad",
            title="Password form on a new or unverified-age domain",
            detail="",
            points=10,
            key="password_young_domain",
        )

    final_blocklisted = False
    if fetch.ok and fetch.final_url:
        final_parsed = urlsplit(fetch.final_url)
        final_host = (final_parsed.hostname or "").lower()
        final_ext, final_reg, final_subs = features.split_domain(final_host)
        if final_reg and final_reg != registrable:
            _add_signal(
                signals,
                level="warn",
                title=f"Redirected to a different domain ({final_reg})",
                detail="",
                points=6,
                key="cross_domain_redirect",
            )
            if knowledge.is_blocked(final_host, final_reg):
                final_blocklisted = True
                _add_signal(
                    signals,
                    level="bad",
                    title="Final redirect destination is blocklisted",
                    detail=final_reg,
                    points=100,
                    key="final_blocklisted",
                )
            else:
                final_label = final_ext.domain or final_reg.split(".", 1)[0]
                final_brand = knowledge.brand_check(
                    final_host, final_reg, final_label, final_subs, final_parsed.path
                )
                if final_brand and final_brand["kind"] in ("lookalike", "typosquat"):
                    _add_signal(
                        signals,
                        level="bad",
                        title=f"Final redirect destination may impersonate {final_brand['domain']}",
                        detail=final_reg,
                        points=30,
                        key="final_brand_impersonation",
                    )

    if not dns_ok:
        _add_signal(
            signals,
            level="warn",
            title="Domain did not resolve via DNS",
            detail="",
            points=5,
            key="dns_unresolved",
        )

    # 4c. Well-known site signal
    if is_well_known:
        _add_signal(
            signals,
            level="good",
            title="Recognized well-known domain",
            detail=registrable,
            points=0,
            key="well_known_site",
        )

    # 5. Risk score
    raw_risk = probs["mean"] * 100.0 + sum(s["points"] for s in signals)
    if is_well_known:
        raw_risk = min(raw_risk, 6.0)
    if blocked or final_blocklisted:
        raw_risk = 100.0
    risk = int(round(max(0.0, min(100.0, raw_risk))))

    # 6. Verdict
    unreachable = (not dns_ok) or (not fetch.ok and not tls.get("reachable"))
    if unreachable and risk < 60:
        verdict = {
            "id": "unreachable",
            "label": "Could not reach this site",
            "advice": "This address did not respond, so page content could not be inspected; treat unexpected links with caution.",
        }
    elif risk >= 60:
        verdict = {
            "id": "phishing",
            "label": "Likely phishing",
            "advice": "Multiple high-risk indicators were detected; avoid entering credentials, personal details, or payment information.",
        }
    elif risk >= 30:
        verdict = {
            "id": "suspicious",
            "label": "Suspicious",
            "advice": "Some warning signs were found; verify the domain independently before signing in or sharing sensitive data.",
        }
    else:
        verdict = {
            "id": "safe",
            "label": "Looks safe",
            "advice": "No strong phishing indicators were found, though no automated check can guarantee a site is completely safe.",
        }

    # 7. Unverified groups
    unverified_feats = {
        name for name, ev in evidence.items() if not ev["verified"]
    }
    unverified: list[str] = []
    if unverified_feats & _DOMAIN_REG_GROUP:
        unverified.append("Domain registration data")
    if unverified_feats & _PAGE_CONTENT_GROUP:
        unverified.append("Page content (the site did not load)")
    if unverified_feats & _POPULARITY_GROUP:
        unverified.append("Popularity and search reputation")

    signals.sort(key=lambda s: _LEVEL_ORDER.get(s["level"], 99))
    verified_count = sum(1 for ev in evidence.values() if ev["verified"])

    return {
        "id": secrets.token_urlsafe(7),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "url": display_url(url),
        "host": host,
        "domain": registrable,
        "risk": risk,
        "verdict": verdict,
        "signals": signals,
        "unverified": unverified,
        "coverage": {
            "verified": verified_count,
            "total": len(features.FEATURES),
        },
        "models": {
            "random_forest": round(probs["random_forest"] * 100.0, 1),
            "svm": round(probs["svm"] * 100.0, 1),
            "ann": round(probs["ann"] * 100.0, 1),
            "mean": round(probs["mean"] * 100.0, 1),
        },
        "technical": {
            "ip_resolves": dns_ok,
            "https": scheme == "https" and bool(tls.get("verified")),
            "certificate_issuer": tls.get("issuer"),
            "certificate_age_days": tls.get("age_days"),
            "domain_age_days": rdap_data.get("age_days"),
            "domain_expires_in_days": rdap_data.get("expires_in_days"),
            "redirects": [display_url(r) for r in fetch.redirects],
            "final_url": display_url(fetch.final_url) if (fetch.ok and fetch.final_url) else None,
            "http_status": fetch.status,
        },
        "features": evidence,
    }
