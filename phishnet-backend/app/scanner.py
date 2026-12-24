"""Scan orchestration, risk scoring, plain-English signals, and report assembly."""

from __future__ import annotations

import re
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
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

_NON_WEB_SCHEME_RE = re.compile(
    r"(javascript|vbscript|data|blob|file|about|mailto|tel|sms|intent):", re.IGNORECASE
)

_UNKNOWN_RDAP: dict[str, Any] = {"found": None, "age_days": None, "expires_in_days": None}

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
    "InfoEmail": ("Page sends form data to an email address", None, None),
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

    if _NON_WEB_SCHEME_RE.match(text):
        raise InvalidUrl("Only http:// and https:// URLs are supported.")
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


def _site_of(host: str) -> str:
    """Return who controls a host: its registrable domain, or the full host on shared platforms."""
    return host if knowledge.is_shared_host(host) else features.split_domain(host)[1]


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _tls_port(url: str) -> int:
    parsed = urlsplit(url)
    return parsed.port if (parsed.scheme.lower() == "https" and parsed.port) else 443


def _lookup_age(host: str) -> dict[str, Any]:
    """Look up domain age, unless the domain belongs to a platform rather than the publisher."""
    if features.is_ip(host) or knowledge.is_shared_host(host):
        return dict(_UNKNOWN_RDAP)
    return rdap.lookup(features.split_domain(host)[1])


def _follow_redirector(url: str) -> list[str]:
    """Return the addresses behind link-forwarding pages such as google.com/url?q=..."""
    hops: list[str] = []
    while len(hops) < 3:
        target = knowledge.redirector_target(hops[-1] if hops else url)
        if target is None:
            break
        try:
            hops.append(normalize(target))
        except InvalidUrl:
            break
    return hops


def _destination_of(url: str, fetch: netsafe.FetchResult) -> str | None:
    """Return the final address if following the link leaves the original site."""
    final = fetch.final_url or (fetch.redirects[-1] if fetch.redirects else None)
    if not final:
        return None
    try:
        final = normalize(final)
    except InvalidUrl:
        return None  # app links such as intent:// or market://
    return final if _site_of(_host_of(final)) != _site_of(_host_of(url)) else None


@dataclass
class _Assessment:
    """The score and evidence for one address."""

    risk: int
    unreachable: bool
    signals: list[dict[str, Any]]
    evidence: dict[str, dict[str, Any]]
    probs: dict[str, float]
    tls: dict[str, Any]
    rdap: dict[str, Any]
    dns_ok: bool
    https: bool


def _assess(
    url: str,
    *,
    fetch: netsafe.FetchResult,
    tls: dict[str, Any],
    rdap_data: dict[str, Any],
    dns_ok: bool,
) -> _Assessment:
    """Score one address from its URL, network checks and page content."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    ext, registrable, sub_labels = features.split_domain(host)
    ip_host = features.is_ip(host)
    shared_host = knowledge.is_shared_host(host)

    popularity = knowledge.popularity(registrable)
    if shared_host:  # the platform is popular; that says nothing about this page
        popularity = {**popularity, "known": False, "rank": None}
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
    domain_age = rdap_data.get("age_days")
    if brand_hit:
        if brand_hit["kind"] == "same-name":
            # google.co.za is really Google; a brand name registered recently rarely is.
            new = domain_age is not None and domain_age < 365
            _add_signal(
                signals,
                level="bad" if new else "warn",
                title=f"Uses the name {brand_hit['name']} on a different domain",
                detail=f"The main site is {brand_hit['domain']}",
                points=40 if new else 15,
                key="brand_same_name",
            )
        elif brand_hit["kind"] in ("lookalike", "typosquat"):
            _add_signal(
                signals,
                level="bad",
                title=f"Possible impersonation of {brand_hit['name']}",
                detail=f"The real site is {brand_hit['domain']}",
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

    if shared_host:
        _add_signal(
            signals,
            level="warn",
            title="Hosted on a platform where anyone can publish",
            detail=host,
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
    if blocked:
        raw_risk = 100.0
    risk = int(round(max(0.0, min(100.0, raw_risk))))

    return _Assessment(
        risk=risk,
        unreachable=(not dns_ok) or (not fetch.ok and not tls.get("reachable")),
        signals=signals,
        evidence=evidence,
        probs=probs,
        tls=tls,
        rdap=rdap_data,
        dns_ok=dns_ok,
        https=scheme == "https" and bool(tls.get("verified")),
    )


def _verdict(risk: int, unreachable: bool) -> dict[str, str]:
    if unreachable and risk < 60:
        return {
            "id": "unreachable",
            "label": "Could not reach this site",
            "advice": "This address did not respond, so page content could not be inspected; treat unexpected links with caution.",
        }
    if risk >= 60:
        return {
            "id": "phishing",
            "label": "Likely phishing",
            "advice": "Multiple high-risk indicators were detected; avoid entering credentials, personal details, or payment information.",
        }
    if risk >= 30:
        return {
            "id": "suspicious",
            "label": "Suspicious",
            "advice": "Some warning signs were found; verify the domain independently before signing in or sharing sensitive data.",
        }
    return {
        "id": "safe",
        "label": "Looks safe",
        "advice": "No strong phishing indicators were found, though no automated check can guarantee a site is completely safe.",
    }


def scan(raw_url: str) -> dict[str, Any]:
    """Run a full phishing scan on raw_url and return the structured report JSON."""
    had_scheme = "://" in (raw_url or "").strip()
    url = normalize(raw_url)
    host = _host_of(url)
    registrable = features.split_domain(host)[1]
    forwarded = _follow_redirector(url)

    with ThreadPoolExecutor(max_workers=3) as pool:
        dns_fut = pool.submit(netsafe.dns_resolves, host)
        tls_fut = pool.submit(netsafe.tls_info, host, _tls_port(url))
        rdap_fut = pool.submit(_lookup_age, host)

        dns_ok = dns_fut.result()
        if dns_ok:
            fetch = netsafe.safe_fetch(forwarded[-1] if forwarded else url)
        else:
            fetch = netsafe.FetchResult(
                ok=False, error="dns-failed", final_url=None, status=None, html="", redirects=[]
            )
        tls = tls_fut.result()
        rdap_data = rdap_fut.result()

    if not had_scheme and not tls.get("reachable") and dns_ok:
        url = f"http://{url[len('https://'):]}"
        fetch = netsafe.safe_fetch(forwarded[-1] if forwarded else url)
    fetch.redirects = forwarded + fetch.redirects

    origin = _assess(url, fetch=fetch, tls=tls, rdap_data=rdap_data, dns_ok=dns_ok)
    decided = origin
    signals = origin.signals

    # A link is as risky as the place it ends up, however trusted the first site is.
    destination: dict[str, Any] | None = None
    final_url = _destination_of(url, fetch)
    if final_url:
        final_host = _host_of(final_url)
        final_site = _site_of(final_host)
        with ThreadPoolExecutor(max_workers=3) as pool:
            dns_fut = pool.submit(netsafe.dns_resolves, final_host)
            tls_fut = pool.submit(netsafe.tls_info, final_host, _tls_port(final_url))
            rdap_fut = pool.submit(_lookup_age, final_host)
            target = _assess(
                final_url,
                fetch=fetch,
                tls=tls_fut.result(),
                rdap_data=rdap_fut.result(),
                dns_ok=dns_fut.result(),
            )
        destination = {
            "url": display_url(final_url),
            "host": final_host,
            "domain": final_site,
            "risk": target.risk,
        }
        shortened = registrable in features.SHORTENERS or host in features.SHORTENERS
        if shortened or target.risk >= origin.risk:
            decided = target
            signals = target.signals
        if not knowledge.same_owner(registrable, features.split_domain(final_host)[1]):
            _add_signal(
                signals,
                level="warn",
                title=(
                    f"Shortened link that leads to {final_site}"
                    if shortened
                    else f"Redirected to a different site ({final_site})"
                ),
                key="cross_domain_redirect",
            )

    risk = decided.risk
    blocked_hop = next(
        (
            hop_host
            for hop_host in map(_host_of, fetch.redirects)
            if hop_host and knowledge.is_blocked(hop_host, features.split_domain(hop_host)[1])
        ),
        None,
    )
    if blocked_hop:
        risk = 100
        _add_signal(
            signals,
            level="bad",
            title="The link passes through a blocklisted address",
            detail=blocked_hop,
            points=100,
            key="final_blocklisted",
        )
    verdict = _verdict(risk, decided.unreachable)
    evidence, probs = decided.evidence, decided.probs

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
        "domain": _site_of(host),
        "risk": risk,
        "verdict": verdict,
        "signals": signals,
        "unverified": unverified,
        "coverage": {
            "verified": verified_count,
            "total": len(features.FEATURES),
        },
        "destination": destination,
        "models": {
            "random_forest": round(probs["random_forest"] * 100.0, 1),
            "svm": round(probs["svm"] * 100.0, 1),
            "ann": round(probs["ann"] * 100.0, 1),
            "mean": round(probs["mean"] * 100.0, 1),
        },
        "technical": {
            "ip_resolves": decided.dns_ok,
            "https": decided.https,
            "certificate_issuer": decided.tls.get("issuer"),
            "certificate_age_days": decided.tls.get("age_days"),
            "domain_age_days": decided.rdap.get("age_days"),
            "domain_expires_in_days": decided.rdap.get("expires_in_days"),
            "redirects": [display_url(r) for r in fetch.redirects],
            "final_url": display_url(fetch.final_url) if (fetch.ok and fetch.final_url) else None,
            "http_status": fetch.status,
        },
        "features": evidence,
    }
