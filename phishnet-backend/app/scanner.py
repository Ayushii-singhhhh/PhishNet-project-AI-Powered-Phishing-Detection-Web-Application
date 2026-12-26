"""Scan orchestration, risk scoring, plain-English signals, and report assembly."""

from __future__ import annotations

import re
import secrets
import threading
import time
from collections.abc import Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app import feeds, features, knowledge, netsafe, page, rdap
from app.models import PhishModel

_model_lock = threading.Lock()
_model: PhishModel | None = None

# Network checks from every scan share these threads. A check that misses the deadline is
# reported as not measured and its thread is reused once it gives up.
_POOL = ThreadPoolExecutor(max_workers=48, thread_name_prefix="check")
_SCAN_BUDGET_SECONDS = 10.0
_FIRST_SITE_SHARE = 0.7  # the rest is kept for checking where a redirect leads

# Enough for several strong rules to reach "Likely phishing" (60) without the model. Lower
# caps were measured on live phishing links and missed a third of what this one catches.
_MAX_RULE_POINTS = 60

# On its own the model flagged one in five real sites with a hyphen in their name, because of
# how the 2015 training data was built. Without another warning sign it stays out of the
# warning zone. Live phishing almost always shows one.
_SUPPORTING_POINTS = 6
# The model already sees the domain's age, so a fairly young domain is not a second opinion.
_NOT_SUPPORT = {"domain_new"}
_MODEL_ALONE_LIMIT = 25.0
_YOUNG_DAYS = 90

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
_GOOD_FEATURE_SIGNALS = {"HTTPS", "AgeofDomain"}

_NON_WEB_SCHEME_RE = re.compile(
    r"(javascript|vbscript|data|blob|file|about|mailto|tel|sms|intent):", re.IGNORECASE
)

_UNKNOWN_TLS: dict[str, Any] = {
    "reachable": False,
    "verified": False,
    "issuer": None,
    "age_days": None,
    "error": "timeout",
}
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
}


class InvalidUrl(ValueError):
    """Raised when a user-supplied URL fails validation.

    The website has its own text for each code, in every language: errors in src/text/.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def get_model() -> PhishModel:
    global _model
    if _model is None:
        with _model_lock:
            if _model is None:
                _model = PhishModel()
    return _model


def normalize(raw: str) -> str:
    """Validate and normalize a user-supplied URL, raising InvalidUrl on bad input."""
    text = (raw or "").strip()
    if not text:
        raise InvalidUrl("empty", "Please enter a URL to scan.")
    if len(text) > 2048:
        raise InvalidUrl("too_long", "URL is too long (maximum 2048 characters).")
    if re.search(r"[\s'\"<>]", text):
        raise InvalidUrl("bad_characters", "URL cannot contain spaces, quotes, or angle brackets.")

    if _NON_WEB_SCHEME_RE.match(text):
        raise InvalidUrl("not_web", "Only http:// and https:// URLs are supported.")
    if "://" not in text:
        if text.startswith("//"):
            raise InvalidUrl("not_an_address", "Please enter a valid http:// or https:// URL.")
        text = f"https://{text}"

    try:
        parsed = urlsplit(text)
        _ = parsed.port
    except ValueError as exc:
        raise InvalidUrl("not_an_address", "URL contains an invalid port.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidUrl("not_web", "Only http:// and https:// URLs are supported.")

    host = (parsed.hostname or "").strip().lower()
    netloc = parsed.netloc
    if not host.isascii():
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidUrl("not_an_address", "Please enter a valid domain name or IP address.") from exc
        netloc = f"{ascii_host}:{parsed.port}" if parsed.port else ascii_host
        host = ascii_host
    if not host or ("." not in host and not features.is_ip(host)):
        raise InvalidUrl("not_an_address", "Please enter a valid domain name or IP address.")

    return urlunsplit((scheme, netloc, parsed.path, parsed.query, ""))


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
    **facts: Any,
) -> None:
    """Add one finding. The website words it from `key` and `facts`, not from the title."""
    signals.append(
        {
            "level": level,
            "title": title,
            "detail": detail,
            "points": points,
            "key": key,
            "facts": facts,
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


def _is_reported(url: str) -> bool:
    host = _host_of(url)
    listed = feeds.match(url)
    return bool(listed and listed.exact) or knowledge.is_blocked(
        host, features.split_domain(host)[1]
    )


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
    probability: float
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
    info: page.PageInfo,
) -> _Assessment:
    """Score one address from its URL, network checks and page content."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    ext, registrable, sub_labels = features.split_domain(host)
    ip_host = features.is_ip(host)
    shared_host = knowledge.is_shared_host(host)

    # The platform being popular says nothing about a page anyone could publish there.
    known = knowledge.popularity(registrable)["known"] and not shared_host
    listed = feeds.match(url)
    blocked = knowledge.is_blocked(host, registrable)
    feat_result = features.extract(
        url,
        fetch=fetch,
        tls=tls,
        rdap=rdap_data,
        dns_ok=dns_ok,
    )
    evidence = feat_result["evidence"]
    meta = feat_result["meta"]
    probability = get_model().phishing_probability(evidence)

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

    # 4b. Reports from other people
    if listed and listed.exact or blocked:
        _add_signal(
            signals,
            level="bad",
            title=f"Reported as suspected phishing by {listed.source if listed else 'our blocklist'}",
            detail=host,
            points=100,
            key="reported",
            source=listed.source if listed else None,
        )
    elif listed:
        _add_signal(
            signals,
            level="bad",
            title=f"Another page on this site was reported by {listed.source}",
            detail=host,
            points=30,
            key="reported_elsewhere",
            source=listed.source,
        )
    if info.host_warning:
        _add_signal(
            signals,
            level="bad",
            title="The hosting company has flagged this page as suspected phishing",
            detail="",
            points=45,
            key="host_warning",
        )

    # 4c. Rule signals with risk points
    # A non-English name on an English suffix; fully non-English addresses are ordinary.
    labels = host.split(".")
    if any(lbl.startswith("xn--") for lbl in labels) and not labels[-1].startswith("xn--"):
        _add_signal(
            signals,
            level="warn",
            title="The address uses letters from another alphabet",
            detail="Some look identical to ordinary letters",
            points=10,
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
                brand=brand_hit["name"],
                official=brand_hit["domain"],
            )
        elif brand_hit["kind"] == "contains":
            _add_signal(
                signals,
                level="warn",
                title=f"Uses the name {brand_hit['name']} inside its own",
                detail=f"The main site is {brand_hit['domain']}",
                points=20,
                key="brand_inside_name",
                brand=brand_hit["name"],
                official=brand_hit["domain"],
            )
        elif brand_hit["kind"] in ("lookalike", "typosquat"):
            foreign = knowledge.has_foreign_letters(domain_label)
            _add_signal(
                signals,
                level="bad",
                title=f"Possible impersonation of {brand_hit['name']}",
                detail=f"The real site is {brand_hit['domain']}",
                # Nobody writes a brand's name in another alphabet's letters by accident.
                points=50 if foreign and brand_hit["where"] == "domain" else 40,
                key="brand_impersonation",
                brand=brand_hit["name"],
                official=brand_hit["domain"],
            )
        elif brand_hit["kind"] == "path":
            _add_signal(
                signals,
                level="warn",
                title=f"Brand name '{brand_hit['brand']}' appears in URL path",
                detail=f"Official domain is {brand_hit['domain']}",
                points=10,
                key="brand_in_path",
                brand=brand_hit["name"],
                official=brand_hit["domain"],
            )

    page_brand = knowledge.page_brand(info.names, host, registrable, info.sensitive)
    if page_brand:
        _add_signal(
            signals,
            level="bad",
            title=f"The page presents itself as {page_brand.name}",
            detail=f"The real site is {page_brand.official[0]}",
            # No real brand runs its site on free hosting.
            points=52 if shared_host else 35 if info.sensitive else 25,
            key="page_brand",
            brand=page_brand.name,
            official=page_brand.official[0],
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
            ending=f".{tld}",
        )

    is_well_known = bool(
        known and (host == registrable or host == f"www.{registrable}")
    )
    kw_hits = knowledge.keyword_hits(host, parsed.path)
    if len(kw_hits) >= 2 and not known:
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
                days=domain_age,
            )
        elif domain_age < _YOUNG_DAYS:
            _add_signal(
                signals,
                level="warn",
                title="Recently registered domain",
                detail=f"{domain_age} days old",
                points=6,
                key="domain_new",
                days=domain_age,
            )
        elif domain_age > 730:
            _add_signal(
                signals,
                level="good",
                title="Established domain (over 2 years old)",
                detail=f"{domain_age} days old",
                points=0,
                key="domain_established",
                days=domain_age,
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

    if info.sensitive and not known and (domain_age is None or domain_age < _YOUNG_DAYS):
        _add_signal(
            signals,
            level="bad",
            title=(
                "Asks for a password on a new or unknown site"
                if info.asks_password
                else "Asks for an OTP, PIN, card or wallet details on a new or unknown site"
            ),
            detail="",
            points=15,
            key="password_young_domain",
            password=info.asks_password,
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

    # 4d. Well-known site signal
    if is_well_known:
        _add_signal(
            signals,
            level="good",
            title="Recognized well-known domain",
            detail=registrable,
            points=0,
            key="well_known_site",
            brand=knowledge.official_name(registrable),
        )

    # 5. Risk score
    points = sum(s["points"] for s in signals)
    base = probability * 100.0
    support = sum(s["points"] for s in signals if s["key"] not in _NOT_SUPPORT)
    if support < _SUPPORTING_POINTS:
        base = min(base, _MODEL_ALONE_LIMIT)
    raw_risk = base + min(_MAX_RULE_POINTS, points)
    if is_well_known:
        raw_risk = min(raw_risk, 6.0)
    if blocked or (listed and listed.exact):
        raw_risk = 100.0
    risk = int(round(max(0.0, min(100.0, raw_risk))))

    return _Assessment(
        risk=risk,
        unreachable=(not dns_ok) or (not fetch.ok and not tls.get("reachable")),
        signals=signals,
        evidence=evidence,
        probability=probability,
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


def _result(future: Future, until: float, default: Any) -> Any:
    """Return a check's result, or default if it is not ready by the deadline."""
    try:
        return future.result(timeout=max(0.0, until - time.monotonic()))
    except TimeoutError:
        future.cancel()
        return default


def _page_result(future: Future, until: float) -> netsafe.FetchResult:
    return _result(future, until, netsafe.FetchResult(False, "timeout", None, None, "", []))


def _as_finished(futures: Iterable[Future], until: float) -> Iterator[Future]:
    """Yield each check when it finishes, and whatever is left at the deadline."""
    waiting = set(futures)
    while waiting:
        left = max(0.0, until - time.monotonic())
        done, waiting = wait(waiting, timeout=left, return_when=FIRST_COMPLETED)
        if not done:
            done, waiting = waiting, set()
        yield from done


def _step(name: str, status: str, **facts: Any) -> dict[str, Any]:
    """Describe a finished check: done, warn, bad, or unknown if it could not be measured."""
    return {"step": name, "status": status, **facts}


def _lists_step(urls: list[str]) -> dict[str, Any]:
    if any(_is_reported(url) for url in urls):
        return _step("lists", "bad")
    return _step("lists", "warn" if any(feeds.match(url) for url in urls) else "done")


def _age_step(rdap_data: dict[str, Any]) -> dict[str, Any]:
    days = rdap_data.get("age_days")
    if days is None:
        return _step("age", "unknown")
    return _step("age", "warn" if days < _YOUNG_DAYS else "done", days=days)


def _certificate_step(tls: dict[str, Any]) -> dict[str, Any]:
    if tls.get("verified"):
        return _step("certificate", "done")
    return _step("certificate", "warn" if tls.get("reachable") else "unknown")


def _page_step(fetch: netsafe.FetchResult) -> dict[str, Any]:
    return _step("page", "done" if fetch.ok else "unknown")


def scan(raw_url: str) -> dict[str, Any]:
    """Run a full phishing scan on raw_url and return the structured report JSON."""
    *_, last = scan_steps(raw_url)
    return last["report"]


def scan_steps(raw_url: str) -> Iterator[dict[str, Any]]:
    """Run a scan, yielding each check as it finishes and then {"report": ...}.

    If the link leads to another site, its checks are yielded again for that site.
    """
    started = time.monotonic()
    first_until = started + _SCAN_BUDGET_SECONDS * _FIRST_SITE_SHARE
    until = started + _SCAN_BUDGET_SECONDS
    had_scheme = "://" in (raw_url or "").strip()
    url = normalize(raw_url)
    host = _host_of(url)
    registrable = features.split_domain(host)[1]
    forwarded = _follow_redirector(url)
    yield _step("address", "done")
    yield _lists_step([url, *forwarded])

    page_url = forwarded[-1] if forwarded else url
    page_fut = _POOL.submit(netsafe.safe_fetch, page_url, deadline=first_until)
    dns_fut = _POOL.submit(netsafe.dns_resolves, host)
    tls_fut = _POOL.submit(netsafe.tls_info, host, _tls_port(url))
    rdap_fut = _POOL.submit(_lookup_age, host)
    for future in _as_finished((tls_fut, rdap_fut, page_fut), first_until):
        if future is tls_fut:
            tls = _result(tls_fut, first_until, _UNKNOWN_TLS)
            yield _certificate_step(tls)
        elif future is rdap_fut:
            rdap_data = _result(rdap_fut, first_until, _UNKNOWN_RDAP)
            yield _age_step(rdap_data)
        else:
            fetch = _page_result(page_fut, first_until)
            page_done = fetch.ok and not _destination_of(url, fetch)
            if page_done:
                yield _page_step(fetch)
    dns_ok = _result(dns_fut, first_until, True)

    if not had_scheme and not tls.get("reachable") and dns_ok:
        url = f"http://{url[len('https://'):]}"
        page_url = forwarded[-1] if forwarded else url
        page_fut = _POOL.submit(netsafe.safe_fetch, page_url, deadline=first_until + 2)
        fetch = _page_result(page_fut, first_until + 2)
    fetch.redirects = forwarded + fetch.redirects

    info = page.inspect(fetch)

    origin = _assess(
        url, fetch=fetch, tls=tls, rdap_data=rdap_data, dns_ok=dns_ok, info=info
    )
    decided = origin
    signals = origin.signals

    judged = _site_of(host)
    shortened = registrable in features.SHORTENERS or host in features.SHORTENERS
    # A link is as risky as the place it ends up, however trusted the first site is.
    destination: dict[str, Any] | None = None
    final_url = _destination_of(url, fetch)
    if final_url:
        final_host = _host_of(final_url)
        final_site = _site_of(final_host)
        dns_fut = _POOL.submit(netsafe.dns_resolves, final_host)
        tls_fut = _POOL.submit(netsafe.tls_info, final_host, _tls_port(final_url))
        rdap_fut = _POOL.submit(_lookup_age, final_host)
        yield _lists_step([url, *fetch.redirects, final_url])
        final_tls = _result(tls_fut, until, _UNKNOWN_TLS)
        yield _certificate_step(final_tls)
        final_rdap = _result(rdap_fut, until, _UNKNOWN_RDAP)
        yield _age_step(final_rdap)
        target = _assess(
            final_url,
            fetch=fetch,
            tls=final_tls,
            rdap_data=final_rdap,
            dns_ok=_result(dns_fut, until, True),
            info=info,
        )
        destination = {
            "url": display_url(final_url),
            "host": final_host,
            "domain": final_site,
            "risk": target.risk,
        }
        if shortened or target.risk >= origin.risk:
            decided = target
            signals = target.signals
            judged = final_site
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
                site=final_site,
                shortened=shortened,
            )

    elif shortened and urlsplit(url).path.strip("/"):
        origin.unreachable = True  # without its destination, a short link was not checked

    if not page_done:
        yield _page_step(fetch)

    risk = decided.risk
    blocked_hop = next((_host_of(hop) for hop in fetch.redirects if _is_reported(hop)), None)
    if blocked_hop and risk < 100:
        risk = 100
        _add_signal(
            signals,
            level="bad",
            title="The link passes through an address reported as suspected phishing",
            detail=blocked_hop,
            points=100,
            key="final_blocklisted",
        )
    verdict = _verdict(risk, decided.unreachable)
    evidence = decided.evidence

    # 7. Unverified groups
    unverified_feats = {
        name for name, ev in evidence.items() if not ev["verified"]
    }
    unverified: list[str] = []
    if unverified_feats & _DOMAIN_REG_GROUP:
        unverified.append("Domain registration data")
    if unverified_feats & _PAGE_CONTENT_GROUP:
        unverified.append("Page content (the site did not load)")

    signals.sort(key=lambda s: (_LEVEL_ORDER.get(s["level"], 99), -s["points"]))
    verified_count = sum(1 for ev in evidence.values() if ev["verified"])

    report = {
        "id": secrets.token_urlsafe(7),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "url": display_url(url),
        "host": host,
        "domain": _site_of(host),
        "judged": judged,  # the site the findings describe
        "risk": risk,
        "verdict": verdict,
        "signals": signals,
        "unverified": unverified,
        "coverage": {
            "verified": verified_count,
            "total": len(features.FEATURES),
        },
        "destination": destination,
        "model": {
            "version": get_model().version,
            "phishing": round(decided.probability * 100.0, 1),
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
    yield {"report": report}
