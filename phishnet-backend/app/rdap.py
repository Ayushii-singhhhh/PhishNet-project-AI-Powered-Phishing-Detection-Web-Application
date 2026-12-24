"""Domain registration age and expiration lookup via RDAP with IANA bootstrap."""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

import requests

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
FALLBACK_RDAP_BASE = "https://rdap.org"
BOOTSTRAP_TTL_SECONDS = 24 * 3600
BOOTSTRAP_RETRY_SECONDS = 3600
DOMAIN_CACHE_TTL_SECONDS = 6 * 3600
REQUEST_TIMEOUT_SECONDS = 5
USER_AGENT = "PhishNetScanner/2.0"

_lock = threading.Lock()
_bootstrap_map: dict[str, str] = {}
_bootstrap_next_refresh: float = 0.0
_domain_cache: dict[str, tuple[float, dict[str, bool | int | None]]] = {}


def _parse_iso_datetime(value: str) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _get_rdap_base(tld: str) -> str:
    global _bootstrap_map, _bootstrap_next_refresh
    now = time.monotonic()
    with _lock:
        if now < _bootstrap_next_refresh:
            return _bootstrap_map.get(tld, FALLBACK_RDAP_BASE)

    new_map: dict[str, str] = {}
    loaded = False
    try:
        resp = requests.get(
            IANA_BOOTSTRAP_URL,
            headers={"Accept": "application/json", "User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if resp.status_code == 200:
            data = resp.json()
            for tlds, urls in data.get("services", []):
                if not urls:
                    continue
                base = str(urls[0]).rstrip("/")
                for item in tlds:
                    new_map[str(item).lower().lstrip(".")] = base
            loaded = True
    except (requests.RequestException, ValueError, TypeError):
        loaded = False

    with _lock:
        now_after = time.monotonic()
        if loaded:
            _bootstrap_map = new_map
            _bootstrap_next_refresh = now_after + BOOTSTRAP_TTL_SECONDS
        else:
            _bootstrap_next_refresh = now_after + BOOTSTRAP_RETRY_SECONDS
        return _bootstrap_map.get(tld, FALLBACK_RDAP_BASE)


def warm_up() -> None:
    """Load the registry list ahead of the first scan."""
    _get_rdap_base("com")


def _unknown_result() -> dict[str, bool | int | None]:
    return {"found": None, "age_days": None, "expires_in_days": None}


def lookup(domain: str) -> dict[str, bool | int | None]:
    """Look up domain registration age and expiration via RDAP, cached 6h per domain."""
    clean_domain = (domain or "").strip().lower().rstrip(".")
    if not clean_domain or "." not in clean_domain:
        return _unknown_result()

    now = time.monotonic()
    with _lock:
        cached = _domain_cache.get(clean_domain)
        if cached is not None and (now - cached[0]) < DOMAIN_CACHE_TTL_SECONDS:
            return dict(cached[1])

    tld = clean_domain.rsplit(".", 1)[-1]
    base = _get_rdap_base(tld)
    url = f"{base}/domain/{clean_domain}"

    result: dict[str, bool | int | None]
    try:
        resp = requests.get(
            url,
            headers={"Accept": "application/rdap+json", "User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        if resp.status_code == 404 and base == FALLBACK_RDAP_BASE:
            # Registries such as .io and .me publish no RDAP service, so rdap.org answers
            # 404 for every domain there. That says nothing about this one.
            result = _unknown_result()
        elif resp.status_code == 404:
            result = {"found": False, "age_days": None, "expires_in_days": None}
        elif resp.status_code == 200:
            payload = resp.json()
            events = payload.get("events", []) or []
            now_dt = datetime.now(timezone.utc)
            age_days: int | None = None
            expires_in_days: int | None = None

            for event in events:
                if not isinstance(event, dict):
                    continue
                action = str(event.get("eventAction", "")).lower()
                dt = _parse_iso_datetime(event.get("eventDate", ""))
                if dt is None:
                    continue
                if action == "registration" and age_days is None:
                    age_days = max(0, (now_dt - dt).days)
                elif action == "expiration" and expires_in_days is None:
                    expires_in_days = (dt - now_dt).days

            result = {
                "found": True,
                "age_days": age_days,
                "expires_in_days": expires_in_days,
            }
        else:
            result = _unknown_result()
    except (requests.RequestException, ValueError, TypeError):
        result = _unknown_result()

    with _lock:
        _domain_cache[clean_domain] = (time.monotonic(), dict(result))

    return result
