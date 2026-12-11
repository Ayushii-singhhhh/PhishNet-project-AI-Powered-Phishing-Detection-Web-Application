"""Reputation lists, brand-impersonation detection, and lexical rule helpers."""

from __future__ import annotations

import csv
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

GENERIC_BRAND_SKIP = frozenset(
    {
        "live",
        "medium",
        "indeed",
        "office",
        "render",
        "gov",
        "usa",
        "x",
        "slack",
        "notion",
        "canva",
    }
)

FREE_HOSTS = (
    "github.io",
    "blogspot.com",
    "weebly.com",
    "wixsite.com",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "glitch.me",
    "replit.dev",
    "workers.dev",
    "sites.google.com",
    "000webhostapp.com",
    "onrender.com",
    "webflow.io",
    "framer.app",
    "my.canva.site",
)

RISKY_TLDS = frozenset(
    {
        "zip",
        "mov",
        "top",
        "xyz",
        "click",
        "link",
        "gq",
        "tk",
        "ml",
        "cf",
        "ga",
        "work",
        "support",
        "country",
        "kim",
        "loan",
        "men",
        "review",
        "download",
        "stream",
        "icu",
        "buzz",
        "rest",
        "cyou",
        "cfd",
        "sbs",
        "monster",
        "quest",
        "bid",
        "win",
    }
)

KEYWORDS = (
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "banking",
    "wallet",
    "password",
    "suspend",
    "unlock",
    "billing",
    "otp",
    "kyc",
    "refund",
    "prize",
    "claim",
    "recover",
    "alert",
    "limited",
)

_LEET_BASE = str.maketrans(
    {
        "0": "o",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    }
)


def _load_curated(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    domains: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip().lower()
        if line and not line.startswith("#"):
            domains.add(line)
    return domains


def _load_tranco(path: Path) -> dict[str, int]:
    if not path.is_file():
        return {}
    ranks: dict[str, int] = {}
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        for row in reader:
            if len(row) < 2:
                continue
            try:
                rank = int(row[0].strip())
            except ValueError:
                continue
            if rank > 1_000_000:
                continue
            domain = row[1].strip().lower()
            if domain:
                ranks[domain] = rank
    return ranks


def _load_blocklist(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    blocked: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        if "://" in line:
            host = urlsplit(line).hostname or ""
        else:
            host = line.split("/", 1)[0].split(":", 1)[0]
        host = host.strip(".")
        if host:
            blocked.add(host)
    return blocked


def _build_brands(curated: set[str]) -> dict[str, set[str]]:
    brands: dict[str, set[str]] = {}
    for domain in curated:
        first_label = domain.split(".", 1)[0]
        if len(first_label) < 4 or first_label in GENERIC_BRAND_SKIP:
            continue
        brands.setdefault(first_label, set()).add(domain)
    return brands


CURATED: set[str] = _load_curated(DATA_DIR / "top_domains.txt")
TRANCO: dict[str, int] = _load_tranco(
    Path(os.environ["TRANCO_FILE"]) if os.environ.get("TRANCO_FILE") else DATA_DIR / "tranco.csv"
)
BLOCKLIST: set[str] = _load_blocklist(
    Path(os.environ["BLOCKLIST_FILE"])
    if os.environ.get("BLOCKLIST_FILE")
    else DATA_DIR / "blocklist.txt"
)
BRANDS: dict[str, set[str]] = _build_brands(CURATED)


def popularity(registrable: str) -> dict[str, bool | int | None]:
    """Return popularity and list-availability metadata for a registrable domain."""
    reg = (registrable or "").strip().lower()
    return {
        "known": reg in CURATED,
        "rank": TRANCO.get(reg),
        "list_loaded": bool(TRANCO),
        "blocklist_loaded": bool(BLOCKLIST),
    }


def is_blocked(host: str, registrable: str) -> bool:
    """Return True if host or registrable domain is in the optional blocklist."""
    h = (host or "").strip().lower()
    r = (registrable or "").strip().lower()
    return (h in BLOCKLIST) or (r in BLOCKLIST)


def _leetspeak_variants(text: str) -> list[str]:
    base = (text or "").lower().translate(_LEET_BASE)
    if "1" in base:
        return [base.replace("1", "l"), base.replace("1", "i")]
    return [base]


def _edit_distance_one(a: str, b: str) -> bool:
    """Return True if Levenshtein edit distance between a and b is exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = sum(1 for ca, cb in zip(a, b) if ca != cb)
        return diffs == 1
    if la > lb:
        a, b = b, a
        la, lb = lb, la
    # la + 1 == lb: allow exactly one insertion into a
    i = j = 0
    skipped = False
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        elif not skipped:
            skipped = True
            j += 1
        else:
            return False
    return True


def _pick_brand_domain(brand: str) -> str:
    return sorted(BRANDS[brand])[0]


def brand_check(
    host: str,
    registrable: str,
    label: str,
    sub_labels: list[str] | tuple[str, ...],
    path: str,
) -> dict[str, str] | None:
    """Detect brand impersonation via lookalike tokens, typosquatting, or URL path."""
    reg = (registrable or "").strip().lower()
    if reg in CURATED:
        return None

    # 1. Lookalike token check in domain label and sub-domain labels
    candidates: list[tuple[str, str]] = [("domain", label or "")]
    for sub in sub_labels or ():
        candidates.append(("subdomain", sub))

    for where, raw_part in candidates:
        for variant in _leetspeak_variants(raw_part):
            tokens = [t for t in re.split(r"[-_.]+", variant) if t]
            for token in tokens:
                if len(token) >= 4 and token in BRANDS:
                    return {
                        "brand": token,
                        "kind": "lookalike",
                        "where": where,
                        "domain": _pick_brand_domain(token),
                    }

    # 2. Typosquatting check: domain label within edit distance 1 of brand (len >= 6)
    for variant in _leetspeak_variants(label or ""):
        clean_label = re.sub(r"[-_.]+", "", variant)
        for brand in sorted(BRANDS):
            if len(brand) >= 6 and _edit_distance_one(clean_label, brand):
                return {
                    "brand": brand,
                    "kind": "typosquat",
                    "where": "domain",
                    "domain": _pick_brand_domain(brand),
                }

    # 3. Weak signal: brand (len >= 5) appearing in URL path
    path_lower = (path or "").lower()
    if path_lower:
        for variant in _leetspeak_variants(path_lower):
            for brand in sorted(BRANDS):
                if len(brand) >= 5 and brand in variant:
                    return {
                        "brand": brand,
                        "kind": "path",
                        "where": "path",
                        "domain": _pick_brand_domain(brand),
                    }

    return None


def keyword_hits(host: str, path: str) -> list[str]:
    """Return phishing-related keywords found in host + path."""
    haystack = f"{host or ''}{path or ''}".lower()
    return [kw for kw in KEYWORDS if kw in haystack]
