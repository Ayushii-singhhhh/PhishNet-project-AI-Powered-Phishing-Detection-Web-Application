"""Reputation lists, brand-impersonation detection, and lexical rule helpers."""

from __future__ import annotations

import os
import re
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Platforms where anyone can publish under a subdomain (evil.github.io).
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
    "wordpress.com",
    "000webhostapp.com",
    "onrender.com",
    "webflow.io",
    "framer.app",
    "my.canva.site",
    "amazonaws.com",
    "azurewebsites.net",
    "bolt.host",
    "carrd.co",
    "cloudfront.net",
    "cpanel.site",
    "framer.website",
    "gitbook.io",
    "gitlab.io",
    "godaddysites.com",
    "lovable.app",
    "ngrok-free.app",
    "nip.io",
    "notion.site",
    "r2.dev",
    "replit.app",
    "sslip.io",
    "square.site",
    "surge.sh",
    "temporary.site",
    "trycloudflare.com",
    "typedream.app",
    "wasmer.app",
    "windows.net",
)

# Platforms where anyone can publish under a path (sites.google.com/view/evil).
FREE_PATH_HOSTS = frozenset(
    {
        "sites.google.com",
        "docs.google.com",
        "storage.googleapis.com",
        "firebasestorage.googleapis.com",
    }
)

# Suffixes whose registries only accept verified organisations: RBI-regulated banks,
# regulated finance companies and government bodies.
RESTRICTED_SUFFIXES = (".bank.in", ".fin.in", ".gov.in", ".gov")

# Trusted hosts with a page that forwards to any address given in the query string:
# (host, path, parameter names). The destination is what needs checking.
REDIRECTORS = (
    ("google.com", "/url", ("q", "url")),
    ("youtube.com", "/redirect", ("q",)),
    ("l.facebook.com", "/l.php", ("u",)),
    ("lm.facebook.com", "/l.php", ("u",)),
    ("l.instagram.com", "/", ("u",)),
    ("linkedin.com", "/redir/redirect", ("url",)),
    ("linkedin.com", "/safety/go", ("url",)),
    ("safelinks.protection.outlook.com", "/", ("url",)),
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

# Words that, next to a short or everyday brand name, point to a scam address.
SCAM_CONTEXT = frozenset(KEYWORDS) | frozenset(
    {
        "auth",
        "activate",
        "activation",
        "blocked",
        "customercare",
        "customs",
        "helpdesk",
        "helpline",
        "netbanking",
        "parcel",
        "reactivate",
        "recovery",
        "redelivery",
        "reset",
        "reward",
        "rewards",
        "suspended",
        "security",
        "support",
        "track",
        "tracking",
        "upi",
        "validate",
    }
)
# Extra words accepted when glued straight onto a distinctive brand name (hdfccard, sbionline).
GLUED_CONTEXT = SCAM_CONTEXT | {"bank", "card", "care", "help", "online"}

# Words a page title may combine with a brand name when it claims to be that brand.
_CLAIM_WORDS = SCAM_CONTEXT | {
    "access", "business", "center", "centre", "for", "help", "home", "in", "log", "mail", "my",
    "of", "official", "online", "page", "pay", "sign", "site", "the", "to", "up", "verified",
    "web", "website", "welcome", "your",
}  # fmt: skip
_LOGIN_WORDS = frozenset({"login", "log", "sign", "signin", "verify", "verification", "account"})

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

# The digits that LOOKALIKE_LETTERS may give in place of a letter, as patterns.
_LOOKS_LIKE = str.maketrans(
    {"a": "[a4]", "e": "[e3]", "i": "[i1]", "l": "[l1]", "o": "[o0]", "s": "[s5]", "t": "[t7]"}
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


def _load_lookalike_letters(path: Path) -> dict[int, str]:
    """Return which plain letter each foreign letter looks like."""
    lines = path.read_text(encoding="utf-8").splitlines()
    pairs = [line.split() for line in lines if not line.startswith("#")]
    return {ord(letter): plain for plain, letters in pairs for letter in letters}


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


@dataclass(frozen=True)
class Brand:
    """A company scammers imitate, with the domains it really owns."""

    key: str
    name: str
    official: tuple[str, ...]
    tokens: tuple[str, ...]
    generic: bool = False
    typos: bool = True
    not_typos: frozenset[str] = frozenset()
    page_names: tuple[str, ...] = ()
    on_error_pages: bool = False


def _load_brands(path: Path, curated: set[str]) -> dict[str, Brand]:
    """Load brands.toml, then add a plain entry for every other curated domain."""
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    brands: dict[str, Brand] = {}
    for key, entry in raw["brand"].items():
        brands[key] = Brand(
            key=key,
            name=entry["name"],
            official=tuple(entry["official"]),
            tokens=tuple(entry.get("tokens", [key])),
            generic=entry.get("generic", False),
            typos=entry.get("typos", True),
            not_typos=frozenset(entry.get("not_typos", ())),
            page_names=tuple(entry.get("page_names", ())),
            on_error_pages=entry.get("on_error_pages", False),
        )

    covered = {d for b in brands.values() for d in b.official}
    skip = set(raw["not_brands"])
    for domain in sorted(curated - covered):
        label = domain.split(".", 1)[0]
        if len(label) >= 4 and label not in skip and label not in brands:
            brands[label] = Brand(
                key=label, name=label.capitalize(), official=(domain,), tokens=(label,)
            )
    return brands


CURATED: set[str] = _load_curated(DATA_DIR / "top_domains.txt")
BLOCKLIST: set[str] = _load_blocklist(
    Path(os.environ["BLOCKLIST_FILE"])
    if os.environ.get("BLOCKLIST_FILE")
    else DATA_DIR / "blocklist.txt"
)
COUNTRY_SITES: set[str] = _load_curated(DATA_DIR / "brand_country_sites.txt")
BRANDS: dict[str, Brand] = _load_brands(DATA_DIR / "brands.toml", CURATED)
BRAND_BY_TOKEN: dict[str, Brand] = {t: b for b in BRANDS.values() for t in b.tokens}
OFFICIAL: set[str] = CURATED | {d for b in BRANDS.values() for d in b.official}
LOOKALIKE_LETTERS: dict[int, str] = _load_lookalike_letters(DATA_DIR / "lookalike_letters.txt")


def popularity(registrable: str) -> dict[str, bool]:
    """Return whether a registrable domain is a well-known or official brand site."""
    reg = (registrable or "").strip().lower()
    return {"known": reg in OFFICIAL and reg not in FREE_HOSTS}


def is_blocked(host: str, registrable: str) -> bool:
    """Return True if host or registrable domain is in the optional blocklist."""
    h = (host or "").strip().lower()
    r = (registrable or "").strip().lower()
    return (h in BLOCKLIST) or (r in BLOCKLIST)


def _leetspeak_variants(text: str) -> list[str]:
    """Return the ways people may read text: paypa1 as paypal, rnicrosoft as microsoft."""
    base = (text or "").lower().translate(_LEET_BASE)
    variants = [base.replace("1", "l"), base.replace("1", "i")]
    variants += [v.replace("rn", "m").replace("vv", "w") for v in variants]
    return list(dict.fromkeys(variants))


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


def is_shared_host(host: str) -> bool:
    """Return True if host is a page on a platform where anyone can publish."""
    h = (host or "").strip().lower()
    if h in FREE_PATH_HOSTS:
        return True
    return any(h.endswith(f".{fh}") and h != f"www.{fh}" for fh in FREE_HOSTS)


def _is_genuine(registrable: str) -> bool:
    """Return True for domains that may use a brand's name."""
    return (
        registrable in OFFICIAL
        or registrable in COUNTRY_SITES
        or f".{registrable}".endswith(RESTRICTED_SUFFIXES)
    )


def same_owner(domain_a: str, domain_b: str) -> bool:
    """Return True if both registrable domains officially belong to one brand."""
    return any(domain_a in b.official and domain_b in b.official for b in BRANDS.values())


def official_name(registrable: str) -> str | None:
    """Return the brand a domain officially belongs to, or None if only the domain is known."""
    return next((b.name for b in BRANDS.values() if registrable in b.official), None)


def redirector_target(url: str) -> str | None:
    """Return the address a known link-forwarding page (google.com/url?q=...) points to."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    for r_host, r_path, params in REDIRECTORS:
        if path != r_path or not (host == r_host or host.endswith(f".{r_host}")):
            continue
        query = parse_qs(parsed.query)
        for param in params:
            target = query.get(param, [""])[0].strip()
            if target.lower().startswith(("http://", "https://")):
                return target
    return None


def _plain(text: str) -> str:
    """Remove accents: kucōin -> kucoin."""
    return "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))


def _without_accents(label: str) -> str:
    """Decode a punycode label and remove its accents: xn--mnchen-3ya -> munchen."""
    if not label.startswith("xn--"):
        return label
    try:
        return _plain(label[4:].encode("ascii").decode("punycode"))
    except UnicodeError:
        return label


def has_foreign_letters(label: str) -> bool:
    """Return True if a label has letters from another alphabet, not just accents (é, ü)."""
    return not _without_accents(label).isascii()


def readable_label(label: str) -> str:
    """Return a punycode label the way people read it: xn--pypal-4ve -> paypal."""
    if not label.startswith("xn--"):
        return label
    text = _without_accents(label).translate(LOOKALIKE_LETTERS)
    for name in sorted(BRAND_BY_TOKEN, key=len, reverse=True):
        text, found = re.subn(name.translate(_LOOKS_LIKE), name, text)  # goog1e -> google
        if found:
            break
    return text


def page_brand(
    names: tuple[str, ...], host: str, registrable: str, sensitive: bool
) -> Brand | None:
    """Return the brand a page's title claims to be, when the site is not that brand's.

    "Instagram Login" or "Sign in to your Microsoft account" is a claim; an article titled
    "How to close a PayPal account" is not. sensitive means the page asks for secrets.
    """
    reg = registrable.lower()
    if not is_shared_host(host) and _is_genuine(reg):
        return None
    for name in names:
        text = _plain(name.lower())
        for brand in BRANDS.values():
            if any(text.startswith(p) or f"| {p}" in text for p in brand.page_names):
                return brand
        for segment in re.split(r"\s+[-\u2013\u2014]\s+|[|:\u00b7\u2022]", text):
            words = re.findall(r"\w+", segment)
            for word in words:
                brand = BRAND_BY_TOKEN.get(word)
                if brand is None or brand.on_error_pages or not (set(words) - {word}) <= _CLAIM_WORDS:
                    continue
                everyday = brand.generic or len(word) < 4
                if not everyday or (sensitive and _LOGIN_WORDS & set(words)):
                    return brand
    return None


def _tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", text) if t]


def _made_of(word: str, vocabulary: frozenset[str]) -> bool:
    """Return True if word is one or more vocabulary words joined together."""
    return any(
        word == w or (word.startswith(w) and _made_of(word[len(w) :], vocabulary))
        for w in vocabulary
    )


def _hit(brand: Brand, token: str, kind: str, where: str) -> dict[str, str]:
    return {
        "brand": token,
        "name": brand.name,
        "kind": kind,
        "where": where,
        "domain": brand.official[0],
    }


def _token_brand(token: str, host_has_context: bool) -> tuple[Brand, str] | None:
    """Match one hyphen- or dot-separated piece of a hostname against the brand list."""
    brand = BRAND_BY_TOKEN.get(token)
    if brand and (host_has_context or not (brand.generic or len(token) < 4)):
        return brand, token
    # Brand name glued to scam words: sbikyc, paypallogin, verifyhdfc.
    for name, candidate in BRAND_BY_TOKEN.items():
        if name not in token:
            continue
        vocabulary = SCAM_CONTEXT if candidate.generic or len(name) < 4 else GLUED_CONTEXT
        distinctive = not candidate.generic and len(name) >= 4
        if distinctive and token.rstrip("0123456789") == name != token:
            return candidate, name  # facebook17
        for rest in (token.removeprefix(name), token.removesuffix(name)):
            rest = rest.rstrip("0123456789")
            if rest and rest != token and _made_of(rest, vocabulary):
                return candidate, name
    return None


def brand_check(
    host: str,
    registrable: str,
    label: str,
    sub_labels: list[str] | tuple[str, ...],
    path: str,
) -> dict[str, str] | None:
    """Detect brand impersonation in a hostname, or a brand name used in the URL path.

    kind is "lookalike" or "typosquat" (strong), "same-name" (the brand's exact name on a
    suffix it is not known to use, which is often a genuine country site), "contains" (medium:
    the name is part of an invented word) or "path" (weak).
    """
    reg = (registrable or "").strip().lower()
    disguised = (label or "").lower().startswith("xn--")
    label = readable_label((label or "").lower())
    subs = [readable_label(s.lower()) for s in sub_labels or ()]
    shared = is_shared_host(host)
    if not shared and _is_genuine(reg):
        return None

    parts = [("subdomain", s) for s in subs]
    if not shared:  # on evil.github.io the "github" part is the platform, not the publisher
        parts.insert(0, ("domain", label))

    # 1. A real official address used as a prefix: paypal.com.account-verify.top
    prefix = f".{'.'.join(subs)}."
    for brand in BRANDS.values():
        for domain in brand.official:
            if len(domain) >= 6 and f".{domain}." in prefix:
                return _hit(brand, brand.tokens[0], "lookalike", "subdomain")

    # 2. The brand's exact name on another suffix: google.co.in, paypal.xyz
    same = None if shared else BRAND_BY_TOKEN.get(label)
    if same:
        risky = reg.rsplit(".", 1)[-1] in RISKY_TLDS
        everyday = same.generic or len(label) < 4
        if disguised:  # spelled with another alphabet's look-alike letters
            return _hit(same, label, "lookalike", "domain")
        if risky:
            return _hit(same, label, "same-name" if everyday else "lookalike", "domain")
        if not everyday:
            return _hit(same, label, "same-name", "domain")

    # 3. Brand name inside a longer name, including digit swaps (paypa1-login)
    has_context = any(
        _made_of(token, SCAM_CONTEXT) for _, part in parts for token in _tokens(part)
    )
    for where, part in parts:
        for variant in _leetspeak_variants(part):
            for token in _tokens(variant):
                if same and token == label:
                    continue
                found = _token_brand(token, has_context)
                if found:
                    return _hit(*found, "lookalike", where)

    # 4. A distinctive brand name at either end of an invented word (coinbaseguard)
    for where, part in parts:
        for token in _tokens(part):
            for name, brand in BRAND_BY_TOKEN.items():
                if (
                    len(name) >= 6
                    and token != name
                    and not brand.generic
                    and token not in brand.not_typos
                    and (token.startswith(name) or token.endswith(name))
                ):
                    return _hit(brand, name, "lookalike" if shared else "contains", where)

    # 5. One letter away from a brand name of 6 letters or more
    for variant in () if shared else _leetspeak_variants(label):
        flat = "".join(_tokens(variant))
        for token, brand in sorted(BRAND_BY_TOKEN.items()):
            if (
                len(token) >= 6
                and brand.typos
                and not brand.generic
                and flat not in brand.not_typos
                and _edit_distance_one(flat, token)
            ):
                return _hit(brand, token, "typosquat", "domain")

    # 6. Weak signal: brand name as a whole word in the URL path
    for variant in _leetspeak_variants(path or ""):
        for token in _tokens(variant):
            brand = BRAND_BY_TOKEN.get(token)
            if brand and len(token) >= 5 and not brand.generic:
                return _hit(brand, token, "path", "path")

    return None


def keyword_hits(host: str, path: str) -> list[str]:
    """Return phishing-related keywords found in host + path."""
    haystack = f"{host or ''}{path or ''}".lower()
    return [kw for kw in KEYWORDS if kw in haystack]
