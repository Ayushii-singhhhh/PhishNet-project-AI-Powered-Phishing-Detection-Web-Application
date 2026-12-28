"""Reputation lists, brand-impersonation detection, and lexical rule helpers."""

from __future__ import annotations

import os
import re
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from app import features

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Platforms where anyone can publish under a subdomain (evil.weebly.com). Only the ones that
# are missing from the public suffix list, which features.platform_of reads.
FREE_HOSTS = (
    "000webhostapp.com",
    "amazonaws.com",
    "amplify.app",
    "base44.app",
    "bolt.host",
    "chatgpt.site",
    "cloudapp.azure.com",
    "craftum.io",
    "gitbook.io",
    "glide.page",
    "godaddysites.com",
    "jimdosite.com",
    "linkpc.net",
    "my.canva.site",
    "mystrikingly.com",
    "nip.io",
    "site123.me",
    "softr.app",
    "sslip.io",
    "surge.sh",
    "systeme.io",
    "temporary.site",
    "wasmer.app",
    "webador.com",
    "webcindario.com",
    "weebly.com",
    "windows.net",
    "wordpress.com",
    "zohosites.com",
    "zohosites.in",
)
# On the public suffix list, but only their owners publish there.
_NOT_FREE = frozenset(
    {
        "api.gov.uk",
        "campaign.gov.uk",
        "cdn.cloudflare.net",
        "cloudflare.net",
        "googleapis.com",
        "service.gov.scot",
        "service.gov.uk",
        "withgoogle.com",
    }
)

# Platforms where anyone can publish under a path (sites.google.com/view/evil).
FREE_PATH_HOSTS = frozenset(
    {
        "sites.google.com",
        "docs.google.com",
        "storage.googleapis.com",
        "firebasestorage.googleapis.com",
        "telegra.ph",
    }
)

# Suffixes whose registries only accept verified organisations: RBI-regulated banks,
# regulated finance companies and government bodies.
RESTRICTED_SUFFIXES = (".bank.in", ".fin.in", ".gov.in", ".nic.in", ".gov")

# Addresses that open a chat, a group or a channel in a real app. Who is in it, nobody checks.
CHAT_LINKS = {
    "chat.whatsapp.com": "WhatsApp",
    "api.whatsapp.com": "WhatsApp",
    "wa.me": "WhatsApp",
    "t.me": "Telegram",
    "telegram.me": "Telegram",
    "m.me": "Messenger",
    "ig.me": "Instagram",
    "discord.gg": "Discord",
    "signal.me": "Signal",
    "signal.group": "Signal",
}

# Trusted hosts with a page that forwards to any address given in the query string:
# (host, path, parameter names, which one counts if it is there twice: the first or the last).
# The destination is what needs checking.
REDIRECTORS = (
    ("google.com", "/url", ("q", "url"), -1),
    ("youtube.com", "/redirect", ("q",), 0),
    ("facebook.com", "/l.php", ("u",), -1),
    ("facebook.com", "/flx/warn", ("u",), -1),
    ("l.instagram.com", "", ("u",), -1),
    ("linkedin.com", "/redir/redirect", ("url",), 0),
    ("linkedin.com", "/safety/go", ("url",), 0),
    ("safelinks.protection.outlook.com", "", ("url",), 0),
    ("steamcommunity.com", "/linkfilter", ("u", "url"), -1),
)
# What they accept: https://evil.top, //evil.top and evil.top/login
_FORWARDED_TO_RE = re.compile(
    r"(https?:)[\\/]|([\\/]{2})|[\w-]+(\.[\w-]+)+([:\\/?#]|$)", re.IGNORECASE
)

_SEARCH_ENGINES = frozenset({"baidu", "bing", "duckduckgo", "google", "yahoo", "yandex"})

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
        "cashback",
        "challan",
        "customercare",
        "customs",
        "delivery",
        "expired",
        "helpdesk",
        "helpline",
        "lottery",
        "netbanking",
        "package",
        "packages",
        "parcel",
        "reactivate",
        "recovery",
        "redeem",
        "redelivery",
        "reset",
        "reward",
        "rewards",
        "rewardz",
        "shipment",
        "suspended",
        "security",
        "support",
        "track",
        "tracking",
        "unblock",
        "upi",
        "validate",
        "yono",
    }
)
# Extra words that point to a scam when they stand apart from the name (jio-offer). Joined to it
# they are often the brand's own: capitaloneoffers.com, shopeepay.com.br.
_OFFER_WORDS = frozenset({"bonus", "offer", "offers", "pay", "recharge"})
# Extra words accepted when glued straight onto a distinctive brand name (hdfccard, sbionline).
GLUED_CONTEXT = SCAM_CONTEXT | {"bank", "card", "care", "credit", "help", "online"}

# Words a page title may combine with a brand name when it claims to be that brand.
_CLAIM_WORDS = SCAM_CONTEXT | {
    "access", "app", "business", "center", "centre", "customer", "document", "documents",
    "download", "file", "files", "for", "help", "home", "in", "installer", "interface", "log",
    "mail", "my", "of", "official", "online", "page", "pay", "portal", "reader", "service",
    "services", "setup", "shared", "sign", "site", "team", "the", "to", "up", "verified",
    "viewer", "web", "website", "welcome", "your",
}  # fmt: skip
# More such words, for a page that asks for secrets or that anyone could have made. Elsewhere
# they are ordinary: "HDFC Credit Card" may be the title of a comparison.
_SERVICE_WORDS = _CLAIM_WORDS | _OFFER_WORDS | {
    "apply", "bank", "banking", "card", "cards", "care", "credit", "debit", "department", "free",
    "gift", "government", "india", "mobile", "net", "number", "status",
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

# Capitals the size of small letters. No address may contain them, but page titles do.
_SMALL_CAPITALS = str.maketrans("ᴀʙᴄᴅᴇꜰɢʜɪᴊᴋʟᴍɴᴏᴘʀꜱᴛᴜᴠᴡʏᴢ", "abcdefghijklmnoprstuvwyz")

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
    inside: bool = True
    not_typos: frozenset[str] = frozenset()
    page_names: tuple[str, ...] = ()
    on_error_pages: bool = False
    topic: bool = False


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
            inside=entry.get("inside", True),
            not_typos=frozenset(entry.get("not_typos", ())),
            page_names=tuple(entry.get("page_names", ())),
            on_error_pages=entry.get("on_error_pages", False),
            topic=entry.get("topic", False),
        )

    covered = {d for b in brands.values() for d in b.official}
    skip = set(raw["not_brands"])
    for domain in sorted(curated - covered):
        label = domain.split(".", 1)[0]
        if len(label) >= 4 and label not in skip and label not in brands:
            name = raw["names"].get(label, label.capitalize())
            brands[label] = Brand(key=label, name=name, official=(domain,), tokens=(label,))
    return brands


CURATED: set[str] = _load_curated(DATA_DIR / "top_domains.txt")
BLOCKLIST: set[str] = _load_blocklist(
    Path(os.environ["BLOCKLIST_FILE"])
    if os.environ.get("BLOCKLIST_FILE")
    else DATA_DIR / "blocklist.txt"
)
COUNTRY_SITES: set[str] = _load_curated(DATA_DIR / "brand_country_sites.txt")
POPULAR: set[str] = _load_curated(DATA_DIR / "popular_sites.txt")
BRANDS: dict[str, Brand] = _load_brands(DATA_DIR / "brands.toml", CURATED)
BRAND_BY_TOKEN: dict[str, Brand] = {t: b for b in BRANDS.values() for t in b.tokens}
# Brand names that may have digits for letters, though not for the first: 1cloud is a number.
_DIGIT_SPELLINGS = {
    token: re.compile(token[0] + token[1:].translate(_LOOKS_LIKE))
    for token, brand in BRAND_BY_TOKEN.items()
    if len(token) >= 6 and not brand.generic
}
OFFICIAL: set[str] = CURATED | POPULAR | {d for b in BRANDS.values() for d in b.official}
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
    if any(h.endswith(f".{fh}") and h != f"www.{fh}" for fh in FREE_HOSTS):
        return True
    platform = features.platform_of(h)
    return platform is not None and platform not in _NOT_FREE


def restricted_ending(registrable: str) -> str | None:
    """Return the ending of a domain that only a verified bank or government body can get."""
    return next((s for s in RESTRICTED_SUFFIXES if f".{registrable}".endswith(s)), None)


def _is_genuine(registrable: str) -> bool:
    """Return True for domains that may use a brand's name."""
    return (
        registrable in OFFICIAL
        or registrable in COUNTRY_SITES
        or restricted_ending(registrable) is not None
        or re.search(r"\.gov\.[a-z]{2}$", registrable) is not None  # incometax.gov.eg
    )


def same_owner(domain_a: str, domain_b: str) -> bool:
    """Return True if both registrable domains officially belong to one brand."""
    return any(domain_a in b.official and domain_b in b.official for b in BRANDS.values())


def is_search_page(url: str) -> bool:
    """Return True for the front page of a search engine, where scam pages send our checks."""
    parsed = urlsplit(url)
    ext, registrable, _ = features.split_domain((parsed.hostname or "").lower())
    return ext.domain in _SEARCH_ENGINES and parsed.path in ("", "/") and _is_genuine(registrable)


def official_name(registrable: str) -> str | None:
    """Return the brand a domain officially belongs to, or None if only the domain is known."""
    return next((b.name for b in BRANDS.values() if registrable in b.official), None)


def redirector_target(url: str) -> str | None:
    """Return the address a known link-forwarding page (google.com/url?q=...) points to."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    ext, registrable, _ = features.split_domain(host)
    if ext.domain == "google" and _is_genuine(registrable):
        host = "google.com"  # google.co.in has the same pages
    query = parse_qs(parsed.query)
    for r_host, r_path, params, which in REDIRECTORS:
        if parsed.path.rstrip("/") != r_path or not f".{host}".endswith(f".{r_host}"):
            continue
        for param in params:
            target = query.get(param, [""])[which].strip()
            found = _FORWARDED_TO_RE.match(target)
            if found:
                start = "" if found[1] else "https:" if found[2] else "http://"
                return start + target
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
        spellings = name.translate(_LOOKS_LIKE).replace("[s5][s5]", "([s5][s5]|b)")  # ß is b or ss
        text, found = re.subn(spellings, name, text)  # goog1e -> google
        if found:
            break
    return text


_TITLE_BREAK_RE = re.compile(r"\s+[-\u2013\u2014]\s+|[|:\u00b7\u2022]")


def page_brand(
    names: tuple[str, ...], host: str, registrable: str, sensitive: bool, established: bool = False
) -> Brand | None:
    """Return the brand a page's title claims to be, when the site is not that brand's.

    "Instagram Login" or "Sign in to your Microsoft account" is a claim; an article titled
    "How to close a PayPal account" is not. sensitive means the page asks for secrets, and
    established that the site is years old: a headline there may well start with "OpenAI: ", so
    without a form only a title that says nothing else counts.
    """
    shared = is_shared_host(host)
    if not shared and _is_genuine(registrable.lower()):
        return None
    whole = established and not sensitive
    for name in names:
        text = _plain(name.lower()).translate(_SMALL_CAPITALS).translate(LOOKALIKE_LETTERS)
        for brand in BRANDS.values():
            if any(
                text == p if whole else text.startswith(p) or f"| {p}" in text
                for p in brand.page_names
            ):
                return brand
        for variant in dict.fromkeys([text, *_leetspeak_variants(text)]):
            for part in [variant] if whole else _TITLE_BREAK_RE.split(variant):
                brand = _named_by(re.findall(r"\w+", part), sensitive or shared, established)
                if brand:
                    return brand
    return None


def _named_by(words: list[str], risky: bool, established: bool) -> Brand | None:
    """Return the brand a title names, if it says little else.

    risky means that the page asks for secrets, or that anyone could have made it.
    """
    for start in range(len(words)):
        for end in range(start + 1, min(start + 4, len(words)) + 1):
            token = "".join(words[start:end])  # state bank of india, trust wallet
            brand = BRAND_BY_TOKEN.get(token)
            if brand is None or brand.on_error_pages:
                continue
            if brand.topic and (established or not risky):
                continue
            rest = set(words[:start] + words[end:]) - set(brand.tokens)
            if not rest <= (_SERVICE_WORDS if risky else _CLAIM_WORDS):
                continue
            everyday = brand.generic or len(token) < 4
            if not everyday or (risky and _LOGIN_WORDS & set(words)):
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
    suffix it is not known to use, which may be a genuine country site), "contains" (medium:
    the name is part of an invented word) or "path" (weak, except on free hosting).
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
        token in _OFFER_WORDS or _made_of(token, SCAM_CONTEXT)
        for _, part in parts
        for token in _tokens(part)
    )
    for where, part in parts:
        for variant in _leetspeak_variants(part):
            for token in _tokens(variant):
                if same and token == label:
                    continue
                found = _token_brand(token, has_context)
                if found:
                    return _hit(*found, "lookalike", where)
        for token in _tokens(part):  # the name anywhere, with digits in it: kuc0inlgin5
            for name, spelling in _DIGIT_SPELLINGS.items():
                if name not in token and spelling.search(token):
                    return _hit(BRAND_BY_TOKEN[name], name, "lookalike", where)

    # 4. A distinctive brand name at either end of an invented word (coinbaseguard)
    for where, part in parts:
        for token in _tokens(part):
            for name, brand in BRAND_BY_TOKEN.items():
                if (
                    len(name) >= 6
                    and token != name
                    and brand.inside
                    and not brand.generic
                    and not token.startswith(tuple(brand.not_typos))
                    and (token.startswith(name) or token.endswith(name))
                ):
                    if where == "domain" and brand.typos and len(token) == len(name) + 1:
                        return _hit(brand, name, "typosquat", where)  # microsofth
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

    # 6. A folder or page named after a brand: example.com/paypal/login. On free hosting the
    # path is the publisher's own name for the site, so any mention counts there. Elsewhere
    # it does not: news articles are full of brand names.
    for folder in (path or "").split("/"):
        for variant in _leetspeak_variants(folder):
            words = _tokens(variant)
            for token in words:
                brand = BRAND_BY_TOKEN.get(token)
                if brand is None or len(token) < 5 or brand.generic:
                    continue
                if shared or not (brand.topic or set(words) - {token} - _CLAIM_WORDS):
                    return _hit(brand, token, "path", "path")

    return None


def keyword_hits(host: str, path: str) -> list[str]:
    """Return phishing-related keywords found in host + path."""
    haystack = f"{host or ''}{path or ''}".lower()
    return [kw for kw in KEYWORDS if kw in haystack]
