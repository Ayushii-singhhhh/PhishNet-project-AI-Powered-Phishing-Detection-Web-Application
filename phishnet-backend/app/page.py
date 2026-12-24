"""Facts about a fetched page that matter beyond the model's features."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.netsafe import FetchResult

_SENSITIVE_RE = re.compile(
    r"\b(otp|one.?time.?(password|code)|upi|m?pin|cvv|cvc|card.?(number|no)|debit.?card|"
    r"credit.?card|aadhaa?r|pan.?(number|card)|net.?banking|seed.?phrase|recovery.?phrase|"
    r"private.?key)\b",
    re.IGNORECASE,
)
_HOST_WARNING_RE = re.compile(r"^\s*suspected phishing\b", re.IGNORECASE)


@dataclass(frozen=True)
class PageInfo:
    """What a visitor would see and be asked for."""

    names: tuple[str, ...] = ()  # page title and declared site name
    asks_password: bool = False
    asks_secret: bool = False  # OTP, PIN, card number, wallet phrase...
    host_warning: bool = False  # the hosting company already replaced the page with a warning

    @property
    def sensitive(self) -> bool:
        return self.asks_password or self.asks_secret


def inspect(fetch: FetchResult) -> PageInfo:
    if not fetch.html:
        return PageInfo()
    soup = fetch.soup
    title = soup.title.get_text(" ", strip=True)[:200] if soup.title else ""
    names = [title]
    for prop in ("og:site_name", "og:title"):
        tag = soup.find("meta", attrs={"property": prop})
        if tag and tag.get("content"):
            names.append(str(tag["content"])[:200])

    asks_password = asks_secret = False
    for field in soup.find_all(["input", "textarea"]):
        kind = str(field.get("type", "")).lower()
        if kind == "password":
            asks_password = True
        elif kind not in ("hidden", "submit", "button", "checkbox", "radio", "search"):
            described = " ".join(
                str(field.get(a, "")) for a in ("name", "id", "placeholder", "aria-label")
            )
            if _SENSITIVE_RE.search(re.sub(r"[_-]+", " ", described)):
                asks_secret = True
    return PageInfo(
        names=tuple(dict.fromkeys(n for n in names if n)),
        asks_password=asks_password,
        asks_secret=asks_secret,
        host_warning=bool(_HOST_WARNING_RE.match(title)),
    )
