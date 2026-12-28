"""Facts about a fetched page that matter beyond the model's features."""

from __future__ import annotations

import re
from dataclasses import dataclass

from bs4 import BeautifulSoup, NavigableString

from app.netsafe import FetchResult

_SENSITIVE_RE = re.compile(
    r"\b(otp|one.?time.?(password|code)|upi|m?pin|cvv|cvc|card.?(number|no)|debit.?card|"
    r"credit.?card|aadhaa?r|pan.?(number|card)|net.?banking|seed.?phrase|recovery.?phrase|"
    r"private.?key)\b",
    re.IGNORECASE,
)
_HOST_WARNING_RE = re.compile(r"^\s*suspected phishing\b", re.IGNORECASE)
_SUSPENDED_RE = re.compile(
    r"^\s*((this )?(account|domain|page|site|website)( has been| is)?( temporarily)? suspended|"
    r"suspended (account|domain|page|site|website))\b",
    re.IGNORECASE,
)
# What a page with little text says when it is not the page itself.
_STAND_IN_RE = re.compile(
    r"\b(captcha|not a robot|are human|just a moment|checking your browser|enable javascript|"
    r"(page|site) (is |was )?(currently )?(unavailable|not available|not found)|"
    r"no longer available|access denied|403 forbidden)\b",
    re.IGNORECASE,
)
_LITTLE_TEXT = 300


@dataclass(frozen=True)
class PageInfo:
    """What a visitor would see and be asked for."""

    names: tuple[str, ...] = ()  # page title and declared site name
    asks_password: bool = False
    asks_secret: bool = False  # OTP, PIN, card number, wallet phrase...
    host_warning: bool = False  # the hosting company already replaced the page with a warning
    suspended: bool = False  # the hosting company has shut the site down
    blank: bool = False  # there is nothing to read until its scripts run, which we never do
    stand_in: bool = False  # a CAPTCHA or an error is shown instead of the page

    @property
    def sensitive(self) -> bool:
        return self.asks_password or self.asks_secret

    @property
    def unread(self) -> bool:
        """Whether we do not know what visitors see there."""
        return self.blank or self.suspended or self.stand_in


def _first_words(soup: BeautifulSoup) -> str:
    """Return the start of the text that visitors read, without the title."""
    found = ""
    for text in soup.descendants:
        if type(text) is NavigableString and text.strip():  # not a comment, script or style sheet
            if text.find_parent(["title", "noscript"]) is None:
                found = f"{found} {text.strip()}".strip()
                if len(found) > _LITTLE_TEXT:
                    break
    return found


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
    text = _first_words(soup)
    has_fields = soup.find(["input", "textarea"], type=lambda kind: kind != "hidden") is not None
    return PageInfo(
        names=tuple(dict.fromkeys(n for n in names if n)),
        asks_password=asks_password,
        asks_secret=asks_secret,
        host_warning=bool(_HOST_WARNING_RE.match(title)),
        suspended=bool(_SUSPENDED_RE.match(title)),
        blank=not text and not has_fields,
        stand_in=len(text) <= _LITTLE_TEXT and bool(_STAND_IN_RE.search(f"{title} {text}")),
    )
