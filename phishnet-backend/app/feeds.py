"""Known phishing links from public feeds, refreshed hourly and kept in memory."""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

import requests

from app import features, knowledge, rdap

SOURCES = {
    "OpenPhish": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "phishunt": "https://phishunt.io/feed.txt",
}
REFRESH_SECONDS = 3600
RETRY_SECONDS = 300
MAX_FEED_BYTES = 5 * 1024 * 1024

_log = logging.getLogger("phishnet.feeds")


@dataclass(frozen=True)
class Match:
    """A link found in a feed. exact is False when only another page on the host is listed."""

    source: str
    exact: bool


@dataclass(frozen=True)
class _Index:
    urls: dict[str, str]
    hosts: dict[str, str]  # the whole host is bad
    partial: dict[str, str]  # some other page on the host is bad


_by_source: dict[str, _Index] = {}
_stop = threading.Event()


def _split(url: str) -> tuple[str, str]:
    """Return (host without www, path without a trailing slash), ignoring scheme and query."""
    try:
        parsed = urlsplit(url if "://" in url else f"http://{url}")
        host = (parsed.hostname or "").lower().removeprefix("www.")
    except ValueError:
        return "", ""
    return host, parsed.path.rstrip("/")


def _is_trusted(host: str) -> bool:
    """A feed entry must never mark a whole well-known site as phishing."""
    known = knowledge.popularity(features.split_domain(host)[1])["known"]
    return known and not knowledge.is_shared_host(host)


def build_index(lines: Iterable[str], source: str) -> _Index:
    index = _Index({}, {}, {})
    for line in lines:
        host, path = _split(line.strip())
        if not host or "." not in host or _is_trusted(host):
            continue
        index.urls[host + path] = source
        if host in knowledge.FREE_PATH_HOSTS or host in features.SHORTENERS:
            continue  # other paths belong to other people
        if not path or knowledge.is_shared_host(host):
            index.hosts[host] = source
        else:
            index.partial[host] = source
    return index


def match(url: str) -> Match | None:
    """Look a link up in every loaded feed."""
    host, path = _split(url)
    partial: Match | None = None
    for index in list(_by_source.values()):
        source = index.urls.get(host + path) or index.hosts.get(host)
        if source:
            return Match(source, exact=True)
        if host in index.partial:
            partial = Match(index.partial[host], exact=False)
    return partial


def refresh() -> bool:
    """Download every feed. A feed that fails keeps its previous contents."""
    complete = True
    for source, url in SOURCES.items():
        try:
            with requests.get(url, timeout=20, stream=True) as resp:
                resp.raise_for_status()
                body = resp.raw.read(MAX_FEED_BYTES, decode_content=True)
            index = build_index(body.decode("utf-8", "replace").splitlines(), source)
            if not index.urls:
                raise ValueError("feed is empty")
            _by_source[source] = index
            _log.info("loaded %d links from %s", len(index.urls), source)
        except (requests.RequestException, OSError, ValueError) as exc:
            complete = False
            _log.warning("could not refresh %s: %s", source, type(exc).__name__)
    return complete


def _run() -> None:
    rdap.warm_up()
    while not _stop.is_set():
        _stop.wait(REFRESH_SECONDS if refresh() else RETRY_SECONDS)


def start() -> None:
    """Refresh in the background, unless PHISHNET_FEEDS=0."""
    if os.environ.get("PHISHNET_FEEDS", "1") != "0":
        _stop.clear()
        threading.Thread(target=_run, name="feeds", daemon=True).start()


def stop() -> None:
    _stop.set()
