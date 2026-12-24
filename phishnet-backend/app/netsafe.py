"""SSRF-safe HTTP fetching, DNS resolution, and TLS inspection for untrusted URLs."""

from __future__ import annotations

import html as html_lib
import ipaddress
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cache, cached_property
from urllib.parse import urljoin, urlsplit

import requests
import urllib3
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from urllib3.util.connection import create_connection
from urllib3.util.ssl_ import create_urllib3_context

ALLOWED_PORTS = {80, 443, 8080, 8443}
MAX_BODY_BYTES = 1536 * 1024  # 1.5 MiB
USER_AGENT = "PhishNetScanner/2.0"
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class UnsafeTarget(Exception):
    """Raised when a target URL or resolved IP violates SSRF safety rules."""


def _allow_private() -> bool:
    return os.environ.get("PHISHNET_ALLOW_PRIVATE", "") == "1"


def _embedded_ipv4(addr: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """Return the IPv4 address carried inside an IPv6 transition address, if any."""
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr.teredo is not None:
        return addr.teredo[1]
    if addr in _NAT64:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return None


def is_public_ip(ip: str) -> bool:
    """Return True if the IP, and any IPv4 address embedded in it, is globally routable."""
    addr = ipaddress.ip_address(ip.split("%", 1)[0])
    if not addr.is_global or addr.is_multicast:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        inner = _embedded_ipv4(addr)
        if inner is not None:
            return bool(inner.is_global and not inner.is_multicast)
    return True


def resolve_public(host: str, port: int) -> str:
    """Resolve host and validate all returned IPs are public unless PHISHNET_ALLOW_PRIVATE=1."""
    if not host:
        raise UnsafeTarget("empty-host")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTarget(f"dns:{exc}") from exc

    if not infos:
        raise UnsafeTarget("dns:no-results")

    allow_private = _allow_private()
    ipv4_candidates: list[str] = []
    other_candidates: list[str] = []

    for family, _, _, _, sockaddr in infos:
        ip = sockaddr[0].split("%", 1)[0]
        if not allow_private and not is_public_ip(ip):
            raise UnsafeTarget("private-address")
        if family == socket.AF_INET:
            ipv4_candidates.append(ip)
        else:
            other_candidates.append(ip)

    if ipv4_candidates:
        return ipv4_candidates[0]
    return other_candidates[0]


def _safe_new_conn(conn: HTTPConnection):
    """Establish a TCP connection to a freshly validated IP, preventing DNS rebinding."""
    dns_host = getattr(conn, "_dns_host", None) or conn.host
    ip = resolve_public(dns_host, conn.port)
    extra_kw: dict = {}
    if conn.source_address:
        extra_kw["source_address"] = conn.source_address
    if getattr(conn, "socket_options", None):
        extra_kw["socket_options"] = conn.socket_options
    try:
        return create_connection((ip, conn.port), conn.timeout, **extra_kw)
    except socket.timeout as exc:
        raise ConnectTimeoutError(
            conn,
            f"Connection to {dns_host} timed out. (connect timeout={conn.timeout})",
        ) from exc
    except OSError as exc:
        raise NewConnectionError(
            conn, f"Failed to establish a new connection: {exc}"
        ) from exc


class SafeHTTPConnection(HTTPConnection):
    """HTTPConnection that resolves and validates the target IP on every connect."""

    def _new_conn(self):
        return _safe_new_conn(self)


class SafeHTTPSConnection(HTTPSConnection):
    """HTTPSConnection that validates the target IP while preserving hostname for TLS SNI."""

    def _new_conn(self):
        return _safe_new_conn(self)


class SafeHTTPConnectionPool(urllib3.HTTPConnectionPool):
    ConnectionCls = SafeHTTPConnection


class SafeHTTPSConnectionPool(urllib3.HTTPSConnectionPool):
    ConnectionCls = SafeHTTPSConnection


# Reading the list of trusted certificates took more processor time than the rest of a
# request, so it is read once and shared. Every connection is still verified against it.
@cache
def _fetch_context() -> ssl.SSLContext:
    context = create_urllib3_context()
    context.load_verify_locations(requests.certs.where())
    return context


@cache
def _system_context() -> ssl.SSLContext:
    return ssl.create_default_context()


class SafeHTTPAdapter(HTTPAdapter):
    """Requests HTTPAdapter enforcing DNS-rebinding-safe connection pools."""

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["ssl_context"] = _fetch_context()
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": SafeHTTPConnectionPool,
            "https": SafeHTTPSConnectionPool,
        }

    def cert_verify(self, conn, url, verify, cert):
        super().cert_verify(conn, url, verify, cert)
        conn.ca_certs = None  # the shared context already has them


def make_safe_session() -> requests.Session:
    """Create a requests.Session configured with SSRF-safe adapters and no proxy env."""
    session = requests.Session()
    session.trust_env = False
    session.headers.update({"User-Agent": USER_AGENT})
    adapter = SafeHTTPAdapter()
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


@dataclass
class FetchResult:
    ok: bool
    error: str | None
    final_url: str | None
    status: int | None
    html: str
    redirects: list[str] = field(default_factory=list)

    @cached_property
    def soup(self) -> BeautifulSoup:
        """The parsed page. Parsing a big page is slow, so it is done once."""
        return BeautifulSoup(self.html, "lxml")


def _find_unsafe_target(exc: BaseException) -> UnsafeTarget | None:
    """Walk __cause__, __context__, and args chains to locate a wrapped UnsafeTarget."""
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        cur = stack.pop()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, UnsafeTarget):
            return cur
        if cur.__cause__ is not None:
            stack.append(cur.__cause__)
        if cur.__context__ is not None:
            stack.append(cur.__context__)
        for arg in getattr(cur, "args", ()):
            if isinstance(arg, BaseException):
                stack.append(arg)
    return None


def _should_decode_body(content_type: str) -> bool:
    ct = content_type.lower().strip()
    if not ct:
        return True
    return ("html" in ct) or ("xml" in ct)


_META_RE = re.compile(r"<meta\b[^>]{0,1000}>", re.IGNORECASE)
_REFRESH_RE = re.compile(
    r"content\s*=\s*[\"']?\s*(\d{1,4})\s*[;,]\s*url\s*=\s*[\"']?([^\"'>\s]{1,2048})", re.IGNORECASE
)
_SCRIPT_REDIRECT_RE = re.compile(
    r"location(?:\.href)?\s*(?:=\s*|\.(?:replace|assign)\(\s*)[\"'](https?://[^\"'\s]{1,2048})[\"']"
)
_HIDDEN_BLOCK_RE = re.compile(r"<(script|style|noscript)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_NOSCRIPT_RE = re.compile(r"<noscript\b.*?</noscript\s*>", re.IGNORECASE | re.DOTALL)


def page_redirect(html: str, base_url: str) -> str | None:
    """Return where a page sends its visitors by itself, using meta refresh or a script.

    Scripts are never run. They are only read on nearly empty pages, where forwarding is
    the page's whole purpose.
    """
    for tag in _META_RE.findall(_NOSCRIPT_RE.sub("", html[:50_000])):
        if "refresh" in tag.lower():
            found = _REFRESH_RE.search(tag)
            if found and int(found[1]) <= 10:
                return urljoin(base_url, html_lib.unescape(found[2]))
    if len(html) <= 20_000:
        text = re.sub(r"<[^>]*>", " ", _HIDDEN_BLOCK_RE.sub(" ", html))
        if len(" ".join(text.split())) < 200:
            found = _SCRIPT_REDIRECT_RE.search(html)
            if found:
                return found[1]
    return None


def safe_fetch(
    url: str, timeout: float = 6, max_redirects: int = 6, deadline: float | None = None
) -> FetchResult:
    """Fetch an untrusted URL safely with manual redirect validation and a 1.5 MiB cap.

    deadline is a time.monotonic() value after which no further request is made.
    """
    deadline = time.monotonic() + 30 if deadline is None else deadline
    current_url = url.strip()
    redirects: list[str] = []
    session = make_safe_session()

    try:
        while True:
            parsed = urlsplit(current_url)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                return FetchResult(
                    ok=False,
                    error="invalid-scheme",
                    final_url=None,
                    status=None,
                    html="",
                    redirects=redirects,
                )

            host = parsed.hostname or ""
            if not host:
                return FetchResult(
                    ok=False,
                    error="empty-host",
                    final_url=None,
                    status=None,
                    html="",
                    redirects=redirects,
                )

            port = parsed.port or (443 if scheme == "https" else 80)
            if not _allow_private() and port not in ALLOWED_PORTS:
                return FetchResult(
                    ok=False,
                    error="port-not-fetched",
                    final_url=None,
                    status=None,
                    html="",
                    redirects=redirects,
                )

            # Pre-validate DNS before initiating HTTP request; _new_conn re-validates on connect.
            resolve_public(host, port)

            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                return FetchResult(False, "timeout", None, None, "", redirects)

            resp = session.get(
                current_url,
                timeout=min(timeout, remaining_s),
                allow_redirects=False,
                stream=True,
            )

            if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                next_url = urljoin(current_url, resp.headers["location"])
                status_code = resp.status_code
                resp.close()
                redirects.append(next_url)
                if len(redirects) > max_redirects:
                    return FetchResult(
                        ok=False,
                        error="too-many-redirects",
                        final_url=current_url,
                        status=status_code,
                        html="",
                        redirects=redirects,
                    )
                current_url = next_url
                continue

            html = ""
            try:
                content_type = resp.headers.get("Content-Type", "")
                if _should_decode_body(content_type):
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_content(chunk_size=16384):
                        if time.monotonic() > deadline:
                            break
                        if not chunk:
                            continue
                        remaining = MAX_BODY_BYTES - total
                        if remaining <= 0:
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total += remaining
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    encoding = resp.encoding or "utf-8"
                    html = b"".join(chunks).decode(encoding, errors="replace")
            finally:
                resp.close()

            forward = page_redirect(html, current_url)
            if forward and forward not in (url, *redirects) and len(redirects) < max_redirects:
                redirects.append(forward)
                current_url = forward
                continue

            return FetchResult(
                ok=True,
                error=None,
                final_url=current_url,
                status=resp.status_code,
                html=html,
                redirects=redirects,
            )

    except UnsafeTarget as exc:
        return FetchResult(
            ok=False,
            error=str(exc),
            final_url=None,
            status=None,
            html="",
            redirects=redirects,
        )
    except requests.exceptions.SSLError as exc:
        unsafe = _find_unsafe_target(exc)
        return FetchResult(
            ok=False,
            error=str(unsafe) if unsafe else "tls-error",
            final_url=None,
            status=None,
            html="",
            redirects=redirects,
        )
    except requests.exceptions.TooManyRedirects:
        return FetchResult(
            ok=False,
            error="too-many-redirects",
            final_url=current_url,
            status=None,
            html="",
            redirects=redirects,
        )
    except (requests.exceptions.RequestException, OSError) as exc:
        unsafe = _find_unsafe_target(exc)
        return FetchResult(
            ok=False,
            error=str(unsafe) if unsafe else "unreachable",
            final_url=None,
            status=None,
            html="",
            redirects=redirects,
        )
    finally:
        session.close()


def dns_resolves(host: str) -> bool:
    """Return True if host resolves via DNS."""
    if not host:
        return False
    try:
        return bool(socket.getaddrinfo(host, None))
    except OSError:
        return False


def _extract_issuer_name(cert: dict) -> str | None:
    """Extract organizationName or commonName from a peer certificate's issuer."""
    fields: dict[str, str] = {}
    for rdn in cert.get("issuer", ()):
        for key, value in rdn:
            fields[key] = value
    return fields.get("organizationName") or fields.get("commonName")


def tls_info(host: str, port: int = 443, timeout: float = 5) -> dict:
    """Inspect TLS certificate status for host by connecting to its validated IP."""
    result: dict = {
        "reachable": False,
        "verified": False,
        "issuer": None,
        "not_before": None,
        "age_days": None,
        "error": None,
    }

    if not _allow_private() and port not in ALLOWED_PORTS:
        result["error"] = "port-not-checked"
        return result

    try:
        ip = resolve_public(host, port)
    except UnsafeTarget as exc:
        result["error"] = str(exc)
        return result

    ctx = _system_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                result["reachable"] = True
                result["verified"] = True
                result["issuer"] = _extract_issuer_name(cert)
                not_before_raw = cert.get("notBefore")
                if not_before_raw:
                    ts = ssl.cert_time_to_seconds(not_before_raw)
                    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
                    result["not_before"] = dt.isoformat()
                    result["age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
                return result
    except ssl.SSLCertVerificationError as exc:
        result["error"] = str(exc)
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=host):
                    result["reachable"] = True
                    result["verified"] = False
                    return result
        except OSError as retry_exc:
            result["error"] = str(retry_exc)
            return result
    except (ssl.SSLError, OSError) as exc:
        result["error"] = str(exc)
        return result
