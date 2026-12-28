"""SSRF-safe HTTP fetching, DNS resolution, and TLS inspection for untrusted URLs."""

from __future__ import annotations

import html as html_lib
import ipaddress
import os
import re
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import cache, cached_property
from itertools import islice
from urllib.parse import quote, unquote, urljoin, urlsplit

import idna
import requests
import urllib3
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.exceptions import ConnectTimeoutError, InsecureRequestWarning, NewConnectionError
from urllib3.util.connection import create_connection
from urllib3.util.ssl_ import create_urllib3_context

urllib3.disable_warnings(InsecureRequestWarning)  # safe_fetch does it on purpose

ALLOWED_PORTS = {80, 443, 8080, 8443}
MAX_BODY_BYTES = 1536 * 1024  # 1.5 MiB
# The usual way for a robot to say who it is. Some sites turn away anything shorter, or
# any name with "scanner" in it.
_HEADERS = {
    "User-Agent": "Mozilla/5.0 (compatible; PhishNet/2.0; link checker)",
    "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-IN,en;q=0.9",
}
# OpenSSL's codes for a certificate whose issuer the site forgot to send. Browsers find the
# issuer themselves, so visitors see no warning.
_MISSING_ISSUER = {2, 20, 21}
_OTHER_NAME = 62  # OpenSSL's code for a certificate that belongs to another address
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
# The list is certifi's, not the system's: Windows only has the issuers it has needed so far.
@cache
def _tls_context(verify: bool) -> ssl.SSLContext:
    context = create_urllib3_context()
    if verify:
        context.load_verify_locations(requests.certs.where())
    else:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _browsers_warn(problem: ssl.SSLCertVerificationError, host: str, port: int) -> bool:
    """Return whether visitors would see a warning about a certificate that failed our check."""
    if problem.verify_code == _OTHER_NAME:
        # Browsers go to www.site.com by themselves if only that address has a certificate.
        other = host[4:] if host.startswith("www.") else f"www.{host}"
        try:
            with socket.create_connection((resolve_public(host, port), port), timeout=3) as sock:
                with _tls_context(True).wrap_socket(sock, server_hostname=other):
                    return False
        except (UnsafeTarget, OSError, ValueError):
            return True
    return problem.verify_code not in _MISSING_ISSUER


class SafeHTTPAdapter(HTTPAdapter):
    """Requests HTTPAdapter enforcing DNS-rebinding-safe connection pools."""

    def __init__(self, verify: bool = True) -> None:
        self._verify = verify
        super().__init__()

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["ssl_context"] = _tls_context(self._verify)
        super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            "http": SafeHTTPConnectionPool,
            "https": SafeHTTPSConnectionPool,
        }

    def cert_verify(self, conn, url, verify, cert):
        super().cert_verify(conn, url, verify, cert)
        conn.ca_certs = None  # the shared context already has them


def make_safe_session(verify: bool = True) -> requests.Session:
    """Create a requests.Session configured with SSRF-safe adapters and no proxy env."""
    session = requests.Session()
    session.trust_env = False
    session.verify = verify
    session.headers.update(_HEADERS)
    adapter = SafeHTTPAdapter(verify)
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
    content_type: str = ""
    bad_certificates: list[str] = field(default_factory=list)  # hosts browsers would warn about

    @property
    def seen(self) -> bool:
        """Whether this is the page itself, not an error, a "you are blocked" page or a file."""
        return self.ok and (self.status or 200) < 400 and bool(self.html.strip())

    @cached_property
    def soup(self) -> BeautifulSoup:
        """The parsed page. Parsing a big page is slow, so it is done once."""
        return BeautifulSoup(self.html, "lxml")


def _find_cause(exc: BaseException, wanted: type[BaseException]) -> BaseException | None:
    """Walk __cause__, __context__, and args chains to locate a wrapped exception."""
    seen: set[int] = set()
    stack: list[BaseException] = [exc]
    while stack:
        cur = stack.pop()
        if id(cur) in seen:
            continue
        seen.add(id(cur))
        if isinstance(cur, wanted):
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


_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?\s*([\w-]{2,30})", re.IGNORECASE)
# What browsers accept. Python knows more, and some of those can be made to run for hours.
_WEB_CHARSET_RE = re.compile(
    r"utf-?8|utf-?16([lb]e)?|us-ascii|latin1|iso-?8859-\d{1,2}|(windows-|cp)(125\d|874)|gbk|gb2312|"
    r"gb18030|big5(-hkscs)?|euc-(jp|kr)|shift[_-]jis|iso-2022-jp|koi8-[ru]|tis-620|macintosh",
    re.IGNORECASE,
)


def _decode(body: bytes, content_type: str) -> str:
    """Decode a page: the header names the charset, or else the page itself, or else it is UTF-8."""
    named = _CHARSET_RE.search(content_type) or next(
        (
            found
            for tag in _META_RE.findall(body[:4096].decode("ascii", "replace"))
            if (found := _CHARSET_RE.search(tag))
        ),
        None,
    )
    charset = named[1] if named and _WEB_CHARSET_RE.fullmatch(named[1]) else "utf-8"
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


_META_RE = re.compile(r"<meta\b[^>]{0,1000}>", re.IGNORECASE)
_REFRESH_RE = re.compile(
    r"content\s*=\s*[\"']?\s*(\d{1,4})\s*[;,]\s*url\s*=\s*[\"']?([^\"'>\s]{1,2048})", re.IGNORECASE
)
_SCRIPT_LINK = r"[\"'](https?:(?:\\?/){2}[^\"'\s]{1,2048})[\"']"
_SCRIPT_REDIRECT_RE = re.compile(
    r"\blocation(?:\.href)?\s*(?:=\s*|\.(?:replace|assign)\(\s*)"
    rf"(?:{_SCRIPT_LINK}|([A-Za-z_$][\w$]{{0,40}})\s*[);}}<\r\n])"
)
_HIDDEN_BLOCK_RE = re.compile(r"<(script|style|noscript)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_NOSCRIPT_RE = re.compile(r"<noscript\b.*?</noscript\s*>", re.IGNORECASE | re.DOTALL)
_NEVER_IN_A_NAME_RE = re.compile(r"[\x00-\x20\x7f#%/:<>?@\[\\\]^|]")


def as_browsers_read(link: str, base: str = "") -> str:
    """Return the full address that browsers open for a link, so that we judge the same site.

    To them "\\" is "/", so https://evil.top\\@google.com opens evil.top. Raises ValueError for
    a link that no browser can open.
    """
    link = re.sub(r"[\t\r\n]", "", link).strip()
    address = re.match(r"[^?#]*", link)[0]
    read = address.replace("\\", "/")
    scheme = re.match(r"https?(?=:)", read, re.IGNORECASE)
    if scheme and scheme[0].lower() != urlsplit(base).scheme:
        read = re.sub(":/*", "://", read, count=1)  # https:evil.top and https:////evil.top too
    else:
        read = re.sub(r"^(https?:|)//+", r"\1//", read, flags=re.IGNORECASE)
    url = urljoin(base, read + link[len(address) :])

    parsed = urlsplit(url)
    host, port = parsed.hostname, parsed.port
    if not host or ":" in host:  # not a web link, or an IPv6 address
        return url
    name = _name_looked_up(host)
    if name == host:
        return url
    before = "".join(parsed.netloc.rpartition("@")[:2])
    after = "" if port is None else f":{port}"
    return parsed._replace(netloc=before + name + after).geturl()


def _name_looked_up(host: str) -> str:
    """Return the name browsers look up: google.com.evil.top for google.com%2eevil.top."""
    if len(host) <= 2048 and ("%" in host or not host.isascii()):
        host = idna.uts46_remap(unquote(host), std3_rules=False)
    host = host.removesuffix(".")
    if len(host) < 254 and not _NEVER_IN_A_NAME_RE.search(host):
        parts = [
            part if part.isascii() else "xn--" + part.encode("punycode").decode("ascii")
            for part in host.split(".")
        ]
        if all(0 < len(part) < 64 for part in parts):
            return ".".join(parts)
    raise ValueError("not the name of a website")


def page_redirect(html: str, base_url: str) -> str | None:
    """Return where a page sends its visitors by itself, using meta refresh or a script."""
    link = _forwarding_link(html)
    try:
        return as_browsers_read(link, base_url) if link else None
    except ValueError:
        return None  # browsers stay on the page


def _forwarding_link(html: str) -> str | None:
    """Find the link in a page that forwards its visitors.

    Scripts are never run. They are only read on nearly empty pages, where forwarding is
    the page's whole purpose.
    """
    for tag in _META_RE.findall(_NOSCRIPT_RE.sub("", html[:50_000])):
        if "refresh" in tag.lower():
            found = _REFRESH_RE.search(tag)
            if found and int(found[1]) <= 10:
                return html_lib.unescape(found[2])
    if len(html) <= 20_000:
        text = re.sub(r"<[^>]*>", " ", _HIDDEN_BLOCK_RE.sub(" ", html))
        if len(" ".join(text.split())) < 200:
            for found in islice(_SCRIPT_REDIRECT_RE.finditer(html), 5):
                if not found[1]:  # var u = "https://..."; location.replace(u)
                    name = re.escape(found[2])
                    found = re.search(rf"(?<![\w$.]){name}\s*=\s*{_SCRIPT_LINK}", html)
                if found:
                    return found[1].replace("\\/", "/")
    return None


def safe_fetch(
    url: str,
    timeout: float = 6,
    max_redirects: int = 10,
    deadline: float | None = None,
    redirects: list[str] | None = None,
    forwards_to: Callable[[str], list[str]] = lambda url: [],
) -> FetchResult:
    """Fetch an untrusted URL safely with manual redirect validation and a 1.5 MiB cap.

    deadline is a time.monotonic() value after which no further request is made. redirects is
    filled in along the way, for callers that can't wait for the last page. forwards_to returns
    the addresses behind a page that only forwards people; such a page is not opened. A page with
    a bad certificate is read too: nothing secret is sent to it, and scam pages often have one.
    """
    deadline = time.monotonic() + 30 if deadline is None else deadline
    current_url = url.strip()
    redirects = [] if redirects is None else redirects
    bad_certificates: list[str] = []
    unchecked_host = ""  # the host that is read without checking its certificate
    session = make_safe_session()

    def failed(error: str, final_url: str | None = None, status: int | None = None) -> FetchResult:
        return FetchResult(
            False, error, final_url, status, "", redirects, bad_certificates=bad_certificates
        )

    try:
        while True:
            parsed = urlsplit(current_url)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                return failed("invalid-scheme")

            host = parsed.hostname or ""
            if not host:
                return failed("empty-host")

            port = parsed.port or (443 if scheme == "https" else 80)
            if not _allow_private() and port not in ALLOWED_PORTS:
                return failed("port-not-fetched")

            # Pre-validate DNS before initiating HTTP request; _new_conn re-validates on connect.
            resolve_public(host, port)

            if not session.verify and host != unchecked_host:
                session.close()
                session = make_safe_session()

            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                return failed("timeout")

            try:
                resp = session.get(
                    current_url,
                    timeout=min(timeout, remaining_s),
                    allow_redirects=False,
                    stream=True,
                )
            except requests.exceptions.SSLError as exc:
                problem = _find_cause(exc, ssl.SSLCertVerificationError)
                if problem is None or not session.verify:
                    raise
                if _browsers_warn(problem, host, port):
                    bad_certificates.append(host)
                unchecked_host = host
                session.close()
                session = make_safe_session(verify=False)
                continue

            if resp.status_code in (301, 302, 303, 307, 308) and "location" in resp.headers:
                status_code = resp.status_code
                resp.close()
                # Letters that are not English arrive as raw bytes, one character for each.
                location = re.sub(
                    r"[^\x00-\x7f]", lambda c: quote(c[0], encoding="latin-1"), resp.headers["location"]
                )
                next_url = as_browsers_read(location, current_url)
                redirects += [next_url, *forwards_to(next_url)]
                if len(redirects) > max_redirects:
                    return failed("too-many-redirects", current_url, status_code)
                current_url = redirects[-1]
                continue

            html = ""
            content_type = resp.headers.get("Content-Type", "")
            try:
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
                    html = _decode(b"".join(chunks), content_type)
            finally:
                resp.close()

            forward = page_redirect(html, current_url)
            if forward and forward not in (url, *redirects) and len(redirects) < max_redirects:
                redirects += [forward, *forwards_to(forward)]
                current_url = redirects[-1]
                continue

            return FetchResult(
                ok=True,
                error=None,
                final_url=current_url,
                status=resp.status_code,
                html=html,
                redirects=redirects,
                content_type=content_type,
                bad_certificates=bad_certificates,
            )

    except UnsafeTarget as exc:
        return failed(str(exc))
    except (requests.exceptions.RequestException, OSError) as exc:
        unsafe = _find_cause(exc, UnsafeTarget)
        if unsafe:
            return failed(str(unsafe))
        return failed(
            "tls-error" if isinstance(exc, requests.exceptions.SSLError) else "unreachable"
        )
    except ValueError:  # it forwards to an address that no browser can open
        return failed("invalid-address")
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
        "invalid": False,  # browsers would show a warning
        "issuer": None,
        "names": [],  # every address the certificate covers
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

    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with _tls_context(True).wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert() or {}
                result["reachable"] = True
                result["verified"] = True
                result["issuer"] = _extract_issuer_name(cert)
                result["names"] = [v for kind, v in cert.get("subjectAltName", ()) if kind == "DNS"]
                not_before_raw = cert.get("notBefore")
                if not_before_raw:
                    ts = ssl.cert_time_to_seconds(not_before_raw)
                    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
                    result["not_before"] = dt.isoformat()
                    result["age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
                return result
    except ssl.SSLCertVerificationError as exc:
        result["error"] = str(exc)
        result["invalid"] = _browsers_warn(exc, host, port)
        try:
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with _tls_context(False).wrap_socket(sock, server_hostname=host):
                    result["reachable"] = True
                    result["verified"] = False
                    return result
        except OSError as retry_exc:
            result["error"] = str(retry_exc)
            return result
    except (ssl.SSLError, OSError) as exc:
        result["error"] = str(exc)
        return result
