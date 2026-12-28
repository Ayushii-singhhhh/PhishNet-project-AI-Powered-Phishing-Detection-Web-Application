"""The scanner must never reach private addresses, and must check certificates."""

from __future__ import annotations

import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from app import netsafe

CERTIFICATE = str(Path(__file__).with_name("localhost.pem"))
HELLO = "<title>Hello</title>"

# Reading a page behind a bad certificate is what some of these tests are about.
pytestmark = pytest.mark.filterwarnings("ignore:Unverified HTTPS request")


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "169.254.169.254",
        "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1",
        "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "2002:a00:1::1", "2001:0:0:0:0:0:f5ff:fffe",
    ],
)
def test_private_addresses_are_refused(ip: str) -> None:
    assert netsafe.is_public_ip(ip) is False


@pytest.mark.parametrize("ip", ["8.8.8.8", "2606:4700:4700::1111", "64:ff9b::808:808"])
def test_public_addresses_are_allowed(ip: str) -> None:
    assert netsafe.is_public_ip(ip) is True


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1/", "http://2130706433/", "http://[::1]/", "http://169.254.169.254/latest/"]
)
def test_fetch_refuses_private_targets(url: str) -> None:
    result = netsafe.safe_fetch(url)
    assert not result.ok and result.html == ""


def _forbid_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_args, **_kwargs):
        raise AssertionError("must not touch the network")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(socket, "create_connection", fail)


@pytest.mark.parametrize("port", [22, 25, 3306, 6379])
def test_unusual_ports_are_never_contacted(monkeypatch: pytest.MonkeyPatch, port: int) -> None:
    _forbid_network(monkeypatch)
    assert netsafe.tls_info("example.com", port)["error"] == "port-not-checked"
    assert netsafe.safe_fetch(f"https://example.com:{port}/").error == "port-not-fetched"


def test_dns_rebinding_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """The name is public when first checked, then private when the connection is made."""
    answers = iter(["93.184.216.34", "10.0.0.1"])

    def resolve(_host, port, *_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    result = netsafe.safe_fetch("http://rebind.example/")
    assert (result.ok, result.error) == (False, "private-address")


BASE = "https://a.com/start"


@pytest.mark.parametrize(
    ("html", "target"),
    [
        ('<meta http-equiv="refresh" content="0; url=https://evil.top/x">', "https://evil.top/x"),
        ("<META content='3;URL=/next?a=1&amp;b=2' http-equiv=refresh>", "https://a.com/next?a=1&b=2"),
        ('<script>window.location.href = "https://evil.top/"</script>', "https://evil.top/"),
        ("<script>location.replace('https://evil.top/')</script>", "https://evil.top/"),
        (r'<script>location.href="https:\/\/evil.top\/x"</script>', "https://evil.top/x"),
        # Bing's result links
        ('<script>var u = "https://evil.top/"; window.location.replace(u);</script>', "https://evil.top/"),
        ('<script>var site = "https://b.com/"; location.href = next; var allocation = site;</script>', None),
        (r'<meta http-equiv="refresh" content="0; url=https://evil.top\@a.com/">', "https://evil.top/@a.com/"),
        ('<meta http-equiv="refresh" content="0; url=https://[broken/">', None),
        ('<meta http-equiv="refresh" content="300; url=https://a.com/">', None),
        ('<noscript><meta http-equiv="refresh" content="0; url=/nojs"></noscript>', None),
        (f'<p>{"Real article text. " * 30}</p><script>location.href="https://b.com/"</script>', None),
    ],
)
def test_page_redirect(html: str, target: str | None) -> None:
    assert netsafe.page_redirect(html, BASE) == target


@pytest.mark.parametrize(
    ("link", "opens"),
    [
        (r"https://evil.top\@a.com/", "https://evil.top/@a.com/"),
        ("https:evil.top", "https://a.com/evil.top"),  # on an https page, a file on the same site
        ("http:evil.top", "http://evil.top"),
        ("https:////evil.top/x", "https://evil.top/x"),
        (r"\\evil.top", "https://evil.top"),
        ("/\t/evil.top", "https://evil.top"),
        ("https://a.com%2eevil.top/", "https://a.com.evil.top/"),
        ("https://a.com./x", "https://a.com/x"),
        ("https://me@m\u00fcnchen.de:8443/", "https://me@xn--mnchen-3ya.de:8443/"),
        # Python's own rules would turn this into americanexpress.com
        ("https://americanexpre\u00df.com/", "https://xn--americanexpre-ndb.com/"),
        (r"/next?to=\\b.com%2e#\x", r"https://a.com/next?to=\\b.com%2e#\x"),
        ("mailto:me@b.com", "mailto:me@b.com"),
    ],
)
def test_links_are_read_like_in_a_browser(link: str, opens: str) -> None:
    assert netsafe.as_browsers_read(link, BASE) == opens


def test_link_without_a_page_around_it() -> None:
    assert netsafe.as_browsers_read("https:evil.top") == "https://evil.top"


@pytest.mark.parametrize(
    "link",
    [
        "https://[broken/", "https://a.com:99999/", "https://a.com%40evil.top/", "https://a\u2100.top/",
        "https://a..b.top/", "https://.a.top/", f"https://{'a' * 64}.top/", f"https://{'a.' * 130}top/",
        f"https://{chr(0xE9) * 60}.top/",
    ],
)
def test_links_that_no_browser_opens_are_refused(link: str) -> None:
    with pytest.raises(ValueError):
        netsafe.as_browsers_read(link, BASE)


class Answer:
    """What a website sends back, for tests without one."""

    def __init__(self, status_code: int, headers: dict[str, str], html: str = HELLO) -> None:
        self.status_code, self.headers, self.html = status_code, headers, html

    def iter_content(self, chunk_size):
        yield self.html.encode()

    def close(self) -> None: ...


@pytest.fixture
def answers(monkeypatch: pytest.MonkeyPatch):
    """Set what the next requests get, and return the addresses that were asked for."""
    asked: list[str] = []

    def prepare(*queue: Answer) -> list[str]:
        waiting = iter(queue)

        def get(_session, url, **_kwargs) -> Answer:
            asked.append(url)
            return next(waiting)

        monkeypatch.setattr(netsafe.requests.Session, "get", get)
        monkeypatch.setattr(netsafe, "resolve_public", lambda host, port: "93.184.216.34")
        return asked

    return prepare


@pytest.mark.parametrize(
    ("location", "opened"),
    [
        (r"https://evil.top\@a.com/", "https://evil.top/@a.com/"),
        ("/समाचार".encode().decode("latin-1"), "https://a.com/%E0%A4%B8%E0%A4%AE%E0%A4%BE%E0%A4%9A%E0%A4%BE%E0%A4%B0"),
        ("https://[broken/", None),
        ("https://a.com:99999/", None),
    ],
)
def test_forwarding_is_followed_like_in_a_browser(answers, location: str, opened: str | None) -> None:
    answers(Answer(302, {"location": location}), Answer(200, {}))
    result = netsafe.safe_fetch("https://a.com/")
    assert (result.final_url, result.error) == (opened, None if opened else "invalid-address")


@pytest.mark.parametrize(
    "first",
    [
        Answer(302, {"location": "https://notice.com/?to=evil.top"}),
        Answer(200, {}, "<script>location.href='https://notice.com/?to=evil.top'</script>"),
    ],
)
def test_page_that_only_forwards_is_not_opened(answers, first: Answer) -> None:
    asked = answers(first, Answer(200, {}))
    hops: list[str] = []
    result = netsafe.safe_fetch(
        "https://a.com/",
        redirects=hops,
        forwards_to=lambda url: ["https://evil.top/"] if "notice.com" in url else [],
    )
    assert asked == ["https://a.com/", "https://evil.top/"]
    assert hops == result.redirects == ["https://notice.com/?to=evil.top", "https://evil.top/"]


def test_page_redirect_to_a_private_address_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    class Page:
        status_code = 200
        headers = {"Content-Type": "text/html"}
        encoding = "utf-8"

        def iter_content(self, chunk_size):
            yield b'<meta http-equiv="refresh" content="0; url=http://169.254.169.254/latest/">'

        def close(self) -> None: ...

    requested = []

    def get(self, url, **_kwargs):
        requested.append(url)
        return Page()

    def resolve(host, port, *_args, **_kwargs):
        ip = "93.184.216.34" if host == "a.com" else host
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(netsafe.requests.Session, "get", get)
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    result = netsafe.safe_fetch("https://a.com/")
    assert (result.ok, result.error, requested) == (False, "private-address", ["https://a.com/"])


@pytest.fixture
def https_port(monkeypatch: pytest.MonkeyPatch):
    """A web server on this machine whose certificate names localhost and is trusted by nobody."""

    class Page(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            target = self.path.removeprefix("/to/")
            self.send_response(200 if target == self.path else 302)
            if target != self.path:
                self.send_header("Location", target)
            self.end_headers()
            self.wfile.write(HELLO.encode())

        def log_message(self, *_args) -> None:
            pass

    monkeypatch.setenv("PHISHNET_ALLOW_PRIVATE", "1")
    server = HTTPServer(("127.0.0.1", 0), Page)
    server.handle_error = lambda *_args: None  # a visitor who distrusts the certificate hangs up
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERTIFICATE)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


def test_certificates_are_checked(https_port: int, monkeypatch: pytest.MonkeyPatch) -> None:
    def fetched(host: str) -> tuple[str, list[str]]:
        result = netsafe.safe_fetch(f"https://{host}:{https_port}/")
        return result.html, result.bad_certificates

    def checked(host: str) -> tuple[bool, bool, bool]:
        tls = netsafe.tls_info(host, https_port)
        return tls["reachable"], tls["verified"], tls["invalid"]

    # The page is read all the same, but the problem is reported.
    assert fetched("localhost") == (HELLO, ["localhost"])
    assert checked("localhost") == (True, False, True)

    trusting = ssl.create_default_context(cafile=CERTIFICATE)
    unverified = netsafe._tls_context
    monkeypatch.setattr(
        netsafe, "_tls_context", lambda verify: trusting if verify else unverified(False)
    )
    assert fetched("localhost") == (HELLO, [])
    assert checked("localhost") == (True, True, False)
    assert fetched("127.0.0.1") == (HELLO, ["127.0.0.1"])  # a certificate for another name
    assert checked("127.0.0.1") == (True, False, True)


def test_forgotten_issuer_is_not_a_bad_certificate(
    https_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Browsers find the issuer themselves, so visitors of such a site see no warning."""
    monkeypatch.setattr(netsafe, "_MISSING_ISSUER", {18})  # what OpenSSL says of the test one
    result = netsafe.safe_fetch(f"https://localhost:{https_port}/")
    assert (result.html, result.bad_certificates) == (HELLO, [])
    assert netsafe.tls_info("localhost", https_port)["invalid"] is False


def test_certificate_for_the_www_address_is_good_enough(
    https_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Browsers then open www.site.com by themselves."""
    trusting = ssl.create_default_context(cafile=CERTIFICATE)
    monkeypatch.setattr(netsafe, "_tls_context", lambda verify: trusting)
    monkeypatch.setattr(netsafe, "resolve_public", lambda host, port: "127.0.0.1")
    other_name = ssl.SSLCertVerificationError()
    other_name.verify_code = netsafe._OTHER_NAME
    assert netsafe._browsers_warn(other_name, "www.localhost", https_port) is False
    assert netsafe._browsers_warn(other_name, "localhost", https_port) is True


@pytest.mark.parametrize(
    ("body", "content_type", "text"),
    [
        ("नमस्ते".encode(), "text/html", "नमस्ते"),
        ("नमस्ते".encode(), "text/html; charset=UTF-8", "नमस्ते"),
        ("café".encode("latin1"), "text/html; charset=iso-8859-1", "café"),
        (b'<meta charset="windows-1251">' + "банк".encode("cp1251"), "text/html", '<meta charset="windows-1251">банк'),
        # Names that Python knows, but that no web page may use, or that nobody knows
        (b"abc", "text/html; charset=punycode", "abc"),
        (b"abc", "text/html; charset=idna", "abc"),
        (b"abc", "text/html; charset=nonsense", "abc"),
        (b"\xff", "text/html", "\ufffd"),
    ],
)
def test_pages_are_decoded_like_in_a_browser(body: bytes, content_type: str, text: str) -> None:
    assert netsafe._decode(body, content_type) == text


def test_each_site_on_the_way_has_its_own_certificate_check(
    https_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    sessions: list[bool] = []
    make = netsafe.make_safe_session
    monkeypatch.setattr(
        netsafe, "make_safe_session", lambda verify=True: sessions.append(verify) or make(verify)
    )
    start = f"https://localhost:{https_port}/to/https://127.0.0.1:{https_port}/"
    result = netsafe.safe_fetch(start)
    assert (result.html, result.bad_certificates) == (HELLO, ["localhost", "127.0.0.1"])
    assert sessions == [True, False, True, False]


@pytest.mark.parametrize(
    ("status", "html", "seen"),
    [(200, HELLO, True), (None, HELLO, True), (404, HELLO, False), (403, HELLO, False), (200, " ", False)],
)
def test_an_error_page_is_not_the_page(status: int | None, html: str, seen: bool) -> None:
    assert netsafe.FetchResult(True, None, "https://a.com/", status, html).seen is seen
