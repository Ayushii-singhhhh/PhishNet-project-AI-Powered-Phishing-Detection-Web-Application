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
        ('<meta http-equiv="refresh" content="300; url=https://a.com/">', None),
        ('<noscript><meta http-equiv="refresh" content="0; url=/nojs"></noscript>', None),
        (f'<p>{"Real article text. " * 30}</p><script>location.href="https://b.com/"</script>', None),
    ],
)
def test_page_redirect(html: str, target: str | None) -> None:
    assert netsafe.page_redirect(html, BASE) == target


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
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<title>Hello</title>")

        def log_message(self, *_args) -> None:
            pass

    monkeypatch.setenv("PHISHNET_ALLOW_PRIVATE", "1")
    server = HTTPServer(("127.0.0.1", 0), Page)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERTIFICATE)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port
    server.shutdown()
    server.server_close()


def test_certificates_are_checked(https_port: int, monkeypatch: pytest.MonkeyPatch) -> None:
    def fetched(host: str) -> tuple[bool, str | None]:
        result = netsafe.safe_fetch(f"https://{host}:{https_port}/")
        return result.ok, result.error

    def verified(host: str) -> tuple[bool, bool]:
        tls = netsafe.tls_info(host, https_port)
        return tls["reachable"], tls["verified"]

    assert fetched("localhost") == (False, "tls-error")
    assert verified("localhost") == (True, False)

    trusting = ssl.create_default_context(cafile=CERTIFICATE)
    monkeypatch.setattr(netsafe, "_fetch_context", lambda: trusting)
    monkeypatch.setattr(netsafe, "_system_context", lambda: trusting)
    assert fetched("localhost") == (True, None)
    assert verified("localhost") == (True, True)
    assert fetched("127.0.0.1") == (False, "tls-error")  # a trusted certificate for another name
    assert verified("127.0.0.1") == (True, False)
