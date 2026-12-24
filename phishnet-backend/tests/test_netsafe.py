"""The scanner must never be usable to reach private or internal addresses."""

from __future__ import annotations

import socket

import pytest

from app import netsafe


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
