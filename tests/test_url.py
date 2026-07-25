"""Tests for URL validation and DNS safety helpers."""

from __future__ import annotations

import socket

import pytest

from security_headers_scanner.core.exceptions import (
    PrivateNetworkTargetError,
    TargetValidationError,
)
from security_headers_scanner.core.url import resolve_public_addresses, validate_target_url
from security_headers_scanner.models.scan import AddressFamily


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "http://example.com/path",
        "https://sub.example.com:8443/a?b=1",
    ],
)
def test_validate_accepts_absolute_http_urls(url: str) -> None:
    validate_target_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/",
        "example.com",
        "/relative",
        "https://",
        "https://user:pass@example.com/",
        "http://user@example.com/",
    ],
)
def test_validate_rejects_invalid_urls(url: str) -> None:
    with pytest.raises(TargetValidationError):
        validate_target_url(url)


def test_resolve_public_addresses_accepts_global_ip(public_dns) -> None:
    assert resolve_public_addresses("example.com", AddressFamily.AUTO, False) == [
        "93.184.216.34"
    ]


def test_resolve_rejects_private_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*_args, **_kwargs):
        return [(2, 1, 6, "", ("10.0.0.1", 0))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
    with pytest.raises(PrivateNetworkTargetError):
        resolve_public_addresses("internal.local", AddressFamily.IPV4, False)


def test_resolve_allows_private_when_opted_in(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*_args, **_kwargs):
        return [(2, 1, 6, "", ("127.0.0.1", 0))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
    assert resolve_public_addresses("localhost", AddressFamily.IPV4, True) == ["127.0.0.1"]


def test_resolve_dns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(*_args, **_kwargs):
        raise socket.gaierror("boom")

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
    with pytest.raises(TargetValidationError, match="DNS resolution failed"):
        resolve_public_addresses("missing.example", AddressFamily.AUTO, False)


def test_resolve_empty_address_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("socket.getaddrinfo", lambda *_a, **_k: [])
    with pytest.raises(TargetValidationError, match="no usable addresses"):
        resolve_public_addresses("empty.example", AddressFamily.AUTO, False)


def test_resolve_ipv6_family(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(hostname, port, family=0, type=0, proto=0, flags=0):
        assert family == socket.AF_INET6
        return [(10, 1, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
    addresses = resolve_public_addresses("example.com", AddressFamily.IPV6, False)
    assert addresses == ["2606:2800:220:1:248:1893:25c8:1946"]
