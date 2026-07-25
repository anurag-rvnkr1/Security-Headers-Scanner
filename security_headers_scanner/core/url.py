"""Target URL validation and DNS resolution safety helpers."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from security_headers_scanner.core.exceptions import (
    PrivateNetworkTargetError,
    TargetValidationError,
)
from security_headers_scanner.models.scan import AddressFamily


def validate_target_url(url: str) -> None:
    """Ensure that *url* is an absolute HTTP(S) URL without credentials."""
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise TargetValidationError("target must be an absolute http:// or https:// URL")
    if parsed.username or parsed.password:
        raise TargetValidationError("target URLs must not include credentials")


def resolve_public_addresses(
    hostname: str, family: AddressFamily, allow_private_network: bool
) -> list[str]:
    """Resolve a host and reject unsafe address ranges unless explicitly allowed."""
    family_filter = {
        AddressFamily.AUTO: socket.AF_UNSPEC,
        AddressFamily.IPV4: socket.AF_INET,
        AddressFamily.IPV6: socket.AF_INET6,
    }[family]
    try:
        records = socket.getaddrinfo(hostname, None, family=family_filter, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetValidationError("DNS resolution failed for target host") from exc

    addresses = sorted({str(record[4][0]) for record in records})
    if not addresses:
        raise TargetValidationError("target host has no usable addresses")
    if not allow_private_network:
        unsafe = [address for address in addresses if not ipaddress.ip_address(address).is_global]
        if unsafe:
            raise PrivateNetworkTargetError(
                "target resolves to a private, loopback, link-local, or reserved address; "
                "use allow_private_network only for an authorized assessment"
            )
    return addresses
