"""Project-specific exceptions that deliberately avoid leaking request internals."""


class ScannerError(Exception):
    """Base exception for expected scanner failures."""


class TargetValidationError(ScannerError):
    """Raised when a supplied target violates scanner safety rules."""


class PrivateNetworkTargetError(TargetValidationError):
    """Raised when an SSRF-sensitive target resolves to a non-public address."""

