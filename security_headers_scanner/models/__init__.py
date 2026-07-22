"""Typed domain models used across the application."""

from security_headers_scanner.models.scan import (
    AddressFamily,
    Grade,
    RiskLevel,
    ScanError,
    ScanOptions,
    ScanResult,
    Score,
)

__all__ = [
    "AddressFamily",
    "Grade",
    "RiskLevel",
    "ScanError",
    "ScanOptions",
    "ScanResult",
    "Score",
]
