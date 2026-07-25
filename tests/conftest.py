"""Shared fixtures for the security-headers-scanner test suite."""

from __future__ import annotations

import pytest

from security_headers_scanner.models.scan import Grade, RiskLevel, ScanError, ScanResult, Score

SECURE_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "content-security-policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'"
    ),
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
    "cache-control": "no-store, private",
    "origin-agent-cluster": "?1",
}


@pytest.fixture
def secure_headers() -> dict[str, str]:
    return dict(SECURE_HEADERS)


@pytest.fixture
def public_dns(monkeypatch: pytest.MonkeyPatch):
    def fake_getaddrinfo(hostname, port, family=0, type=0, proto=0, flags=0):
        return [(2, 1, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
    return fake_getaddrinfo


@pytest.fixture
def sample_score() -> Score:
    return Score(
        value=95,
        grade=Grade.A,
        risk=RiskLevel.LOW,
        passing_weight=95,
        total_weight=100,
    )


@pytest.fixture
def success_result(secure_headers: dict[str, str], sample_score: Score) -> ScanResult:
    return ScanResult(
        target_url="https://example.com/",
        final_url="https://example.com/",
        status_code=200,
        http_version="HTTP/1.1",
        response_time_ms=12.5,
        headers=secure_headers,
        resolved_addresses=["93.184.216.34"],
        assessments=[
            {
                "header": "strict-transport-security",
                "state": "recommended",
                "risk": "informational",
                "current_value": secure_headers["strict-transport-security"],
                "recommended_value": "max-age=31536000; includeSubDomains; preload",
                "explanation": "ok",
                "mitigation": "keep",
                "owasp_reference": "https://owasp.org/",
                "browser_compatibility": "modern",
                "weight": 10,
            }
        ],
        score=sample_score,
    )


@pytest.fixture
def error_result() -> ScanResult:
    return ScanResult(
        target_url="https://example.com/",
        error=ScanError(kind="connection_error", message="connection could not be established"),
    )
