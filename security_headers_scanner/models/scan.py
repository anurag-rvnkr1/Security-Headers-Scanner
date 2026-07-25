"""Pydantic models for scan requests, results, and score summaries."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator


class AddressFamily(str, Enum):
    """Requested network address family."""

    AUTO = "auto"
    IPV4 = "ipv4"
    IPV6 = "ipv6"


class RiskLevel(str, Enum):
    """Ordered risk levels exposed by a scan."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Grade(str, Enum):
    """Letter grades for weighted security scores."""

    A_PLUS = "A+"
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


class ScanOptions(BaseModel):
    """Validated connection and safety controls for one target."""

    model_config = ConfigDict(extra="forbid")

    url: HttpUrl
    timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    retries: int = Field(default=2, ge=0, le=5)
    follow_redirects: bool = True
    max_redirects: int = Field(default=10, ge=0, le=20)
    verify_tls: bool = True
    proxy: str | None = None
    user_agent: str = (
        "Security-Headers-Scanner/1.0 (+https://github.com/anurag-rvnkr1/Security-Headers-Scanner)"
    )
    request_headers: dict[str, str] = Field(default_factory=dict)
    address_family: AddressFamily = AddressFamily.AUTO
    allow_private_network: bool = False
    analysis_workers: int = Field(default=1, ge=1, le=32)

    @field_validator("proxy")
    @classmethod
    def validate_proxy(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if not value.startswith(("http://", "https://", "socks5://")):
            raise ValueError("proxy must use http://, https://, or socks5://")
        return value


class ScanError(BaseModel):
    """A normalized, user-safe network or validation failure."""

    kind: str
    message: str
    retryable: bool = False


class Score(BaseModel):
    """Weighted score assigned after header analysis."""

    value: int = Field(ge=0, le=100)
    grade: Grade
    risk: RiskLevel
    passing_weight: int = Field(ge=0)
    total_weight: int = Field(gt=0)


class ScanResult(BaseModel):
    """Immutable-style record of a completed request and analysis payload."""

    model_config = ConfigDict(extra="forbid")

    target_url: str
    final_url: str | None = None
    scanned_at: datetime = Field(default_factory=lambda: datetime.now().astimezone())
    status_code: int | None = None
    http_version: str | None = None
    response_time_ms: float | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    redirect_chain: list[str] = Field(default_factory=list)
    resolved_addresses: list[str] = Field(default_factory=list)
    server_banner: str | None = None
    powered_by: str | None = None
    technologies: list[str] = Field(default_factory=list)
    assessments: list[dict[str, Any]] = Field(default_factory=list)
    score: Score | None = None
    error: ScanError | None = None
