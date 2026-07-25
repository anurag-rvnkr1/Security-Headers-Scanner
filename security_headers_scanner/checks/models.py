"""Public data models for HTTP security-header assessments.

The checks package deliberately owns these small, dependency-free models.  This
makes it safe to use the analysis engine from the CLI, an API service, or a
report renderer without coupling it to a particular HTTP client.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AssessmentState(str, Enum):
    """The outcome of evaluating one response header."""

    FOUND = "found"
    MISSING = "missing"
    INVALID = "invalid"
    WEAK = "weak"
    RECOMMENDED = "recommended"


class RiskLevel(str, Enum):
    """Risk associated with an assessment, ordered from least to most severe."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Return a sortable severity rank."""

        return {
            RiskLevel.INFORMATIONAL: 0,
            RiskLevel.LOW: 1,
            RiskLevel.MEDIUM: 2,
            RiskLevel.HIGH: 3,
            RiskLevel.CRITICAL: 4,
        }[self]


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    """Request and response context that can affect a header's interpretation."""

    url: str | None = None
    is_https: bool = True
    response_status: int | None = None

    def __post_init__(self) -> None:
        if self.response_status is not None and not 100 <= self.response_status <= 599:
            msg = "response_status must be a valid HTTP status code"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class HeaderAssessment:
    """A complete, serialisable assessment for one HTTP response header.

    ``score_factor`` is deliberately explicit rather than inferred from state:
    several headers (for example, ``Access-Control-Allow-Origin``) are safest
    when absent, while some observability headers are optional.  Consumers can
    calculate a defensible weighted score without encoding those exceptions a
    second time.
    """

    header: str
    state: AssessmentState
    risk_level: RiskLevel
    current_value: str | None
    recommended_value: str
    explanation: str
    mitigation: str
    owasp_reference: str
    browser_compatibility: str
    weight: int
    score_factor: float
    evidence: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not self.header.strip():
            msg = "header must not be empty"
            raise ValueError(msg)
        if self.weight < 0:
            msg = "weight must not be negative"
            raise ValueError(msg)
        if not 0.0 <= self.score_factor <= 1.0:
            msg = "score_factor must be between 0.0 and 1.0"
            raise ValueError(msg)

    @property
    def earned_weight(self) -> float:
        """Return this finding's weighted contribution to a 0-100 score."""

        return self.weight * self.score_factor

    @property
    def severity(self) -> RiskLevel:
        """Compatibility-friendly alias for consumers that use "severity"."""

        return self.risk_level

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready representation with stable primitive values."""

        return {
            "header": self.header,
            "state": self.state.value,
            "risk": self.risk_level.value,
            "risk_level": self.risk_level.value,
            "severity": self.risk_level.value,
            "current_value": self.current_value,
            "recommended_value": self.recommended_value,
            "explanation": self.explanation,
            "mitigation": self.mitigation,
            "owasp_reference": self.owasp_reference,
            "browser_compatibility": self.browser_compatibility,
            "weight": self.weight,
            "score_factor": self.score_factor,
            "earned_weight": self.earned_weight,
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True, slots=True)
class HeaderAnalysis:
    """The ordered result of a full security-header analysis."""

    assessments: tuple[HeaderAssessment, ...]
    context: AnalysisContext

    @property
    def maximum_weight(self) -> int:
        """Total configured weight across all evaluations."""

        return sum(assessment.weight for assessment in self.assessments)

    @property
    def earned_weight(self) -> float:
        """Weighted security points earned by the assessed response."""

        return sum(assessment.earned_weight for assessment in self.assessments)

    @property
    def score(self) -> int:
        """Return the weighted security-header score in the inclusive 0-100 range."""

        if self.maximum_weight == 0:
            return 100
        return round((self.earned_weight / self.maximum_weight) * 100)

    @property
    def letter_grade(self) -> str:
        """Map the score to a conservative, presentation-friendly grade."""

        score = self.score
        if score >= 97:
            return "A+"
        if score >= 90:
            return "A"
        if score >= 80:
            return "B"
        if score >= 70:
            return "C"
        if score >= 60:
            return "D"
        return "F"

    @property
    def risk_rating(self) -> RiskLevel:
        """Return the highest risk associated with a non-positive finding."""

        issues = (
            assessment.risk_level
            for assessment in self.assessments
            if assessment.state
            in {AssessmentState.MISSING, AssessmentState.INVALID, AssessmentState.WEAK}
        )
        return max(issues, key=lambda level: level.rank, default=RiskLevel.INFORMATIONAL)

    @property
    def findings_by_header(self) -> Mapping[str, HeaderAssessment]:
        """Expose findings keyed by canonical response-header name."""

        return {assessment.header: assessment for assessment in self.assessments}

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready full analysis payload."""

        return {
            "score": self.score,
            "letter_grade": self.letter_grade,
            "risk_rating": self.risk_rating.value,
            "maximum_weight": self.maximum_weight,
            "earned_weight": self.earned_weight,
            "context": {
                "url": self.context.url,
                "is_https": self.context.is_https,
                "response_status": self.context.response_status,
            },
            "assessments": [assessment.to_dict() for assessment in self.assessments],
        }
