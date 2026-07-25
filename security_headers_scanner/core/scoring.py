"""Weighted scoring policy for security header assessments."""

from __future__ import annotations

from collections.abc import Iterable

from security_headers_scanner.models.scan import Grade, RiskLevel, Score


def calculate_score(assessments: Iterable[dict[str, object]]) -> Score:
    """Calculate a 0--100 score from portable assessment dictionaries.

    Passing findings earn their configured weight; weak findings receive half credit.
    This keeps scoring transparent and independent from a report implementation.
    """
    records = list(assessments)

    def _as_int(value: object, default: int = 0) -> int:
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return int(value)
        if isinstance(value, str) and value.strip().lstrip("-").isdigit():
            return int(value)
        return default

    total = sum(_as_int(record.get("weight", 0)) for record in records) or 1
    earned = 0.0
    highest = RiskLevel.INFORMATIONAL
    ranking = {
        RiskLevel.INFORMATIONAL: 0,
        RiskLevel.LOW: 1,
        RiskLevel.MEDIUM: 2,
        RiskLevel.HIGH: 3,
        RiskLevel.CRITICAL: 4,
    }
    for record in records:
        weight = _as_int(record.get("weight", 0))
        state = str(record.get("state", "missing")).lower()
        factor = record.get("score_factor")
        if isinstance(factor, (int, float)) and not isinstance(factor, bool):
            earned += weight * float(factor)
        elif state in {"found", "recommended"}:
            earned += weight
        elif state == "weak":
            earned += weight * 0.5
        risk = RiskLevel(str(record.get("risk", RiskLevel.INFORMATIONAL.value)).lower())
        if ranking[risk] > ranking[highest]:
            highest = risk
    value = round((earned / total) * 100)
    grade = (
        Grade.A_PLUS
        if value >= 97
        else Grade.A
        if value >= 90
        else Grade.B
        if value >= 80
        else Grade.C
        if value >= 70
        else Grade.D
        if value >= 60
        else Grade.F
    )
    risk = (
        RiskLevel.LOW
        if value >= 90
        else RiskLevel.MEDIUM
        if value >= 70
        else RiskLevel.HIGH
        if value >= 40
        else RiskLevel.CRITICAL
    )
    return Score(
        value=value,
        grade=grade,
        risk=risk,
        passing_weight=round(earned),
        total_weight=total,
    )
