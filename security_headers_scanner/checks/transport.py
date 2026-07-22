"""Transport-layer security-header checks."""

from __future__ import annotations

from .helpers import HeaderBag, make_assessment, parse_integer, parse_semicolon_directives
from .models import AnalysisContext, AssessmentState, HeaderAssessment, RiskLevel


_HSTS_MINIMUM_SECONDS = 15_552_000  # 180 days
_HSTS_RECOMMENDED_SECONDS = 31_536_000  # one year


def check_strict_transport_security(
    headers: HeaderBag, context: AnalysisContext
) -> HeaderAssessment:
    """Assess HSTS syntax and whether it supplies a durable HTTPS policy."""

    header_name = "strict-transport-security"
    current = headers.value(header_name)
    values = headers.values(header_name)
    if not values:
        risk = RiskLevel.HIGH if context.is_https else RiskLevel.MEDIUM
        transport_note = (
            "The HTTPS response does not instruct browsers to keep using HTTPS."
            if context.is_https
            else "This HTTP response cannot establish HSTS; ensure it redirects to HTTPS, "
            "where HSTS is served."
        )
        return make_assessment(
            header_name,
            state=AssessmentState.MISSING,
            risk=risk,
            current_value=None,
            explanation=transport_note,
            mitigation=(
                "Serve HSTS only on HTTPS responses after confirming every subdomain "
                "is HTTPS-ready. Start with max-age=31536000; includeSubDomains."
            ),
            score_factor=0.0,
        )
    if len(values) != 1 or not values[0]:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="HSTS must contain one non-empty policy; multiple or empty fields are ambiguous.",
            mitigation="Emit one valid Strict-Transport-Security header with a max-age directive.",
            score_factor=0.0,
        )

    directives, errors = parse_semicolon_directives(values[0])
    max_age_values = directives.get("max-age", [])
    if errors or len(max_age_values) != 1:
        details = errors or ["exactly one max-age directive is required"]
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="HSTS policy syntax is invalid: " + "; ".join(details) + ".",
            mitigation="Use a single decimal max-age directive and optional includeSubDomains/preload directives.",
            score_factor=0.0,
            evidence=details,
        )
    max_age = parse_integer(max_age_values[0])
    if max_age is None:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="HSTS max-age must be a non-negative decimal number.",
            mitigation="Set max-age=31536000 and retain it over HTTPS responses.",
            score_factor=0.0,
        )
    if not context.is_https:
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="Browsers ignore HSTS received over HTTP, so this policy is not effective.",
            mitigation="Redirect HTTP to HTTPS and serve the HSTS policy only on HTTPS responses.",
            score_factor=0.15,
        )
    if max_age == 0:
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="HSTS max-age=0 removes the browser's HTTPS-only instruction.",
            mitigation="Use max-age=31536000 after validating HTTPS coverage across the site.",
            score_factor=0.1,
        )
    if max_age < _HSTS_MINIMUM_SECONDS:
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.MEDIUM,
            current_value=current,
            explanation=(
                "HSTS is present but its max-age is shorter than the 180-day minimum "
                "recommended for a durable policy."
            ),
            mitigation="Increase max-age to at least 15552000; prefer 31536000 seconds.",
            score_factor=0.45,
            evidence=(f"max-age={max_age}",),
        )

    includes_subdomains = "includesubdomains" in directives
    preload = "preload" in directives
    if max_age >= _HSTS_RECOMMENDED_SECONDS and includes_subdomains and preload:
        return make_assessment(
            header_name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="HSTS has a one-year policy, covers subdomains, and is preload-ready.",
            mitigation="Continue serving this policy only after verifying all covered hosts support HTTPS.",
            score_factor=1.0,
            evidence=(f"max-age={max_age}", "includeSubDomains", "preload"),
        )

    missing_hardening: list[str] = []
    if max_age < _HSTS_RECOMMENDED_SECONDS:
        missing_hardening.append("one-year max-age")
    if not includes_subdomains:
        missing_hardening.append("includeSubDomains")
    if not preload:
        missing_hardening.append("preload")
    return make_assessment(
        header_name,
        state=AssessmentState.FOUND,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation=(
            "HSTS is valid and offers baseline downgrade protection. Additional hardening is "
            "available: " + ", ".join(missing_hardening) + "."
        ),
        mitigation="Where operationally safe, use max-age=31536000; includeSubDomains; preload.",
        score_factor=0.85,
        evidence=(f"max-age={max_age}",),
    )


def check_expect_ct(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    """Validate legacy Expect-CT syntax while accurately reflecting deprecation."""

    del context  # Expect-CT is independent of the response transport for reporting.
    header_name = "expect-ct"
    values = headers.values(header_name)
    current = headers.value(header_name)
    if not values:
        return make_assessment(
            header_name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=None,
            explanation=(
                "Expect-CT is absent. This is expected because browsers have deprecated "
                "the header and enforce Certificate Transparency independently."
            ),
            mitigation="Monitor Certificate Transparency logs and keep certificate issuance controls in place.",
            score_factor=1.0,
        )
    if len(values) != 1 or not values[0]:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.LOW,
            current_value=current,
            explanation="Expect-CT has an empty or duplicate policy and cannot be interpreted reliably.",
            mitigation="Remove the deprecated header or emit one syntactically valid policy during migration.",
            score_factor=0.9,
        )
    directives, errors = parse_semicolon_directives(values[0])
    max_age_values = directives.get("max-age", [])
    max_age = parse_integer(max_age_values[0]) if len(max_age_values) == 1 else None
    if errors or max_age is None:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.LOW,
            current_value=current,
            explanation="Expect-CT must contain one non-negative max-age directive.",
            mitigation="Remove this deprecated header and use CT log monitoring instead.",
            score_factor=0.9,
            evidence=tuple(errors),
        )
    if max_age == 0:
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="Expect-CT explicitly disables its legacy policy with max-age=0.",
            mitigation="Remove the deprecated header; modern browser CT enforcement remains independent.",
            score_factor=0.95,
        )
    return make_assessment(
        header_name,
        state=AssessmentState.FOUND,
        risk=RiskLevel.INFORMATIONAL,
        current_value=current,
        explanation="A syntactically valid legacy Expect-CT policy is present, but modern browsers ignore it.",
        mitigation="Prefer Certificate Transparency log monitoring and certificate lifecycle controls.",
        score_factor=1.0,
        evidence=(f"max-age={max_age}",),
    )
