"""Focused checks for cross-origin, cache, and reporting response headers."""

from __future__ import annotations

from security_headers_scanner.checks.helpers import (
    HeaderBag,
    is_past_http_date,
    make_assessment,
    parse_json_object,
)
from security_headers_scanner.checks.models import (
    AnalysisContext,
    AssessmentState,
    HeaderAssessment,
    RiskLevel,
)


def _absent_or_value(headers: HeaderBag, name: str) -> tuple[str | None, tuple[str, ...]]:
    return headers.value(name), headers.values(name)


def check_cross_origin_resource_policy(
    headers: HeaderBag, context: AnalysisContext
) -> HeaderAssessment:
    """Evaluate CORP's resource embedding boundary."""
    del context
    current, values = _absent_or_value(headers, "cross-origin-resource-policy")
    allowed = {"same-origin", "same-site", "cross-origin"}
    value = values[0].casefold() if len(values) == 1 else ""
    if not values:
        return make_assessment(
            "cross-origin-resource-policy",
            state=AssessmentState.MISSING,
            risk=RiskLevel.MEDIUM,
            current_value=None,
            explanation="No CORP policy limits cross-origin resource use.",
            mitigation="Set Cross-Origin-Resource-Policy: same-origin unless cross-site use is required.",
            score_factor=0.0,
        )
    if value not in allowed:
        return make_assessment(
            "cross-origin-resource-policy",
            state=AssessmentState.INVALID,
            risk=RiskLevel.MEDIUM,
            current_value=current,
            explanation="CORP must be same-origin, same-site, or cross-origin.",
            mitigation="Use one valid CORP token and avoid cross-origin unless it is required.",
            score_factor=0.0,
        )
    state = (
        AssessmentState.RECOMMENDED
        if value == "same-origin"
        else AssessmentState.WEAK
        if value == "cross-origin"
        else AssessmentState.FOUND
    )
    risk = (
        RiskLevel.INFORMATIONAL
        if value == "same-origin"
        else RiskLevel.MEDIUM
        if value == "cross-origin"
        else RiskLevel.LOW
    )
    return make_assessment(
        "cross-origin-resource-policy",
        state=state,
        risk=risk,
        current_value=current,
        explanation=f"CORP is set to {value}.",
        mitigation="Keep the narrowest policy compatible with resource consumers.",
        score_factor={
            AssessmentState.RECOMMENDED: 1.0,
            AssessmentState.FOUND: 0.8,
            AssessmentState.WEAK: 0.3,
        }[state],
    )


def _check_isolation(
    headers: HeaderBag, name: str, recommended: str, valid: set[str]
) -> HeaderAssessment:
    current, values = _absent_or_value(headers, name)
    value = values[0].casefold() if len(values) == 1 else ""
    if not values:
        return make_assessment(
            name,
            state=AssessmentState.MISSING,
            risk=RiskLevel.MEDIUM,
            current_value=None,
            explanation=f"No {name} policy is present.",
            mitigation=f"Set {name}: {recommended} after validating application compatibility.",
            score_factor=0.0,
        )
    if value not in valid:
        return make_assessment(
            name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.MEDIUM,
            current_value=current,
            explanation=f"{name} has an unsupported or ambiguous value.",
            mitigation=f"Use one supported value; prefer {recommended} where appropriate.",
            score_factor=0.0,
        )
    if value == recommended:
        return make_assessment(
            name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation=f"{name} uses the recommended isolation policy.",
            mitigation="Retain the policy and test dependent cross-origin resources.",
            score_factor=1.0,
        )
    return make_assessment(
        name,
        state=AssessmentState.FOUND,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation=f"{name} is valid but less isolating than the recommendation.",
        mitigation=f"Prefer {recommended} if application requirements permit.",
        score_factor=0.7,
    )


def check_cross_origin_embedder_policy(
    headers: HeaderBag, context: AnalysisContext
) -> HeaderAssessment:
    del context
    return _check_isolation(
        headers,
        "cross-origin-embedder-policy",
        "require-corp",
        {"unsafe-none", "require-corp", "credentialless"},
    )


def check_cross_origin_opener_policy(
    headers: HeaderBag, context: AnalysisContext
) -> HeaderAssessment:
    del context
    return _check_isolation(
        headers,
        "cross-origin-opener-policy",
        "same-origin",
        {"unsafe-none", "same-origin", "same-origin-allow-popups"},
    )


def check_cache_control(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    current, values = _absent_or_value(headers, "cache-control")
    value = current.casefold() if current else ""
    if not values:
        return make_assessment(
            "cache-control",
            state=AssessmentState.MISSING,
            risk=RiskLevel.LOW,
            current_value=None,
            explanation="No Cache-Control policy is provided; sensitive content may be stored by intermediaries.",
            mitigation="Use no-store, private on authenticated or sensitive responses.",
            score_factor=0.0,
        )
    if "no-store" in value and "private" in value:
        return make_assessment(
            "cache-control",
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="Cache-Control prevents storage of sensitive responses.",
            mitigation="Apply this policy only where caching would expose sensitive data.",
            score_factor=1.0,
        )
    return make_assessment(
        "cache-control",
        state=AssessmentState.FOUND,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation="Cache-Control is present but does not explicitly prevent sensitive-response storage.",
        mitigation="For sensitive responses, add no-store and private.",
        score_factor=0.7,
    )


def check_pragma(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    current, values = _absent_or_value(headers, "pragma")
    if not values:
        return make_assessment(
            "pragma",
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=None,
            explanation="Pragma is absent; it is only a legacy HTTP/1.0 cache-control compatibility header.",
            mitigation="Use Cache-Control as the authoritative cache policy.",
            score_factor=1.0,
        )
    valid = all(value.casefold() == "no-cache" for value in values)
    return make_assessment(
        "pragma",
        state=AssessmentState.FOUND if valid else AssessmentState.WEAK,
        risk=RiskLevel.INFORMATIONAL if valid else RiskLevel.LOW,
        current_value=current,
        explanation="Pragma is legacy cache-control compatibility metadata.",
        mitigation="Use Cache-Control and omit non-standard Pragma directives.",
        score_factor=1.0 if valid else 0.6,
    )


def check_expires(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    current, values = _absent_or_value(headers, "expires")
    if not values:
        return make_assessment(
            "expires",
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=None,
            explanation="Expires is absent; Cache-Control supersedes it for modern clients.",
            mitigation="Use Cache-Control as the primary caching directive.",
            score_factor=1.0,
        )
    past = is_past_http_date(values[0]) if len(values) == 1 else None
    state = (
        AssessmentState.FOUND
        if past
        else AssessmentState.WEAK
        if past is False
        else AssessmentState.INVALID
    )
    return make_assessment(
        "expires",
        state=state,
        risk=RiskLevel.INFORMATIONAL if state is AssessmentState.FOUND else RiskLevel.LOW,
        current_value=current,
        explanation="Expires is a legacy cache expiry control.",
        mitigation="Use 0 or a past date only alongside Cache-Control where legacy support is needed.",
        score_factor=1.0
        if state is AssessmentState.FOUND
        else 0.5
        if state is AssessmentState.WEAK
        else 0.0,
    )


def check_x_xss_protection(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    current, values = _absent_or_value(headers, "x-xss-protection")
    if not values or values == ("0",):
        return make_assessment(
            "x-xss-protection",
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="Legacy XSS filtering is disabled or absent, avoiding known filter bugs.",
            mitigation="Use a strong CSP for XSS mitigation.",
            score_factor=1.0,
        )
    return make_assessment(
        "x-xss-protection",
        state=AssessmentState.WEAK,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation="X-XSS-Protection is deprecated and can create legacy browser risks when enabled.",
        mitigation="Set X-XSS-Protection: 0 or remove it; rely on CSP.",
        score_factor=0.4,
    )


def check_access_control_allow_origin(
    headers: HeaderBag, context: AnalysisContext
) -> HeaderAssessment:
    del context
    current, values = _absent_or_value(headers, "access-control-allow-origin")
    if not values:
        return make_assessment(
            "access-control-allow-origin",
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=None,
            explanation="No CORS allow-origin policy is exposed; this is safest unless cross-origin access is required.",
            mitigation="Only emit CORS headers for documented cross-origin integrations.",
            score_factor=1.0,
        )
    value = values[0].strip()
    if len(values) != 1 or not value:
        return make_assessment(
            "access-control-allow-origin",
            state=AssessmentState.INVALID,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="CORS allow-origin is empty or ambiguous.",
            mitigation="Emit one explicit trusted HTTPS origin when CORS is required.",
            score_factor=0.0,
        )
    if value == "*":
        return make_assessment(
            "access-control-allow-origin",
            state=AssessmentState.WEAK,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="Wildcard CORS permits any origin to read non-credentialed responses.",
            mitigation="Restrict CORS to explicit trusted origins.",
            score_factor=0.1,
        )
    return make_assessment(
        "access-control-allow-origin",
        state=AssessmentState.FOUND,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation="CORS is restricted to an explicit origin.",
        mitigation="Validate this origin is trusted and use Vary: Origin for dynamic policies.",
        score_factor=0.85,
    )


def check_feature_policy(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    current, values = _absent_or_value(headers, "feature-policy")
    return make_assessment(
        "feature-policy",
        state=AssessmentState.RECOMMENDED if not values else AssessmentState.WEAK,
        risk=RiskLevel.INFORMATIONAL if not values else RiskLevel.LOW,
        current_value=current,
        explanation="Feature-Policy is deprecated in favor of Permissions-Policy."
        if values
        else "No deprecated Feature-Policy header is present.",
        mitigation="Use Permissions-Policy for browser feature control.",
        score_factor=1.0 if not values else 0.5,
    )


def check_origin_agent_cluster(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    current, values = _absent_or_value(headers, "origin-agent-cluster")
    if values == ("?1",):
        return make_assessment(
            "origin-agent-cluster",
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="Origin-Agent-Cluster opts the origin into dedicated process isolation where supported.",
            mitigation="Retain ?1 for applications that do not require same-site process sharing.",
            score_factor=1.0,
        )
    return make_assessment(
        "origin-agent-cluster",
        state=AssessmentState.MISSING if not values else AssessmentState.INVALID,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation="No valid Origin-Agent-Cluster: ?1 opt-in is present.",
        mitigation="Set Origin-Agent-Cluster: ?1 after compatibility testing.",
        score_factor=0.0,
    )


def _check_json_reporting(headers: HeaderBag, name: str) -> HeaderAssessment:
    current, values = _absent_or_value(headers, name)
    if not values:
        return make_assessment(
            name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=None,
            explanation=f"{name} is optional browser telemetry metadata and is not present.",
            mitigation="Use only a trusted HTTPS reporting endpoint when operationally needed.",
            score_factor=1.0,
        )
    decoded, error = parse_json_object(values[0])
    if error or decoded is None:
        return make_assessment(
            name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.LOW,
            current_value=current,
            explanation=f"{name} must contain valid JSON object data.",
            mitigation="Correct the JSON structure or remove unused telemetry metadata.",
            score_factor=0.0,
        )
    return make_assessment(
        name,
        state=AssessmentState.FOUND,
        risk=RiskLevel.INFORMATIONAL,
        current_value=current,
        explanation=f"{name} contains syntactically valid JSON telemetry data.",
        mitigation="Keep endpoints HTTPS and minimize telemetry retention.",
        score_factor=1.0,
    )


def check_nel(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    return _check_json_reporting(headers, "nel")


def check_report_to(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    return _check_json_reporting(headers, "report-to")


def check_clear_site_data(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    del context
    current, values = _absent_or_value(headers, "clear-site-data")
    if not values:
        return make_assessment(
            "clear-site-data",
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=None,
            explanation="Clear-Site-Data is correctly absent from ordinary responses.",
            mitigation="Send it only on logout or account-reset responses where state clearing is intended.",
            score_factor=1.0,
        )
    value = current.casefold() if current else ""
    valid = any(
        token in value
        for token in ('"cache"', '"cookies"', '"storage"', '"executioncontexts"', '"*"')
    )
    return make_assessment(
        "clear-site-data",
        state=AssessmentState.FOUND if valid else AssessmentState.INVALID,
        risk=RiskLevel.INFORMATIONAL if valid else RiskLevel.LOW,
        current_value=current,
        explanation="Clear-Site-Data controls browser state removal."
        if valid
        else "Clear-Site-Data has no recognized data-type token.",
        mitigation="Use quoted data types only on intentional state-clearing responses.",
        score_factor=1.0 if valid else 0.0,
    )
