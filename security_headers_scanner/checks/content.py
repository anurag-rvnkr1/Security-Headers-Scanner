"""Content, framing, privacy, and browser-capability header checks."""

from __future__ import annotations

import re
from collections.abc import Callable

from .helpers import HeaderBag, make_assessment, split_quoted
from .models import AnalysisContext, AssessmentState, HeaderAssessment, RiskLevel

_CSP_DIRECTIVE_NAME = re.compile(r"^[a-z][a-z0-9-]*$", re.IGNORECASE)
_PERMISSIONS_DIRECTIVE = re.compile(
    r"^\s*([a-z][a-z0-9-]*)\s*=\s*(\*|\([^)]*\))\s*$", re.IGNORECASE
)
_REFERRER_POLICIES = frozenset(
    {
        "no-referrer",
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }
)


def _csp_policies(values: tuple[str, ...]) -> tuple[list[dict[str, list[str]]], list[str]]:
    """Parse CSP field values enough to identify policy-level safety mistakes."""

    policies: list[dict[str, list[str]]] = []
    errors: list[str] = []
    for policy_index, raw_policy in enumerate(values, start=1):
        if not raw_policy.strip():
            errors.append(f"policy {policy_index} is empty")
            continue
        parts, unmatched_quote = split_quoted(raw_policy, ";")
        if unmatched_quote:
            errors.append(f"policy {policy_index} has an unmatched quote")
            continue
        policy: dict[str, list[str]] = {}
        for raw_directive in parts:
            # A trailing semicolon is legal and must not turn a healthy policy invalid.
            if not raw_directive:
                continue
            tokens = raw_directive.split()
            if not tokens or not _CSP_DIRECTIVE_NAME.fullmatch(tokens[0]):
                errors.append(f"policy {policy_index} has an invalid directive name")
                continue
            name = tokens[0].casefold()
            if name in policy:
                errors.append(f"policy {policy_index} repeats {name}")
                continue
            policy[name] = [token.casefold() for token in tokens[1:]]
        if not policy:
            errors.append(f"policy {policy_index} contains no directives")
        else:
            policies.append(policy)
    return policies, errors


def _csp_sources(policy: dict[str, list[str]], directive: str) -> list[str] | None:
    """Return a directive's source list, including its default-src fallback."""

    return policy.get(directive) or policy.get("default-src")


def _all_policies_lack(policies: list[dict[str, list[str]]], directive: str) -> bool:
    return all(directive not in policy for policy in policies)


def _policy_has_unsafe_source(
    policies: list[dict[str, list[str]]], predicate: Callable[[str], bool]
) -> bool:
    """Detect a dangerous script/default source in any delivered policy.

    Multiple CSP policies intersect in browsers, so a second restrictive policy
    can mitigate a permissive first one.  We still report the dangerous source:
    it is materially easier to audit an explicit restrictive policy and avoids
    presenting a false sense of safety when policies later drift.
    """

    for policy in policies:
        for directive in ("script-src", "default-src"):
            sources = policy.get(directive, ())
            if any(predicate(source) for source in sources):
                return True
    return False


def check_content_security_policy(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    """Evaluate enforced CSP syntax and high-value defensive directives."""

    del context
    header_name = "content-security-policy"
    values = headers.values(header_name)
    current = headers.value(header_name, separator=" | ")
    if not values:
        return make_assessment(
            header_name,
            state=AssessmentState.MISSING,
            risk=RiskLevel.HIGH,
            current_value=None,
            explanation="No enforced Content-Security-Policy is present, leaving browser content loading unrestricted.",
            mitigation=(
                "Deploy an enforced CSP in report-only mode first, then use a restrictive "
                "default-src with explicit per-resource allowlists."
            ),
            score_factor=0.0,
        )

    policies, errors = _csp_policies(values)
    if errors or not policies:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="The CSP cannot be parsed reliably: " + "; ".join(errors) + ".",
            mitigation="Emit syntactically valid CSP directives once per policy and test with browser reporting.",
            score_factor=0.0,
            evidence=errors,
        )

    weaknesses: list[str] = []
    if _all_policies_lack(policies, "default-src"):
        weaknesses.append("no default-src baseline")
    if _all_policies_lack(policies, "object-src"):
        weaknesses.append("no object-src restriction")
    if _all_policies_lack(policies, "base-uri"):
        weaknesses.append("no base-uri restriction")
    if _all_policies_lack(policies, "frame-ancestors"):
        weaknesses.append("no frame-ancestors protection")
    if _policy_has_unsafe_source(policies, lambda source: source == "'unsafe-inline'"):
        weaknesses.append("'unsafe-inline' permits inline script/style execution")
    if _policy_has_unsafe_source(policies, lambda source: source == "'unsafe-eval'"):
        weaknesses.append("'unsafe-eval' permits string-to-code evaluation")
    if _policy_has_unsafe_source(policies, lambda source: source == "*"):
        weaknesses.append("wildcard source allows arbitrary origins")
    if _policy_has_unsafe_source(policies, lambda source: source == "http:"):
        weaknesses.append("http: source permits insecure active content")
    if _policy_has_unsafe_source(policies, lambda source: source == "data:"):
        weaknesses.append("data: source expands active-content attack surface")

    if weaknesses:
        high_impact = any(
            marker in " ".join(weaknesses)
            for marker in ("no default-src", "unsafe-inline", "unsafe-eval", "wildcard", "http:")
        )
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.HIGH if high_impact else RiskLevel.MEDIUM,
            current_value=current,
            explanation="CSP is present but has material gaps: " + "; ".join(weaknesses) + ".",
            mitigation=(
                "Adopt a nonce- or hash-based CSP, set default-src 'self', object-src 'none', "
                "base-uri 'self', and frame-ancestors 'none' (or a documented allowlist)."
            ),
            score_factor=0.35 if high_impact else 0.55,
            evidence=weaknesses,
        )

    # A CSP with the core directives but a non-'none' frame-ancestors policy can
    # still be valid for applications that deliberately support framing.
    strict_object = any(policy.get("object-src") == ["'none'"] for policy in policies)
    strict_base = any(policy.get("base-uri") in (["'self'"], ["'none'"]) for policy in policies)
    strict_frame = any(
        policy.get("frame-ancestors") in (["'none'"], ["'self'"]) for policy in policies
    )
    if strict_object and strict_base and strict_frame:
        return make_assessment(
            header_name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="An enforced CSP supplies a restrictive baseline and key anti-injection directives.",
            mitigation="Keep CSP violations monitored and review every source allowlist as dependencies change.",
            score_factor=1.0,
        )
    return make_assessment(
        header_name,
        state=AssessmentState.FOUND,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation="An enforced CSP is present and has no immediately dangerous source expressions.",
        mitigation="Tighten object-src, base-uri, and frame-ancestors where the application permits it.",
        score_factor=0.85,
    )


def check_content_security_policy_report_only(
    headers: HeaderBag, context: AnalysisContext
) -> HeaderAssessment:
    """Evaluate CSP report-only policy quality without confusing it with enforcement."""

    del context
    header_name = "content-security-policy-report-only"
    values = headers.values(header_name)
    current = headers.value(header_name, separator=" | ")
    if not values:
        return make_assessment(
            header_name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=None,
            explanation=(
                "No CSP report-only policy is present. This is normal after an enforced CSP has "
                "been rolled out; report-only policies are a safe migration and monitoring aid."
            ),
            mitigation="Use CSP report-only temporarily when designing policy changes and collect violation reports.",
            score_factor=1.0,
        )
    policies, errors = _csp_policies(values)
    if errors or not policies:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.LOW,
            current_value=current,
            explanation="The CSP report-only policy is malformed: " + "; ".join(errors) + ".",
            mitigation="Correct the policy syntax or remove the obsolete rollout policy.",
            score_factor=0.9,
            evidence=errors,
        )
    has_reporting = any("report-to" in policy or "report-uri" in policy for policy in policies)
    if not has_reporting:
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.LOW,
            current_value=current,
            explanation=(
                "A report-only CSP is present but has no report-to or report-uri directive, "
                "so it provides little operational feedback. It never enforces policy."
            ),
            mitigation="Add a trusted reporting endpoint or remove the policy after enforcing CSP.",
            score_factor=0.95,
        )
    return make_assessment(
        header_name,
        state=AssessmentState.FOUND,
        risk=RiskLevel.INFORMATIONAL,
        current_value=current,
        explanation="A syntactically valid CSP report-only policy has a reporting directive; it is monitoring-only.",
        mitigation="Ensure a separate Content-Security-Policy header enforces the desired directives.",
        score_factor=1.0,
    )


def check_x_frame_options(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    """Assess clickjacking protection supplied by X-Frame-Options."""

    del context
    header_name = "x-frame-options"
    values = headers.values(header_name)
    current = headers.value(header_name)
    if not values:
        return make_assessment(
            header_name,
            state=AssessmentState.MISSING,
            risk=RiskLevel.HIGH,
            current_value=None,
            explanation="No X-Frame-Options header is present to constrain legacy browser framing.",
            mitigation="Set X-Frame-Options: DENY, or SAMEORIGIN when same-site framing is required; also set CSP frame-ancestors.",
            score_factor=0.0,
        )
    normalized = [value.strip().casefold() for value in values]
    if len(set(normalized)) != 1 or not normalized[0]:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.HIGH,
            current_value=current,
            explanation="Conflicting, duplicate, or empty X-Frame-Options values produce inconsistent browser behavior.",
            mitigation="Emit exactly one X-Frame-Options value: DENY or SAMEORIGIN.",
            score_factor=0.0,
        )
    value = normalized[0]
    if value == "deny":
        return make_assessment(
            header_name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="X-Frame-Options: DENY blocks all framing in supporting browsers.",
            mitigation="Retain DENY and mirror the restriction with CSP frame-ancestors 'none'.",
            score_factor=1.0,
        )
    if value == "sameorigin":
        return make_assessment(
            header_name,
            state=AssessmentState.FOUND,
            risk=RiskLevel.LOW,
            current_value=current,
            explanation="X-Frame-Options: SAMEORIGIN allows framing only by the same origin.",
            mitigation="Use DENY if no same-origin frame is needed, and set CSP frame-ancestors as the primary modern control.",
            score_factor=0.9,
        )
    if value.startswith("allow-from"):
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.MEDIUM,
            current_value=current,
            explanation="ALLOW-FROM is obsolete and unsupported by major modern browsers.",
            mitigation="Replace ALLOW-FROM with CSP frame-ancestors and use DENY/SAMEORIGIN for legacy coverage.",
            score_factor=0.3,
        )
    return make_assessment(
        header_name,
        state=AssessmentState.INVALID,
        risk=RiskLevel.HIGH,
        current_value=current,
        explanation="X-Frame-Options accepts only DENY or SAMEORIGIN in modern browsers.",
        mitigation="Set exactly X-Frame-Options: DENY or SAMEORIGIN.",
        score_factor=0.0,
    )


def check_x_content_type_options(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    """Ensure browsers do not MIME-sniff executable or style content."""

    del context
    header_name = "x-content-type-options"
    values = headers.values(header_name)
    current = headers.value(header_name)
    if not values:
        return make_assessment(
            header_name,
            state=AssessmentState.MISSING,
            risk=RiskLevel.MEDIUM,
            current_value=None,
            explanation="No X-Content-Type-Options header is present, permitting MIME sniffing in supporting browsers.",
            mitigation="Set X-Content-Type-Options: nosniff on all responses, especially scripts and stylesheets.",
            score_factor=0.0,
        )
    normalized = [value.strip().casefold() for value in values]
    if len(normalized) == 1 and normalized[0] == "nosniff":
        return make_assessment(
            header_name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="X-Content-Type-Options: nosniff is correctly configured.",
            mitigation="Retain nosniff and send accurate Content-Type values for all resources.",
            score_factor=1.0,
        )
    return make_assessment(
        header_name,
        state=AssessmentState.INVALID,
        risk=RiskLevel.MEDIUM,
        current_value=current,
        explanation="X-Content-Type-Options only supports the nosniff token; duplicate values are ambiguous.",
        mitigation="Emit exactly one X-Content-Type-Options: nosniff header.",
        score_factor=0.0,
    )


def check_referrer_policy(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    """Assess referrer leakage controls, honoring the final recognized policy."""

    del context
    header_name = "referrer-policy"
    values = headers.values(header_name)
    current = headers.value(header_name)
    if not values:
        return make_assessment(
            header_name,
            state=AssessmentState.MISSING,
            risk=RiskLevel.MEDIUM,
            current_value=None,
            explanation="No explicit Referrer-Policy is present; browser defaults may change and leak more URL data than intended.",
            mitigation="Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer for stronger privacy.",
            score_factor=0.0,
        )
    tokens: list[str] = []
    for value in values:
        parts, unmatched = split_quoted(value, ",")
        if unmatched:
            return make_assessment(
                header_name,
                state=AssessmentState.INVALID,
                risk=RiskLevel.MEDIUM,
                current_value=current,
                explanation="Referrer-Policy contains an unmatched quote.",
                mitigation="Use one or more unquoted, comma-separated registered policy tokens.",
                score_factor=0.0,
            )
        tokens.extend(part.casefold() for part in parts if part)
    recognized = [token for token in tokens if token in _REFERRER_POLICIES]
    if not recognized:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.MEDIUM,
            current_value=current,
            explanation="Referrer-Policy does not contain a recognized policy token.",
            mitigation="Use strict-origin-when-cross-origin, no-referrer, or another standards-defined token.",
            score_factor=0.0,
        )
    effective = recognized[-1]
    if effective in {"no-referrer", "strict-origin-when-cross-origin"}:
        return make_assessment(
            header_name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation=f"The effective Referrer-Policy ({effective}) limits cross-origin URL disclosure.",
            mitigation="Retain the explicit policy and avoid putting secrets in URLs.",
            score_factor=1.0,
            evidence=(f"effective={effective}",),
        )
    if effective in {"unsafe-url", "no-referrer-when-downgrade"}:
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.MEDIUM,
            current_value=current,
            explanation=f"The effective Referrer-Policy ({effective}) can disclose full paths to cross-origin destinations.",
            mitigation="Use strict-origin-when-cross-origin or no-referrer.",
            score_factor=0.35,
            evidence=(f"effective={effective}",),
        )
    return make_assessment(
        header_name,
        state=AssessmentState.FOUND,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation=f"The effective Referrer-Policy ({effective}) is valid but less restrictive than the modern default recommendation.",
        mitigation="Prefer strict-origin-when-cross-origin unless application behavior requires this policy.",
        score_factor=0.8,
        evidence=(f"effective={effective}",),
    )


def _split_permissions_directives(value: str) -> tuple[list[str], bool]:
    """Split Permissions-Policy directives on commas outside quotes/parentheses."""

    parts: list[str] = []
    current: list[str] = []
    in_quote = False
    depth = 0
    for character in value:
        if character == '"':
            in_quote = not in_quote
        elif not in_quote and character == "(":
            depth += 1
        elif not in_quote and character == ")":
            depth -= 1
        if character == "," and not in_quote and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(character)
    parts.append("".join(current).strip())
    return parts, in_quote or depth != 0


def _permissions_directives(values: tuple[str, ...]) -> tuple[dict[str, str], list[str]]:
    directives: dict[str, str] = {}
    errors: list[str] = []
    for value in values:
        parts, malformed_structure = _split_permissions_directives(value)
        if malformed_structure:
            errors.append("unbalanced quotes or parentheses")
        for part in parts:
            if not part:
                errors.append("empty directive")
                continue
            match = _PERMISSIONS_DIRECTIVE.fullmatch(part)
            if not match:
                errors.append(f"invalid directive: {part!r}")
                continue
            feature = match.group(1).casefold()
            allowlist = match.group(2).strip()
            if feature in directives:
                errors.append(f"duplicate directive: {feature}")
            directives[feature] = allowlist
    return directives, errors


def check_permissions_policy(headers: HeaderBag, context: AnalysisContext) -> HeaderAssessment:
    """Assess modern browser feature permissions and overly broad allowlists."""

    del context
    header_name = "permissions-policy"
    values = headers.values(header_name)
    current = headers.value(header_name)
    if not values:
        return make_assessment(
            header_name,
            state=AssessmentState.MISSING,
            risk=RiskLevel.MEDIUM,
            current_value=None,
            explanation="No explicit Permissions-Policy restricts powerful browser features.",
            mitigation="Explicitly disable unneeded features, at minimum geolocation=(), camera=(), microphone=().",
            score_factor=0.0,
        )
    directives, errors = _permissions_directives(values)
    if errors or not directives:
        return make_assessment(
            header_name,
            state=AssessmentState.INVALID,
            risk=RiskLevel.MEDIUM,
            current_value=current,
            explanation="Permissions-Policy syntax is invalid: " + "; ".join(errors) + ".",
            mitigation="Use structured directives such as geolocation=(), camera=(), microphone=().",
            score_factor=0.0,
            evidence=errors,
        )
    wildcard_features = [name for name, allowlist in directives.items() if allowlist == "*"]
    if wildcard_features:
        return make_assessment(
            header_name,
            state=AssessmentState.WEAK,
            risk=RiskLevel.MEDIUM,
            current_value=current,
            explanation="Permissions-Policy grants every origin access to: "
            + ", ".join(wildcard_features)
            + ".",
            mitigation="Replace wildcard allowlists with () or a minimal, documented origin allowlist.",
            score_factor=0.35,
            evidence=tuple(f"{feature}=*" for feature in wildcard_features),
        )
    protected = {"geolocation", "camera", "microphone"}
    denied = {name for name in protected if directives.get(name) == "()"}
    if denied == protected:
        return make_assessment(
            header_name,
            state=AssessmentState.RECOMMENDED,
            risk=RiskLevel.INFORMATIONAL,
            current_value=current,
            explanation="Permissions-Policy explicitly disables the most commonly unnecessary powerful features.",
            mitigation="Keep feature allowlists least-privileged and review any delegated iframe permissions.",
            score_factor=1.0,
        )
    missing = sorted(protected - denied)
    return make_assessment(
        header_name,
        state=AssessmentState.FOUND,
        risk=RiskLevel.LOW,
        current_value=current,
        explanation="Permissions-Policy is syntactically valid but does not explicitly deny: "
        + ", ".join(missing)
        + ".",
        mitigation="Disable browser features that the application does not need with an empty allowlist ().",
        score_factor=0.8,
    )
