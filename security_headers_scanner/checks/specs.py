"""Static header metadata used by the security-header checks.

Metadata stays separate from validation logic so report renderers can rely on
the same canonical names, recommendations, OWASP links, and weights.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


OWASP_SECURE_HEADERS: Final = "https://owasp.org/www-project-secure-headers/"
OWASP_CSP: Final = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Content_Security_Policy_Cheat_Sheet.html"
)
OWASP_CORS: Final = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Cross-Origin_Resource_Sharing_Cheat_Sheet.html"
)
OWASP_SESSION_MANAGEMENT: Final = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Session_Management_Cheat_Sheet.html"
)


@dataclass(frozen=True, slots=True)
class HeaderSpec:
    """Stable metadata for one supported response header."""

    name: str
    weight: int
    recommended_value: str
    browser_compatibility: str
    owasp_reference: str = OWASP_SECURE_HEADERS


HEADER_SPECS: Final[dict[str, HeaderSpec]] = {
    "strict-transport-security": HeaderSpec(
        "Strict-Transport-Security",
        10,
        "max-age=31536000; includeSubDomains; preload",
        "All modern browsers over HTTPS",
    ),
    "content-security-policy": HeaderSpec(
        "Content-Security-Policy",
        14,
        "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        "All modern browsers; CSP Level 3 support varies by directive",
        OWASP_CSP,
    ),
    "content-security-policy-report-only": HeaderSpec(
        "Content-Security-Policy-Report-Only",
        1,
        "default-src 'self'; report-to csp-endpoint",
        "All modern browsers; does not enforce policy",
        OWASP_CSP,
    ),
    "x-frame-options": HeaderSpec(
        "X-Frame-Options",
        7,
        "DENY (or SAMEORIGIN when framing is required)",
        "All modern browsers; CSP frame-ancestors is the modern control",
    ),
    "x-content-type-options": HeaderSpec(
        "X-Content-Type-Options",
        7,
        "nosniff",
        "All modern browsers",
    ),
    "referrer-policy": HeaderSpec(
        "Referrer-Policy",
        6,
        "strict-origin-when-cross-origin (or no-referrer for stronger privacy)",
        "All modern browsers",
    ),
    "permissions-policy": HeaderSpec(
        "Permissions-Policy",
        6,
        "geolocation=(), camera=(), microphone=()",
        "Chromium, Firefox, and Safari support varies by feature",
    ),
    "cross-origin-resource-policy": HeaderSpec(
        "Cross-Origin-Resource-Policy",
        5,
        "same-origin (or same-site where appropriate)",
        "Chromium and Firefox; Safari support varies",
    ),
    "cross-origin-embedder-policy": HeaderSpec(
        "Cross-Origin-Embedder-Policy",
        4,
        "require-corp",
        "Chromium, Firefox, and Safari 15.2+",
    ),
    "cross-origin-opener-policy": HeaderSpec(
        "Cross-Origin-Opener-Policy",
        5,
        "same-origin",
        "Chromium, Firefox, and Safari 15.2+",
    ),
    "cache-control": HeaderSpec(
        "Cache-Control",
        4,
        "no-store, private for authenticated or sensitive responses",
        "All modern browsers and HTTP clients",
        OWASP_SESSION_MANAGEMENT,
    ),
    "pragma": HeaderSpec(
        "Pragma",
        1,
        "no-cache only for HTTP/1.0 compatibility; prefer Cache-Control",
        "Legacy HTTP/1.0 clients; broadly recognized",
        OWASP_SESSION_MANAGEMENT,
    ),
    "expires": HeaderSpec(
        "Expires",
        1,
        "0 or a past date only as a legacy companion to Cache-Control",
        "All browsers; superseded by Cache-Control",
        OWASP_SESSION_MANAGEMENT,
    ),
    "expect-ct": HeaderSpec(
        "Expect-CT",
        1,
        "Do not rely on this deprecated header; use Certificate Transparency monitoring",
        "Deprecated/ignored by current Chromium; not broadly supported",
    ),
    "x-xss-protection": HeaderSpec(
        "X-XSS-Protection",
        2,
        "0 (or omit it; use CSP instead)",
        "Deprecated; ignored by modern Chromium and Firefox, legacy support varies",
        OWASP_CSP,
    ),
    "access-control-allow-origin": HeaderSpec(
        "Access-Control-Allow-Origin",
        7,
        "Omit unless CORS is required; otherwise allow a specific trusted HTTPS origin",
        "All modern browsers",
        OWASP_CORS,
    ),
    "feature-policy": HeaderSpec(
        "Feature-Policy",
        1,
        "Omit and use Permissions-Policy instead",
        "Deprecated; replaced by Permissions-Policy",
    ),
    "origin-agent-cluster": HeaderSpec(
        "Origin-Agent-Cluster",
        3,
        "?1",
        "Chromium and Firefox; Safari support varies",
    ),
    "nel": HeaderSpec(
        "NEL",
        1,
        '{"report_to":"network-errors","max_age":86400}',
        "Chromium-family browsers; not broadly supported",
    ),
    "report-to": HeaderSpec(
        "Report-To",
        1,
        '[{"group":"default","max_age":86400,"endpoints":[{"url":"https://reports.example"}]}]',
        "Deprecated in favor of Reporting-Endpoints; Chromium-family legacy support",
    ),
    "clear-site-data": HeaderSpec(
        "Clear-Site-Data",
        2,
        '"cache", "cookies", "storage" on logout/reset responses only',
        "Chromium and Firefox; Safari support varies",
    ),
}


def get_spec(header_name: str) -> HeaderSpec:
    """Look up a spec by case-insensitive response-header name."""

    try:
        return HEADER_SPECS[header_name.casefold()]
    except KeyError as exc:
        msg = f"Unsupported security header: {header_name!r}"
        raise KeyError(msg) from exc
