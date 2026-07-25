"""Security-header analysis public API."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from security_headers_scanner.checks.additional import (
    check_access_control_allow_origin,
    check_cache_control,
    check_clear_site_data,
    check_cross_origin_embedder_policy,
    check_cross_origin_opener_policy,
    check_cross_origin_resource_policy,
    check_expires,
    check_feature_policy,
    check_nel,
    check_origin_agent_cluster,
    check_pragma,
    check_report_to,
    check_x_xss_protection,
)
from security_headers_scanner.checks.content import (
    check_content_security_policy,
    check_content_security_policy_report_only,
    check_permissions_policy,
    check_referrer_policy,
    check_x_content_type_options,
    check_x_frame_options,
)
from security_headers_scanner.checks.helpers import HeaderBag
from security_headers_scanner.checks.models import AnalysisContext, HeaderAssessment
from security_headers_scanner.checks.transport import (
    check_expect_ct,
    check_strict_transport_security,
)

Check = Callable[[HeaderBag, AnalysisContext], HeaderAssessment]
CHECKS: tuple[Check, ...] = (
    check_strict_transport_security,
    check_content_security_policy,
    check_content_security_policy_report_only,
    check_x_frame_options,
    check_x_content_type_options,
    check_referrer_policy,
    check_permissions_policy,
    check_cross_origin_resource_policy,
    check_cross_origin_embedder_policy,
    check_cross_origin_opener_policy,
    check_cache_control,
    check_pragma,
    check_expires,
    check_expect_ct,
    check_x_xss_protection,
    check_access_control_allow_origin,
    check_feature_policy,
    check_origin_agent_cluster,
    check_nel,
    check_report_to,
    check_clear_site_data,
)


def analyze_security_headers(
    headers: Mapping[str, Any] | Iterable[tuple[Any, Any]],
    is_https: bool = True,
    *,
    workers: int = 1,
) -> tuple[HeaderAssessment, ...]:
    """Assess all supported headers, preserving the stable reporting order."""
    context = AnalysisContext(is_https=is_https)
    bag = HeaderBag(headers)
    if workers == 1:
        return tuple(check(bag, context) for check in CHECKS)
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="header-check") as executor:
        return tuple(executor.map(lambda check: check(bag, context), CHECKS))


__all__ = ["HeaderAssessment", "analyze_security_headers"]
