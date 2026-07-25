"""Small parsing and finding-construction helpers for header checks."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from email.utils import parsedate_to_datetime
from typing import Any, cast

from .models import AnalysisContext, AssessmentState, HeaderAssessment, RiskLevel
from .specs import get_spec


class HeaderBag:
    """Case-insensitive, multi-value view of response headers.

    ``requests``, ``httpx``, and test doubles expose response headers in subtly
    different shapes.  This adapter intentionally accepts mappings, iterable
    pairs, and objects exposing ``multi_items()`` without importing any client
    library.
    """

    def __init__(self, headers: Mapping[str, Any] | Iterable[tuple[Any, Any]]) -> None:
        self._headers: dict[str, list[str]] = {}
        for name, value in self._items(headers):
            if name is None:
                continue
            normalized_name = str(name).strip().casefold()
            if not normalized_name:
                continue
            self._headers.setdefault(normalized_name, []).extend(self._coerce_values(value))

    @staticmethod
    def _items(
        headers: Mapping[str, Any] | Iterable[tuple[Any, Any]],
    ) -> Iterable[tuple[Any, Any]]:
        multi_items = getattr(headers, "multi_items", None)
        if callable(multi_items):
            return cast(Iterable[tuple[Any, Any]], multi_items())
        items = getattr(headers, "items", None)
        if callable(items):
            return cast(Iterable[tuple[Any, Any]], items())
        if isinstance(headers, Mapping):
            return headers.items()
        return headers

    @staticmethod
    def _coerce_values(value: Any) -> list[str]:
        if value is None:
            return [""]
        if isinstance(value, str):
            return [value.strip()]
        if isinstance(value, bytes):
            return [value.decode("latin-1", errors="replace").strip()]
        if isinstance(value, Sequence):
            return [str(item).strip() for item in value]
        return [str(value).strip()]

    def contains(self, header_name: str) -> bool:
        """Return whether a header is present, including an empty field value."""

        return header_name.casefold() in self._headers

    def values(self, header_name: str) -> tuple[str, ...]:
        """Return all field values for a header in arrival order."""

        return tuple(self._headers.get(header_name.casefold(), ()))

    def value(self, header_name: str, *, separator: str = ", ") -> str | None:
        """Return all values joined for report display, or ``None`` if absent."""

        values = self.values(header_name)
        return separator.join(values) if values else None


def make_assessment(
    header_name: str,
    *,
    state: AssessmentState,
    risk: RiskLevel,
    current_value: str | None,
    explanation: str,
    mitigation: str,
    score_factor: float,
    evidence: Iterable[str] = (),
) -> HeaderAssessment:
    """Build a complete assessment from static metadata and dynamic evidence."""

    spec = get_spec(header_name)
    return HeaderAssessment(
        header=spec.name,
        state=state,
        risk_level=risk,
        current_value=current_value,
        recommended_value=spec.recommended_value,
        explanation=explanation,
        mitigation=mitigation,
        owasp_reference=spec.owasp_reference,
        browser_compatibility=spec.browser_compatibility,
        weight=spec.weight,
        score_factor=score_factor,
        evidence=tuple(evidence),
    )


def split_quoted(value: str, delimiter: str) -> tuple[list[str], bool]:
    """Split text outside quoted strings and report unmatched quote characters."""

    parts: list[str] = []
    current: list[str] = []
    in_quote = False
    escaped = False
    for character in value:
        if escaped:
            current.append(character)
            escaped = False
            continue
        if in_quote and character == "\\":
            current.append(character)
            escaped = True
            continue
        if character == '"':
            current.append(character)
            in_quote = not in_quote
            continue
        if character == delimiter and not in_quote:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(character)
    parts.append("".join(current).strip())
    return parts, in_quote


def parse_semicolon_directives(value: str) -> tuple[dict[str, list[str]], list[str]]:
    """Parse a semicolon-delimited directive header conservatively.

    The helper does not claim to fully parse every ABNF grammar.  It reliably
    detects the forms that matter for safe validation: empty directives,
    duplicate names, malformed names, and optional values.
    """

    directives: dict[str, list[str]] = {}
    errors: list[str] = []
    parts, unmatched_quote = split_quoted(value, ";")
    if unmatched_quote:
        errors.append("unmatched quote")
    for part in parts:
        if not part:
            errors.append("empty directive")
            continue
        name, separator, directive_value = part.partition("=")
        # CSP directives use whitespace rather than an equals sign.
        if not separator:
            pieces = part.split(None, 1)
            name = pieces[0]
            directive_value = pieces[1] if len(pieces) > 1 else ""
        normalized_name = name.strip().casefold()
        if not normalized_name or not re.fullmatch(r"[a-z0-9!#$%&'*+.^_`|~-]+", normalized_name):
            errors.append(f"invalid directive name: {name!r}")
            continue
        if normalized_name in directives:
            errors.append(f"duplicate directive: {normalized_name}")
        directives.setdefault(normalized_name, []).append(directive_value.strip())
    return directives, errors


def parse_integer(value: str) -> int | None:
    """Return a non-negative decimal integer, accepting optional HTTP quotes."""

    candidate = value.strip().strip('"')
    if not re.fullmatch(r"\d+", candidate):
        return None
    try:
        return int(candidate)
    except ValueError:
        return None


def parse_json_object(value: str) -> tuple[dict[str, Any] | None, str | None]:
    """Safely decode a JSON object header without surfacing parser exceptions."""

    try:
        decoded = json.loads(value)
    except (TypeError, json.JSONDecodeError) as exc:
        return None, str(exc)
    if not isinstance(decoded, dict):
        return None, "expected a JSON object"
    return decoded, None


def parse_json_value(value: str) -> tuple[Any | None, str | None]:
    """Safely decode arbitrary JSON used by structured reporting headers."""

    try:
        return json.loads(value), None
    except (TypeError, json.JSONDecodeError) as exc:
        return None, str(exc)


def is_https_url(value: object) -> bool:
    """Return whether a string is an HTTPS URL without accepting lookalikes."""

    return isinstance(value, str) and bool(re.fullmatch(r"https://[^\s/]+(?:/[^\s]*)?", value))


def is_past_http_date(value: str) -> bool | None:
    """Return whether an HTTP date is in the past, or ``None`` when malformed."""

    if value.strip() in {"0", "-1"}:
        return True
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    from datetime import UTC, datetime

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed <= datetime.now(UTC)


def header_is_empty(headers: HeaderBag, header_name: str) -> bool:
    """Return whether a present header has no meaningful field value."""

    return headers.contains(header_name) and not any(headers.values(header_name))


def context_is_https(context: AnalysisContext) -> bool:
    """Small semantic helper used to make HTTPS-only checks self-documenting."""

    return context.is_https
