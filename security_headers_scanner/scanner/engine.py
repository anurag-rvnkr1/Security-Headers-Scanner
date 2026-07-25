"""Resilient HTTP request engine with safe redirects and normalized errors."""

from __future__ import annotations

import ipaddress
import logging
import time
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from security_headers_scanner.checks import analyze_security_headers
from security_headers_scanner.core.exceptions import ScannerError, TargetValidationError
from security_headers_scanner.core.scoring import calculate_score
from security_headers_scanner.core.url import resolve_public_addresses, validate_target_url
from security_headers_scanner.models.scan import AddressFamily, ScanError, ScanOptions, ScanResult
from security_headers_scanner.scanner.fingerprints import fingerprint_technologies

LOGGER = logging.getLogger(__name__)
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}


class SecurityHeadersScanner:
    """Scan an authorized HTTP(S) target and return a complete security assessment."""

    def scan(self, options: ScanOptions) -> ScanResult:
        """Execute a scan without leaking network exceptions to library consumers."""
        target_url = str(options.url)
        try:
            validate_target_url(target_url)
            return self._scan(options)
        except ScannerError as exc:
            return ScanResult(
                target_url=target_url, error=ScanError(kind="validation_error", message=str(exc))
            )
        except httpx.HTTPError as exc:
            return ScanResult(target_url=target_url, error=self._network_error(exc))
        except Exception:  # pragma: no cover - final safety boundary
            LOGGER.exception("Unexpected scanner failure")
            return ScanResult(
                target_url=target_url,
                error=ScanError(
                    kind="unexpected_error", message="an unexpected error interrupted the scan"
                ),
            )

    def scan_url(self, url: str, **overrides: Any) -> ScanResult:
        """Convenience wrapper for callers that do not need ``ScanOptions`` directly."""
        return self.scan(ScanOptions.model_validate({"url": url, **overrides}))

    def _scan(self, options: ScanOptions) -> ScanResult:
        request_headers = {"User-Agent": options.user_agent, **options.request_headers}
        local_address = self._local_address(options.address_family)
        transport = httpx.HTTPTransport(retries=0, local_address=local_address)

        redirect_chain: list[str] = []
        current_url = str(options.url)
        resolved: list[str] = []
        started = time.perf_counter()
        with httpx.Client(
            timeout=httpx.Timeout(options.timeout_seconds),
            verify=options.verify_tls,
            follow_redirects=False,
            max_redirects=options.max_redirects,
            headers=request_headers,
            transport=transport,
            trust_env=False,
            proxy=options.proxy,
        ) as client:
            for redirect_count in range(options.max_redirects + 1):
                hostname = urlsplit(current_url).hostname
                if hostname is None:
                    raise TargetValidationError("redirect target has no hostname")
                resolved.extend(
                    resolve_public_addresses(
                        hostname, options.address_family, options.allow_private_network
                    )
                )
                response = self._request_with_retries(client, current_url, options.retries)
                if (
                    not options.follow_redirects
                    or response.status_code not in REDIRECT_STATUS_CODES
                ):
                    return self._result_from_response(
                        current_url,
                        response,
                        started,
                        redirect_chain,
                        sorted(set(resolved)),
                        options.analysis_workers,
                    )
                location = response.headers.get("location")
                if not location:
                    return self._result_from_response(
                        current_url,
                        response,
                        started,
                        redirect_chain,
                        sorted(set(resolved)),
                        options.analysis_workers,
                    )
                redirect_chain.append(str(response.url))
                current_url = urljoin(str(response.url), location)
                validate_target_url(current_url)
                if redirect_count == options.max_redirects:
                    raise httpx.TooManyRedirects("redirect limit exceeded")
        raise httpx.TooManyRedirects("redirect limit exceeded")

    @staticmethod
    def _request_with_retries(client: httpx.Client, url: str, retries: int) -> httpx.Response:
        retryable_statuses = {408, 425, 429, 500, 502, 503, 504}
        last_error: httpx.HTTPError | None = None
        for attempt in range(retries + 1):
            try:
                response = client.get(url)
                if response.status_code not in retryable_statuses or attempt == retries:
                    return response
            except (
                httpx.ConnectError,
                httpx.ConnectTimeout,
                httpx.ReadTimeout,
                httpx.ProxyError,
            ) as exc:
                last_error = exc
                if attempt == retries:
                    raise
            time.sleep(0.2 * (2**attempt))
        if last_error is not None:
            raise last_error
        raise httpx.RequestError("request failed without a response")

    @staticmethod
    def _result_from_response(
        target_url: str,
        response: httpx.Response,
        started: float,
        redirect_chain: list[str],
        resolved: list[str],
        analysis_workers: int,
    ) -> ScanResult:
        headers = dict(response.headers)
        assessments = [
            finding.to_dict()
            for finding in analyze_security_headers(
                headers, response.url.scheme == "https", workers=analysis_workers
            )
        ]
        content_type = response.headers.get("content-type", "")
        body = response.text[:1_000_000] if "html" in content_type.lower() else ""
        return ScanResult(
            target_url=target_url,
            final_url=str(response.url),
            status_code=response.status_code,
            http_version=response.http_version,
            response_time_ms=round((time.perf_counter() - started) * 1000, 2),
            headers=headers,
            redirect_chain=redirect_chain,
            resolved_addresses=resolved,
            server_banner=headers.get("server"),
            powered_by=headers.get("x-powered-by"),
            technologies=fingerprint_technologies(headers, body),
            assessments=assessments,
            score=calculate_score(assessments),
        )

    @staticmethod
    def _local_address(family: AddressFamily) -> str | None:
        # Outbound httpx socket preference (not a listening bind).
        if family is AddressFamily.AUTO:
            return None
        if family is AddressFamily.IPV4:
            return str(ipaddress.IPv4Address(0))
        return str(ipaddress.IPv6Address(0))

    @staticmethod
    def _network_error(error: httpx.HTTPError) -> ScanError:
        mapping: list[tuple[type[httpx.HTTPError], tuple[str, str, bool]]] = [
            (httpx.ConnectTimeout, ("timeout", "connection timed out", True)),
            (httpx.ReadTimeout, ("timeout", "server response timed out", True)),
            (httpx.ProxyError, ("proxy_error", "proxy connection failed", True)),
            (httpx.TooManyRedirects, ("redirect_loop", "redirect limit exceeded", False)),
            (httpx.ConnectError, ("connection_error", "connection could not be established", True)),
            (httpx.UnsupportedProtocol, ("invalid_url", "unsupported URL protocol", False)),
        ]
        for error_type, values in mapping:
            if isinstance(error, error_type):
                return ScanError(kind=values[0], message=values[1], retryable=values[2])
        if isinstance(error, httpx.TransportError):
            return ScanError(
                kind="transport_error", message="network transport failure", retryable=True
            )
        return ScanError(kind="request_error", message="HTTP request failed", retryable=False)
