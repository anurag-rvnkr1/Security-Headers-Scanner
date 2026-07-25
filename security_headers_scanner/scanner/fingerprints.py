"""Conservative, explainable technology fingerprinting from response evidence."""

from __future__ import annotations

from bs4 import BeautifulSoup, Tag

HEADER_SIGNATURES: dict[str, tuple[str, ...]] = {
    "cloudflare": ("Cloudflare",),
    "server": ("nginx", "Apache", "Microsoft-IIS", "Caddy", "LiteSpeed"),
    "x-powered-by": ("PHP", "ASP.NET", "Express", "Next.js"),
    "via": ("varnish", "squid"),
}


def fingerprint_technologies(headers: dict[str, str], body: str) -> list[str]:
    """Return evidence-based technology names without making speculative guesses."""
    found: set[str] = set()
    normalized = {key.lower(): value for key, value in headers.items()}
    for header, signatures in HEADER_SIGNATURES.items():
        value = normalized.get(header, "")
        for signature in signatures:
            if signature.lower() in value.lower():
                found.add(signature)
    if body:
        soup = BeautifulSoup(body, "lxml")
        generator = soup.find(
            "meta", attrs={"name": lambda value: value and value.lower() == "generator"}
        )
        if isinstance(generator, Tag):
            content = generator.get("content")
            if content:
                found.add(f"generator:{content if isinstance(content, str) else content[0]}")
        html = body.lower()
        for token, name in (
            ("wp-content/", "WordPress"),
            ("__next", "Next.js"),
            ("/static/react", "React"),
        ):
            if token in html:
                found.add(name)
    return sorted(found, key=str.lower)
