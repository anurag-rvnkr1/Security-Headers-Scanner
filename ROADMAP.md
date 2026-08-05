# Roadmap

Security Headers Scanner prioritizes accurate, explainable findings over a
larger but less reliable rule set. Planned work is sequenced by user value and
maintainability; priorities may change when browser behavior, standards, or
responsible disclosures require it.

## v1.0 — Foundation

- Deterministic HTTP(S) scanning with safe defaults, redirects, retries,
  timeouts, proxy support, and TLS controls.
- Standards-backed analysis of modern and legacy HTTP response security
  headers.
- Weighted score, letter grade, risk rating, actionable recommendations, and
  Rich terminal output.
- JSON, CSV, Markdown, and standalone HTML exports.
- Typed configuration, tests, documentation, Docker, and GitHub automation.

## v1.1 — Assessment depth

- Domain-wide scan manifests with bounded concurrency and per-target isolation.
- Optional authenticated request profiles loaded from local secret references.
- Baseline comparison and machine-readable diff reports for CI pipelines.
- Expanded policy parsing and browser support metadata backed by versioned
  standards sources.

## v1.2 — Operational workflows

- SARIF export for code-scanning and security-dashboard ingestion.
- Configurable organization policy packs and score thresholds.
- Report signing and provenance metadata for automated assessments.
- Accessibility review of HTML reports and terminal color alternatives.

## Long-term principles

- Preserve a no-telemetry, local-first default.
- Keep scanning authorization explicit and protect private network boundaries.
- Prefer documented, standards-driven decisions over opaque heuristics.
- Maintain backward-compatible report schemas within each major version...

Feature proposals are welcome through GitHub issues. Security vulnerabilities
should follow [SECURITY.md](SECURITY.md), not the public issue tracker.
