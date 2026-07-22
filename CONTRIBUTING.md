# Contributing to Security Headers Scanner

Thank you for investing time in Security Headers Scanner. Contributions are
welcomed from security practitioners, Python engineers, technical writers, and
people who can improve the experience for users assessing systems they are
authorized to test.

## Before you begin

Please read the [Code of Conduct](CODE_OF_CONDUCT.md) and
[Security Policy](SECURITY.md). Do not report vulnerabilities in public issues.

Use an issue to discuss substantial changes before investing significant effort.
Small, well-scoped fixes and documentation improvements can be submitted
directly as pull requests.

## Development setup

Security Headers Scanner supports Python 3.12 and later. Create an isolated
environment, install the development extras, and verify the checkout:

```bash
python -m venv .venv
source .venv/bin/activate             # Windows: .venv\\Scripts\\activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
security-headers-scanner --help
```

Run the local quality suite before opening a pull request:

```bash
ruff check .
ruff format --check .
mypy security_headers_scanner
pytest --cov=security_headers_scanner --cov-report=term-missing
```

The project uses `pre-commit` when it is available. Install hooks with
`pre-commit install` and run all hooks with `pre-commit run --all-files`.

## Ways to contribute

- Add a standards-backed header rule, validation improvement, or browser
  compatibility note.
- Improve scanner reliability, report accessibility, or test coverage.
- Correct documentation with links to primary standards or OWASP guidance.
- Report reproducible defects, including sanitized command output and the
  application version.

Changes that alter score weights, severity, or default network behavior need a
clear rationale and regression tests. Security advice should cite an
authoritative source where possible.

## Engineering expectations

Keep changes focused and observable:

- Preserve the clean separation between transport, analysis, scoring, CLI, and
  report rendering.
- Add type annotations and concise docstrings to public APIs.
- Do not suppress TLS verification, redirects, or safety controls by default.
- Never add telemetry, credentials, hidden network calls, `eval`, or shell
  execution.
- Treat response content, headers, URLs, and configuration as untrusted input.
- Test both expected and failure paths with deterministic fixtures or mocked
  transports.
- Maintain at least 90% coverage for the package and avoid reducing coverage
  in changed modules.

## Adding or changing a header check

Each check should remain independently testable and should describe the
security decision it makes. A complete check includes:

1. A normalized header name and a clear applicability rule.
2. Validation for absent, malformed, weak, and recommended values.
3. A severity and weighted score impact proportional to realistic risk.
4. An explanation, practical mitigation, OWASP or standards reference, and
   browser-support note.
5. Focused tests for each result state and relevant edge cases.

Avoid treating a header as universally required when browser support, protocol
context, or deployment architecture makes that misleading. Explain exceptions
in the check metadata or documentation.

## Pull requests

Keep pull requests small enough to review. Use conventional, imperative commit
subjects such as `feat(checks): validate Permissions-Policy directives`.

Before requesting review:

- Rebase or merge the current target branch as appropriate.
- Run the quality suite listed above.
- Update documentation, examples, and changelog entries when user-facing
  behavior changes.
- Include tests for fixes and new behavior.
- Confirm that no secrets, target URLs, customer data, or certificate material
  are included.

Maintainers may request changes to scope, API design, evidence for a security
claim, tests, or documentation. Review is collaborative; the goal is a
trustworthy tool rather than a fast merge.

## Documentation style

Write in direct, precise language. Use complete commands that a reader can
copy, describe potentially destructive or noisy behavior, and link to the
closest authoritative source rather than a search result. Examples must use
hosts that contributors are authorized to assess.

## Licensing

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
