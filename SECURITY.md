# Security Policy

## Supported versions

Security fixes are made on the most recent released minor version. The `main`
branch receives fixes before release when a supported patch is not yet
available.

| Version | Supported |
| --- | --- |
| Latest release | Yes |
| `main` | Yes, pre-release fixes |
| Earlier releases | No |

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/anurag-rvnkr1/Security-Headers-Scanner/security/advisories/new).
If private reporting is unavailable, contact the repository owner through the
GitHub profile and include `Security-Headers-Scanner security report` in the
subject.

Include, where possible:

- A clear description of the vulnerability and its impact.
- A minimal, reproducible proof of concept.
- Affected version, operating system, and installation method.
- Suggested remediation or a patch, if you have one.
- Whether and how you would like to be credited.

Do not open a public issue, publish a proof of concept, or include active
credentials, private endpoints, or customer data before a fix is available.

## Response targets

We aim to acknowledge reports within 72 hours, provide an initial assessment
within 7 days, and share status updates at least every 14 days while a report
is being investigated. Timelines can vary with severity and reproducibility.

When a report is accepted, maintainers will coordinate a fix, tests, release
notes, and a security advisory. Credit is offered unless you request anonymity.

## Scope

In scope are vulnerabilities in published source, release artifacts, Docker
images maintained by this repository, GitHub Actions workflows, and the
official package distribution. Typical examples include unsafe URL handling,
SSRF bypasses, request-header injection, insecure temporary-file use, leaked
secrets, dependency compromise paths, report injection, and unsafe defaults.

Findings in third-party targets scanned with this tool are not in scope for
this repository. Report those to the system owner through their published
security channel.

## Safe harbor

Good-faith research that follows this policy is authorized. Limit testing to
your own environments, the project's public test fixtures, or systems for
which you have explicit permission. Avoid service disruption, data access,
social engineering, and attempts to access other users' information.

We will not pursue legal action for research conducted in accordance with this
policy. This safe harbor does not override laws or third-party terms that may
apply to a target outside this repository.
