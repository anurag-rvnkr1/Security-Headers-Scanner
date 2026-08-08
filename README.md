# 🛡️ Security-Headers-Scanner
<div align="center">

**Enterprise-grade HTTP Security Header Assessment Toolkit**.

*Analyze, validate, and report HTTP security headers using OWASP recommendations and modern browser security standards.*

![Python](https://img.shields.io/badge/Python-3.12%2B-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey.svg)
![Status](https://img.shields.io/badge/Status-Active-success.svg)
![Security](https://img.shields.io/badge/Security-OWASP-important.svg)
![CI](https://img.shields.io/badge/CI-GitHub%20Actions-blue.svg)

</div>

---

## 📖 Overview

**Security-Headers-Scanner** is a professional-grade command-line tool for assessing HTTP response security headers. It helps security engineers, penetration testers, DevSecOps teams, and developers quickly identify missing, misconfigured, or weak HTTP security headers that may expose web applications to common attacks.

The scanner evaluates a target against modern security best practices, explains findings, assigns risk levels, and generates actionable reports suitable for security assessments and compliance documentation.

---

## ✨ Features

* 🔍 Comprehensive HTTP Security Header Analysis
* 🛡️ OWASP Security Header Validation
* 📊 Weighted Security Score (0–100)
* 🎯 Risk Classification
* ⚡ Fast CLI Interface
* 🌐 HTTP & HTTPS Support
* 🔁 Redirect Handling
* ⏱ Configurable Timeouts
* 📄 HTML Report Generation
* 📋 JSON Export
* 📝 Markdown Reports
* 📊 CSV Exports
* 🎨 Rich Terminal Outputs
* 📈 Security Recommendations
* 🔒 TLS Certificate Validation
* 📦 Docker Support
* ✅ Automated Testing
* 🚀 GitHub Actions CI/CD

---

## 🔎 Security Headers Checked

The scanner evaluates the presence and quality of modern HTTP response headers, including:

* Strict-Transport-Security (HSTS)
* Content-Security-Policy (CSP)
* Content-Security-Policy-Report-Only
* X-Frame-Options
* X-Content-Type-Options
* Referrer-Policy
* Permissions-Policy
* Cross-Origin-Resource-Policy
* Cross-Origin-Embedder-Policy
* Cross-Origin-Opener-Policy
* Cache-Control
* Pragma
* Expires
* Access-Control-Allow-Origin
* Origin-Agent-Cluster
* NEL
* Report-To
* Clear-Site-Data
* X-XSS-Protection (Legacy)
* Feature-Policy (Legacy)

---

## 📊 Sample Output

```text
Target:
https://example.com

Security Score:
91 / 100

Grade:
A

Summary

✔ HSTS
✔ CSP
✔ X-Frame-Options
✔ Referrer-Policy
✔ Permissions-Policy

Missing

✖ Cross-Origin-Embedder-Policy

Risk

Low

Recommendation

Implement Cross-Origin-Embedder-Policy to strengthen browser isolation.
```

---

## 🚀 Installation

Clone the repository:

```bash
git clone https://github.com/anurag-rvnkr1/Security-Headers-Scanner.git
cd Security-Headers-Scanner
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it:

**Linux / macOS**

```bash
source .venv/bin/activate
```

**Windows**

```powershell
.venv\Scripts\activate
```

Install dependencies:

```bash
pip install -e .
```

---

## ⚡ Usage

Basic Scan

```bash
security-headers-scanner scan https://example.com
```

Generate JSON

```bash
security-headers-scanner scan https://example.com --json
```

Generate HTML Report

```bash
security-headers-scanner scan https://example.com --html
```

Generate Markdown Report

```bash
security-headers-scanner scan https://example.com --markdown
```

Generate CSV

```bash
security-headers-scanner scan https://example.com --csv
```

Specify Output Directory

```bash
security-headers-scanner scan https://example.com --output reports/
```

Verbose Mode

```bash
security-headers-scanner scan https://example.com --verbose
```

---

## 📁 Project Structure

```text
Security-Headers-Scanner/
│
├── scanner/
├── checks/
├── cli/
├── core/
├── config/
├── reports/
├── templates/
├── utils/
├── tests/
├── docs/
├── examples/
├── Dockerfile
├── pyproject.toml
├── README.md
└── LICENSE
```

---

## 📈 Security Scoring

The scanner calculates an overall security score based on:

* Header Presence
* Header Configuration
* Header Strength
* Browser Compatibility
* Security Impact
* Best Practice Compliance

Grades are reported from **A+** to **F** to help prioritize remediation efforts.

---

## 🎯 Intended Users

This project is suitable for:

* Security Engineers
* Application Security Engineers
* Penetration Testers
* DevSecOps Engineers
* SOC Analysts
* Web Developers
* Security Researchers
* Students learning web security

---

## 📚 References

* OWASP HTTP Security Headers Cheat Sheet
* OWASP Top 10
* Mozilla Web Security Guidelines
* MDN Web Docs
* RFC 6797 (HSTS)
* W3C Content Security Policy Specification

---

## 🧪 Testing

Run the test suite:

```bash
pytest
```

Run with coverage:

```bash
pytest --cov
```

Run linting:

```bash
ruff check .
```

Run type checking:

```bash
mypy .
```

---

## 🐳 Docker

Build the image:

```bash
docker build -t security-headers-scanner .
```

Run a scan:

```bash
docker run --rm security-headers-scanner scan https://example.com
```

---

## 🤝 Contributing

Contributions are welcome.

If you'd like to improve the project:

1. Fork the repository
2. Create a feature branch
3. Write or update tests
4. Run linting and test suites
5. Submit a pull request

Please review the project's **Contributing Guide** and **Code of Conduct** before contributing.

---

## 🔐 Security

If you discover a security issue, please report it responsibly following the project's **Security Policy**. Please avoid creating public issues for unpatched vulnerabilities.

---

## 🗺️ Roadmap

* HTTP/3 Support
* Browser Compatibility Insights
* CSP Policy Analyzer
* Multi-target Batch Scanning
* Technology Fingerprinting
* Security Header Diff Reports
* CI/CD Integration
* REST API
* Web Dashboard
* SARIF Export
* CVSS-based Risk Prioritization

---

## 📄 License

This project is licensed under the MIT License.

See the `LICENSE` file for details.

---

## ⭐ Support the Project

If you find this project useful:

* ⭐ Star the repository
* 🍴 Fork the project
* 🐛 Report issues
* 💡 Suggest new features
* 🤝 Contribute improvements if needed

---

<div align="center">

**Built for defenders. Designed for developers. Trusted by security professionals.**

</div>
