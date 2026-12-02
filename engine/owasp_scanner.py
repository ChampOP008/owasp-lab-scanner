#!/usr/bin/env python3
"""AppShield OWASP Top 10 Lab Auditor CLI.

Performs defensive security-header and DOM-XSS sink inspection against pasted
or locally fetched HTTP responses in sandboxed lab environments.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List
from urllib.error import URLError
from urllib.request import Request, urlopen

SAMPLE_HEADERS = """HTTP/1.1 200 OK
Server: Apache/2.4.49 (Ubuntu)
X-Powered-By: Express
Access-Control-Allow-Origin: *
Set-Cookie: session_id=abc123; Path=/
Content-Type: text/html; charset=UTF-8"""

SAMPLE_HTML = """<script src="http://cdn.legacy-lab.local/app.js"></script>
<a href="https://external.example.com" target="_blank">Partner Link</a>
<script>
  const userInput = location.hash.slice(1);
  document.getElementById('out').innerHTML = userInput;
</script>"""


@dataclass(frozen=True)
class OwaspFinding:
    severity: str
    owasp: str
    title: str
    remediation: str


def scan_lab_app(headers_text: str, html_text: str) -> List[OwaspFinding]:
    """Evaluate HTTP response headers and HTML body against OWASP Top 10 checks."""
    lower_headers = headers_text.lower()
    findings: List[OwaspFinding] = []

    if "content-security-policy" not in lower_headers:
        findings.append(
            OwaspFinding(
                severity="high",
                owasp="A05: Security Misconfiguration",
                title="Missing Content-Security-Policy (CSP)",
                remediation="Add: Content-Security-Policy: default-src 'self'; object-src 'none';",
            )
        )
    if "strict-transport-security" not in lower_headers:
        findings.append(
            OwaspFinding(
                severity="medium",
                owasp="A02: Cryptographic Failures",
                title="Missing Strict-Transport-Security (HSTS)",
                remediation="Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
            )
        )
    if "x-frame-options" not in lower_headers:
        findings.append(
            OwaspFinding(
                severity="medium",
                owasp="A05: Clickjacking Risk",
                title="Missing X-Frame-Options Header",
                remediation="Add: X-Frame-Options: DENY (or CSP frame-ancestors)",
            )
        )
    if "access-control-allow-origin: *" in lower_headers:
        findings.append(
            OwaspFinding(
                severity="medium",
                owasp="A01: Broken Access Control",
                title="Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                remediation="Restrict CORS origin to explicit trusted frontend domains.",
            )
        )
    if re.search(r"(x-powered-by:|server:)", headers_text, re.IGNORECASE):
        findings.append(
            OwaspFinding(
                severity="low",
                owasp="A05: Fingerprinting",
                title="Server / Framework Version Disclosed",
                remediation="Disable X-Powered-By and minimize Server banner headers.",
            )
        )
    if re.search(r"set-cookie:", headers_text, re.IGNORECASE) and not (
        re.search(r"httponly", headers_text, re.IGNORECASE)
        and re.search(r"secure", headers_text, re.IGNORECASE)
    ):
        findings.append(
            OwaspFinding(
                severity="high",
                owasp="A07: Auth Failures",
                title="Cookie Missing HttpOnly or Secure Flag",
                remediation="Set HttpOnly; Secure; SameSite=Lax on all session cookies.",
            )
        )
    if re.search(r"""src=["']http://""", html_text, re.IGNORECASE):
        findings.append(
            OwaspFinding(
                severity="high",
                owasp="A02: Mixed Content",
                title="Insecure http:// Script Included in HTML",
                remediation="Upgrade all external script references to HTTPS with SRI hashes.",
            )
        )
    if re.search(r"\.innerHTML\s*=|eval\(", html_text, re.IGNORECASE):
        findings.append(
            OwaspFinding(
                severity="critical",
                owasp="A03: Injection / DOM XSS",
                title="Potential DOM XSS Sink (.innerHTML / eval)",
                remediation="Use textContent or sanitize untrusted DOM input with DOMPurify.",
            )
        )
    return findings


def compute_security_grade(findings: List[OwaspFinding]) -> str:
    if not findings:
        return "A+"
    crit = sum(1 for item in findings if item.severity == "critical")
    high = sum(1 for item in findings if item.severity == "high")
    if crit > 0:
        return "D"
    if high >= 2:
        return "C"
    return "B"


def _fetch_local_lab(url: str) -> tuple[str, str]:
    req = Request(url, method="GET", headers={"User-Agent": "AppShield-OWASP-Lab/1.1"})
    with urlopen(req, timeout=5) as resp:  # noqa: S310 (defensive lab probe)
        raw_headers = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        body = resp.read(65536).decode("utf-8", errors="ignore")
        return raw_headers, body


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AppShield OWASP Lab Scanner CLI")
    parser.add_argument("--headers-file", type=Path, help="Path to HTTP response headers")
    parser.add_argument("--html-file", type=Path, help="Path to HTML snapshot")
    parser.add_argument("--lab-url", help="Optional local lab HTTP endpoint (e.g. http://127.0.0.1:8080)")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = parser.parse_args(argv)

    if args.lab_url:
        try:
            headers_text, html_text = _fetch_local_lab(args.lab_url)
        except URLError as exc:
            print(f"[ERROR] Failed to reach lab target: {exc}", file=sys.stderr)
            return 1
    else:
        headers_text = (
            args.headers_file.read_text(encoding="utf-8") if args.headers_file else SAMPLE_HEADERS
        )
        html_text = args.html_file.read_text(encoding="utf-8") if args.html_file else SAMPLE_HTML

    findings = scan_lab_app(headers_text, html_text)
    grade = compute_security_grade(findings)

    if args.json:
        print(
            json.dumps(
                {"grade": grade, "count": len(findings), "findings": [asdict(f) for f in findings]},
                indent=2,
            )
        )
        return 0

    print(f"Security Grade: {grade} ({len(findings)} findings)")
    for item in findings:
        print(f"  [{item.severity.upper():<8}] {item.owasp} — {item.title}")
        print(f"             Fix: {item.remediation}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
