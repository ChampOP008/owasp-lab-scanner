"""Unit tests for AppShield OWASP Top 10 Lab Scanner."""

import unittest

from engine.owasp_scanner import SAMPLE_HEADERS, SAMPLE_HTML, compute_security_grade, scan_lab_app


class OwaspScannerTests(unittest.TestCase):
    def test_sample_lab_flags_critical_and_high_issues(self) -> None:
        findings = scan_lab_app(SAMPLE_HEADERS, SAMPLE_HTML)
        self.assertGreaterEqual(len(findings), 7)
        self.assertEqual(compute_security_grade(findings), "D")

    def test_hardened_response_gets_grade_a_plus(self) -> None:
        hardened_headers = "\n".join(
            [
                "Content-Security-Policy: default-src 'self'; object-src 'none';",
                "Strict-Transport-Security: max-age=31536000; includeSubDomains",
                "X-Frame-Options: DENY",
                "Set-Cookie: session_id=abc123; HttpOnly; Secure; SameSite=Lax",
            ]
        )
        hardened_html = "<main><p>Secure Lab Portal</p></main>"
        findings = scan_lab_app(hardened_headers, hardened_html)
        self.assertEqual(findings, [])
        self.assertEqual(compute_security_grade(findings), "A+")


if __name__ == "__main__":
    unittest.main()
