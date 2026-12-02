export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface OwaspFinding {
  severity: FindingSeverity;
  owasp: string;
  title: string;
  remediation: string;
}

export const SAMPLE_LAB_HEADERS = `HTTP/1.1 200 OK
Server: Apache/2.4.49 (Ubuntu)
X-Powered-By: Express
Access-Control-Allow-Origin: *
Set-Cookie: session_id=abc123; Path=/
Content-Type: text/html; charset=UTF-8`;

export const SAMPLE_LAB_HTML = `<script src="http://cdn.legacy-lab.local/app.js"></script>
<a href="https://external.example.com" target="_blank">Partner Link</a>
<script>
  const userInput = location.hash.slice(1);
  document.getElementById('out').innerHTML = userInput;
</script>`;

export function scanLabApp(headersText: string, htmlText: string): OwaspFinding[] {
  const lowerHeaders = headersText.toLowerCase();
  const findings: OwaspFinding[] = [];

  if (!lowerHeaders.includes('content-security-policy')) {
    findings.push({
      severity: 'high',
      owasp: 'A05: Security Misconfiguration',
      title: 'Missing Content-Security-Policy (CSP)',
      remediation: "Add: Content-Security-Policy: default-src 'self'; object-src 'none';",
    });
  }
  if (!lowerHeaders.includes('strict-transport-security')) {
    findings.push({
      severity: 'medium',
      owasp: 'A02: Cryptographic Failures',
      title: 'Missing Strict-Transport-Security (HSTS)',
      remediation: 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains',
    });
  }
  if (!lowerHeaders.includes('x-frame-options')) {
    findings.push({
      severity: 'medium',
      owasp: 'A05: Clickjacking Risk',
      title: 'Missing X-Frame-Options Header',
      remediation: 'Add: X-Frame-Options: DENY (or CSP frame-ancestors)',
    });
  }
  if (lowerHeaders.includes('access-control-allow-origin: *')) {
    findings.push({
      severity: 'medium',
      owasp: 'A01: Broken Access Control',
      title: 'Wildcard CORS Policy (Access-Control-Allow-Origin: *)',
      remediation: 'Restrict CORS origin to explicit trusted frontend domains.',
    });
  }
  if (/x-powered-by:|server:/i.test(headersText)) {
    findings.push({
      severity: 'low',
      owasp: 'A05: Fingerprinting',
      title: 'Server / Framework Version Disclosed',
      remediation: 'Disable X-Powered-By and minimize Server banner headers.',
    });
  }
  if (/set-cookie:/i.test(headersText) && !(/httponly/i.test(headersText) && /secure/i.test(headersText))) {
    findings.push({
      severity: 'high',
      owasp: 'A07: Auth Failures',
      title: 'Cookie Missing HttpOnly or Secure Flag',
      remediation: 'Set HttpOnly; Secure; SameSite=Lax on all session cookies.',
    });
  }
  if (/src=["']http:\/\//i.test(htmlText)) {
    findings.push({
      severity: 'high',
      owasp: 'A02: Mixed Content',
      title: 'Insecure http:// Script Included in HTML',
      remediation: 'Upgrade all external script references to HTTPS with SRI hashes.',
    });
  }
  if (/\.innerHTML\s*=|eval\(/i.test(htmlText)) {
    findings.push({
      severity: 'critical',
      owasp: 'A03: Injection / DOM XSS',
      title: 'Potential DOM XSS Sink (.innerHTML / eval)',
      remediation: 'Use textContent or sanitize untrusted DOM input with DOMPurify.',
    });
  }

  return findings;
}
