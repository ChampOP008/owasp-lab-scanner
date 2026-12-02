<div align="center">

# 🌐 AppShield OWASP

**Defensive Web Application Lab Scanner & OWASP Top 10 Remediation Auditor**

[![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev/)
[![OWASP](https://img.shields.io/badge/Focus-OWASP_Top_10-10B981?style=for-the-badge)](#)
[![Netlify Ready](https://img.shields.io/badge/Netlify-Ready-00C7B7?style=for-the-badge&logo=netlify&logoColor=white)](https://www.netlify.com/)

</div>

---

## 🎯 Features
- **HTTP Security Header Audit**: Flags missing `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `HttpOnly`/`Secure` cookie flags, wildcard CORS, and server fingerprinting.
- **HTML & DOM Sink Analysis**: Detects mixed-content `http://` scripts and `.innerHTML` / `eval()` DOM XSS sinks in lab templates.
- **Hardened Config Generator**: One-click copy of hardened security header config + JSON report export.

## 💻 Run Locally
```bash
git clone https://github.com/ChampOP008/owasp-lab-scanner.git
cd owasp-lab-scanner
npm install
npm run dev
```

## 👤 Author
**Abhay Dinesh Naik** — [github.com/ChampOP008](https://github.com/ChampOP008) · `nabhay858@gmail.com`
