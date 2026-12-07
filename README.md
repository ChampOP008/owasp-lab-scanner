<div align="center">

# 🛡️ AppShield OWASP Lab Scanner

**TypeScript Dashboard + Python CLI for OWASP Top 10 Security Header & DOM XSS Lab Auditing**

[![Live Demo](https://img.shields.io/badge/Live_Demo-owasp--scanner--abhay.netlify.app-10B981?style=for-the-badge&logo=netlify&logoColor=white)](https://owasp-scanner-abhay.netlify.app)
[![CI](https://img.shields.io/github/actions/workflow/status/ChampOP008/owasp-lab-scanner/ci.yml?branch=main&style=for-the-badge&label=CI_Build)](https://github.com/ChampOP008/owasp-lab-scanner/actions)
![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?style=for-the-badge&logo=typescript&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)
![OWASP](https://img.shields.io/badge/OWASP-Top_10-10B981?style=for-the-badge&logo=owasp&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white)

</div>

---

## 🎯 Overview
AppShield OWASP pairs an interactive **TypeScript + React** lab auditor with a **Python 3 CLI (`engine/owasp_scanner.py`)** to inspect HTTP response headers, cookie flags, wildcard CORS rules, mixed content, and DOM XSS sinks (`innerHTML`, `eval`).

> Designed strictly for local labs and staging applications you own (`localhost` / `127.0.0.1`).

---

## 💻 Quick Start

### Web Dashboard (TypeScript + React)
```bash
git clone https://github.com/ChampOP008/owasp-lab-scanner.git
cd owasp-lab-scanner
npm install
npm run dev
```

### Python CLI & Hardening Check
```bash
python3 -m engine.owasp_scanner
python3 -m engine.owasp_scanner --lab-url http://127.0.0.1:8080 --json
python3 -m unittest discover -s tests -v
```

---

## 👤 Author
**Abhay Dinesh Naik** — [github.com/ChampOP008](https://github.com/ChampOP008) · `nabhay858@gmail.com`
