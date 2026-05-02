# 🛡️ XD-Scan: Professional Web Security & SEO Auditor
**Elevating Digital Integrity with Industrial-Grade Scanning and Analysis.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/Backend-Python%203.9+-blue.svg)](https://www.python.org/)
[![React](https://img.shields.io/badge/Frontend-React%2019-61DAFB.svg)](https://reactjs.org/)
[![FastAPI](https://img.shields.io/badge/Framework-FastAPI-009688.svg)](https://fastapi.tiangolo.com/)

XD-Scan (by Tinh Vo Digital) is a comprehensive, full-stack security and SEO auditing suite. It combines deep vulnerability scanning with professional SEO analysis to provide a 360-degree view of your web application's health, compliance, and search visibility.

---

## 🚀 Key Modules

### 1. 🔒 Web Security Audit
Industrial-strength vulnerability detection mapped to global standards (OWASP, NIST).
- **SSL/TLS Analysis**: Protocol validation, certificate expiry, and cipher suite auditing.
- **Security Headers**: In-depth check for HSTS, CSP, X-Frame-Options, and more.
- **Injection Detection**: Advanced XSS and malicious script pattern recognition.
- **Sensitive Path Scanning**: Automated discovery of exposed `.env`, `.git`, and configuration files.

### 2. 📈 Professional SEO Suite
A 15-point audit system designed for marketing and technical excellence.
- **Compliance Check**: robots.txt, sitemaps, and HTTPS redirection.
- **Hierarchy Analysis**: Semantic heading structure (H1-H6) and meta-tag optimization.
- **Performance**: Mobile-readiness and technical SEO health scoring.

### 3. 🗺️ Asset Inventory
- **Domain Mapping**: Automated reconnaissance of subdomains and technology stacks.
- **Technology Fingerprinting**: Detection of CMS, frameworks, and server configurations.

---

## 💻 Tech Stack

- **Core Engine**: Python 3.9+ (FastAPI, BeautifulSoup4, DNSPython)
- **Frontend**: React 19, Vite, Lucide React, Tailwind CSS (Industrial UI)
- **Desktop**: Electron (Standalone macOS/Windows integration)
- **Communication**: Real-time WebSocket logging for live scan updates.

---

## 🛠️ Installation & Setup

### Prerequisites
- **Node.js**: v18 or higher
- **Python**: v3.9 or higher

### 1. Backend Setup
```bash
cd backend
pip install -r ../requirements.txt
python main.py
```

### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```

### 3. Desktop Application
```bash
cd desktop-app
npm install
npm start
```

---

## 📊 Reporting & Compliance

XD-Scan generates professional-grade **Markdown reports** that are ready for executive review. Reports include:
- **Executive Summary**: Weighted risk scoring (Critical to Low).
- **Compliance Mapping**: Mapping findings to **OWASP Top 10**, **NIST SP 800-115**, and **PCI DSS**.
- **Remediation Guide**: Actionable steps for developers to patch vulnerabilities.

---

## ⚖️ Legal Disclaimer

> [!WARNING]
> This tool is intended for **authorized security testing only**. 
> 
> Unauthorized scanning of third-party systems is illegal and unethical. The authors of XD-Scan assume no liability for misuse or damage caused by this application. Users must obtain explicit written consent before performing any audit.

---

## 📜 License

Distributed under the **MIT License**. See `LICENSE` for more information.

---

Developed with ❤️ by **Tinh Vo Digital**

