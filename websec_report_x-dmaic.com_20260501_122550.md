# WebSec Auditor - Security Assessment Report

---

## Executive Summary

| Field | Value |
|-------|-------|
| **Target** | `https://x-dmaic.com` |
| **Scan Date** | 2026-05-01T05:25:50Z |
| **Scanner Version** | 2.0.0 |
| **Scan Type** | Automated Web Security Assessment |
| **Risk Rating** | **HIGH** |
| **Risk Score** | 63/130 (48.5%) |
| **Total Findings** | 13 |

### Severity Distribution

| Severity | Count |
|----------|-------|
| CRITICAL | 0 |
| HIGH | 5 |
| MEDIUM | 6 |
| LOW | 2 |
| INFO | 0 |

> **WARNING:** This website has significant security weaknesses that should be addressed immediately.

---

## Target Information

### Network Profile

| Property | Value |
|----------|-------|
| Domain | x-dmaic.com |
| IP Address | 103.82.26.239 |
| DNS Records | 0 types resolved |
| Open Ports | 80, 443 |

---

## SSL/TLS Analysis

| Property | Value |
|----------|-------|
| Certificate Valid | Yes |
| Protocol | TLSv1.2 |
| Cipher Suite | ECDHE-RSA-AES128-GCM-SHA256 |
| Issuer | ((('countryName', 'US'),), (('organizationName', "Let's Encrypt"),), (('commonNa |
| Days Until Expiry | 73 |
| TLS 1.2 Support | Yes |
| TLS 1.3 Support | No |

---

## Security Headers Assessment

**Score: 6/10 (60.0%)**

### Present Headers

| Header | Value |
|--------|-------|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` |
| `Content-Security-Policy` | `upgrade-insecure-requests;` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `SAMEORIGIN` |
| `X-XSS-Protection` | `1; mode=block` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |

### Missing Headers

| Header | Recommendation |
|--------|----------------|
| `Permissions-Policy` | camera=(), microphone=(), geolocation=() |
| `Cross-Origin-Embedder-Policy` | require-corp |
| `Cross-Origin-Opener-Policy` | same-origin |
| `Cross-Origin-Resource-Policy` | same-origin |

---

## Cross-Site Scripting (XSS) and Script Analysis

**Risk Level: HIGH**

### Potentially Malicious Patterns Detected

| Pattern | Description | Evidence |
|---------|-------------|----------|
| `<script[^>]*>[^<]*innerHTML\s*[=:]...` | innerHTML assignment | `<script type="litespeed/javascript">(function(){const notify...` |
| `<script[^>]*>[^<]*sessionStorage\.setItem...` | sessionStorage manipulation | `<script data-no-optimize="1">var litespeed_vary=document.coo...` |

### DOM XSS Sources

- `document.referrer`
- `document.cookie`

### DOM XSS Sinks

- Script contains window.location()

---

## Technology Stack Detection

| Technology | Confidence |
|------------|------------|
| WordPress | High |

---

## Sensitive File Exposure

| Path | Status | Risk |
|------|--------|------|
| `/robots.txt` | HTTP 200 | HIGH |
| `/sitemap.xml` | HTTP 200 | HIGH |
| `/wp-config.php` | HTTP 200 | HIGH |

---

## Detailed Security Findings

### FINDING-001: Potentially Malicious Pattern: innerHTML assignment

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | Malicious Code Injection |
| **CVSS Score** | 8.8 |
| **CWE ID** | CWE-79 |
| **Timestamp** | 2026-05-01T05:25:36Z |

**Description:** Detected suspicious pattern associated with innerHTML assignment.

**Evidence:** `Pattern matched: <script[^>]*>[^<]*innerHTML\s*[=:]...`

**Remediation:** Review and sanitize all user inputs. Implement CSP. Audit third-party scripts.

---

### FINDING-002: Potentially Malicious Pattern: sessionStorage manipulation

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | Malicious Code Injection |
| **CVSS Score** | 8.8 |
| **CWE ID** | CWE-79 |
| **Timestamp** | 2026-05-01T05:25:36Z |

**Description:** Detected suspicious pattern associated with sessionStorage manipulation.

**Evidence:** `Pattern matched: <script[^>]*>[^<]*sessionStorage\.setItem...`

**Remediation:** Review and sanitize all user inputs. Implement CSP. Audit third-party scripts.

---

### FINDING-003: Potential DOM-based XSS

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | Cross-Site Scripting (XSS) |
| **CVSS Score** | 6.8 |
| **CWE ID** | CWE-79 |
| **Timestamp** | 2026-05-01T05:25:36Z |

**Description:** DOM XSS sources and sinks detected in same page.

**Evidence:** `Sources: document.referrer, document.cookie`

**Remediation:** Sanitize DOM inputs. Avoid innerHTML with user-controlled data.

---

### FINDING-004: Exposed Sensitive Path: /wp-config.php

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | Sensitive Data Exposure |
| **CVSS Score** | 7.5 |
| **CWE ID** | CWE-200 |
| **Timestamp** | 2026-05-01T05:25:44Z |

**Description:** Sensitive file or directory accessible: /wp-config.php

**Evidence:** `HTTP 200 on https://x-dmaic.com/wp-config.php`

**Remediation:** Restrict access, remove file, or add authentication.

---

### FINDING-005: HTTP TRACE Enabled (Cross-Site Tracing)

| Field | Value |
|-------|-------|
| **Severity** | HIGH |
| **Category** | Web Server Configuration |
| **CVSS Score** | 6.8 |
| **CWE ID** | CWE-693 |
| **Timestamp** | 2026-05-01T05:25:50Z |

**Description:** TRACE method allows XST attacks to bypass HttpOnly cookie protections.

**Evidence:** `TRACE request returned 200 OK`

**Remediation:** Disable TRACE method in web server configuration.

---

### FINDING-006: Missing Permissions-Policy

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Category** | Security Headers |
| **CWE ID** | CWE-693 |
| **Timestamp** | 2026-05-01T05:25:36Z |

**Description:** Controls browser features/APIs

**Evidence:** `Header 'Permissions-Policy' not present in response`

**Remediation:** Add header: Permissions-Policy: camera=(), microphone=(), geolocation=()

---

### FINDING-007: Missing Cross-Origin-Embedder-Policy (COEP)

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Category** | Security Headers |
| **CWE ID** | CWE-693 |
| **Timestamp** | 2026-05-01T05:25:36Z |

**Description:** Prevents cross-origin resource loading

**Evidence:** `Header 'Cross-Origin-Embedder-Policy' not present in response`

**Remediation:** Add header: Cross-Origin-Embedder-Policy: require-corp

---

### FINDING-008: Missing Cross-Origin-Opener-Policy (COOP)

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Category** | Security Headers |
| **CWE ID** | CWE-693 |
| **Timestamp** | 2026-05-01T05:25:36Z |

**Description:** Isolates browsing context

**Evidence:** `Header 'Cross-Origin-Opener-Policy' not present in response`

**Remediation:** Add header: Cross-Origin-Opener-Policy: same-origin

---

### FINDING-009: Missing Cross-Origin-Resource-Policy (CORP)

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Category** | Security Headers |
| **CWE ID** | CWE-693 |
| **Timestamp** | 2026-05-01T05:25:36Z |

**Description:** Controls cross-origin resource access

**Evidence:** `Header 'Cross-Origin-Resource-Policy' not present in response`

**Remediation:** Add header: Cross-Origin-Resource-Policy: same-origin

---

### FINDING-010: Exposed Sensitive Path: /robots.txt

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Category** | Sensitive Data Exposure |
| **CVSS Score** | 5.3 |
| **CWE ID** | CWE-200 |
| **Timestamp** | 2026-05-01T05:25:44Z |

**Description:** Sensitive file or directory accessible: /robots.txt

**Evidence:** `HTTP 200 on https://x-dmaic.com/robots.txt`

**Remediation:** Restrict access, remove file, or add authentication.

---

### FINDING-011: Exposed Sensitive Path: /sitemap.xml

| Field | Value |
|-------|-------|
| **Severity** | MEDIUM |
| **Category** | Sensitive Data Exposure |
| **CVSS Score** | 5.3 |
| **CWE ID** | CWE-200 |
| **Timestamp** | 2026-05-01T05:25:44Z |

**Description:** Sensitive file or directory accessible: /sitemap.xml

**Evidence:** `HTTP 200 on https://x-dmaic.com/sitemap.xml`

**Remediation:** Restrict access, remove file, or add authentication.

---

### FINDING-012: Server Banner Disclosure

| Field | Value |
|-------|-------|
| **Severity** | LOW |
| **Category** | Information Disclosure |
| **CWE ID** | CWE-200 |
| **Timestamp** | 2026-05-01T05:25:36Z |

**Description:** Server header reveals implementation details.

**Evidence:** `Server: LiteSpeed`

**Remediation:** Remove or obfuscate Server header. Use 'Server: WebServer'

---

### FINDING-013: Non-Standard HTTP Port Open: 80

| Field | Value |
|-------|-------|
| **Severity** | LOW |
| **Category** | Network Security |
| **CWE ID** | CWE-200 |
| **Timestamp** | 2026-05-01T05:25:37Z |

**Description:** Port 80 is accessible and may expose additional services.

**Evidence:** `Port 80/tcp open`

**Remediation:** Close unnecessary ports or restrict via firewall.

---

---

## Priority Recommendations

### Immediate Action Required (Critical/High)

- [ ] **Potentially Malicious Pattern: innerHTML assignment**: Review and sanitize all user inputs. Implement CSP. Audit third-party scripts....
- [ ] **Potentially Malicious Pattern: sessionStorage manipulation**: Review and sanitize all user inputs. Implement CSP. Audit third-party scripts....
- [ ] **Potential DOM-based XSS**: Sanitize DOM inputs. Avoid innerHTML with user-controlled data....
- [ ] **Exposed Sensitive Path: /wp-config.php**: Restrict access, remove file, or add authentication....
- [ ] **HTTP TRACE Enabled (Cross-Site Tracing)**: Disable TRACE method in web server configuration....

### Short-term Actions (Medium)

- [ ] **Missing Permissions-Policy**: Add header: Permissions-Policy: camera=(), microphone=(), geolocation=()...
- [ ] **Missing Cross-Origin-Embedder-Policy (COEP)**: Add header: Cross-Origin-Embedder-Policy: require-corp...
- [ ] **Missing Cross-Origin-Opener-Policy (COOP)**: Add header: Cross-Origin-Opener-Policy: same-origin...
- [ ] **Missing Cross-Origin-Resource-Policy (CORP)**: Add header: Cross-Origin-Resource-Policy: same-origin...
- [ ] **Exposed Sensitive Path: /robots.txt**: Restrict access, remove file, or add authentication....
- [ ] **Exposed Sensitive Path: /sitemap.xml**: Restrict access, remove file, or add authentication....

### Best Practices (Low/Info)

- [ ] **Server Banner Disclosure**: Remove or obfuscate Server header. Use 'Server: WebServer'...
- [ ] **Non-Standard HTTP Port Open: 80**: Close unnecessary ports or restrict via firewall....

---

## Compliance Mapping

This assessment references the following standards:

- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [OWASP Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/)
- [NIST SP 800-115](https://csrc.nist.gov/publications/detail/sp/800-115/final)
- [CWE Top 25](https://cwe.mitre.org/top25/)
- [PCI DSS v4.0](https://www.pcisecuritystandards.org/)

---

## Disclaimer and Legal Notice

> **IMPORTANT:** This report is generated by automated scanning and may contain false positives. Manual verification is recommended for all findings. This tool is intended for authorized security testing only. The authors assume no liability for misuse or damage caused by this tool. Always obtain proper written authorization before scanning systems you do not own.

---
*Report generated by WebSec Auditor v2.0.0*
