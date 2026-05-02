#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
 TINH VO DIGITAL - Website Security & Risk Assessment Scanner
 Version: 2.0.0
 Standard: OWASP Top 10 | NIST Cybersecurity Framework | ISO 27001
================================================================================
"""

import sys
import os
import re
import json
import ssl
import socket
import hashlib
import urllib.parse
import urllib.request
import subprocess
import datetime
import ipaddress
from urllib.error import HTTPError, URLError
from socket import timeout
from typing import Dict, List, Tuple, Optional, Any
from backend.seo_analyzer import SEOAnalyzer
from backend.asset_mapper import AssetMapper

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False

try:
    import dns.resolver
    DNSPYTHON_AVAILABLE = True
except ImportError:
    DNSPYTHON_AVAILABLE = False

VERSION = "2.0.0"
SCANNER_NAME = "Tinh Vo Digital"

RISK_WEIGHTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 2,
    "info": 0
}

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "name": "HTTP Strict Transport Security (HSTS)",
        "description": "Forces HTTPS connections",
        "recommendation": "max-age=31536000; includeSubDomains; preload"
    },
    "Content-Security-Policy": {
        "name": "Content Security Policy (CSP)",
        "description": "Mitigates XSS and data injection attacks",
        "recommendation": "default-src 'self'; script-src 'self'; object-src 'none'"
    },
    "X-Content-Type-Options": {
        "name": "X-Content-Type-Options",
        "description": "Prevents MIME type sniffing",
        "recommendation": "nosniff"
    },
    "X-Frame-Options": {
        "name": "X-Frame-Options",
        "description": "Protects against clickjacking",
        "recommendation": "DENY or SAMEORIGIN"
    },
    "X-XSS-Protection": {
        "name": "X-XSS-Protection (Legacy)",
        "description": "Legacy XSS filter (modern browsers use CSP)",
        "recommendation": "0 (disabled, rely on CSP instead)"
    },
    "Referrer-Policy": {
        "name": "Referrer-Policy",
        "description": "Controls referrer information leakage",
        "recommendation": "strict-origin-when-cross-origin or no-referrer"
    },
    "Permissions-Policy": {
        "name": "Permissions-Policy",
        "description": "Controls browser features/APIs",
        "recommendation": "camera=(), microphone=(), geolocation=()"
    },
    "Cross-Origin-Embedder-Policy": {
        "name": "Cross-Origin-Embedder-Policy (COEP)",
        "description": "Prevents cross-origin resource loading",
        "recommendation": "require-corp"
    },
    "Cross-Origin-Opener-Policy": {
        "name": "Cross-Origin-Opener-Policy (COOP)",
        "description": "Isolates browsing context",
        "recommendation": "same-origin"
    },
    "Cross-Origin-Resource-Policy": {
        "name": "Cross-Origin-Resource-Policy (CORP)",
        "description": "Protects against cross-origin read attacks",
        "recommendation": "same-origin"
    }
}

COMPLIANCE_MAP = {
    "ISO_A8_9": {
        "id": "A.8.9", "std": "ISO 27001", "name": "Configuration Management",
        "desc": "Ensures security headers and HTTP methods are properly configured.",
        "check": lambda d: d.get('headers', {}).get('header_score', 0) >= 5,
        "evidence": lambda d: f"Security header score: {d.get('headers', {}).get('header_score', 0)}/{d.get('headers', {}).get('max_score', 10)}. Missing: {', '.join(d.get('headers', {}).get('headers_missing', [])[:3]) or 'None'}."
    },
    "ISO_A8_20": {
        "id": "A.8.20", "std": "ISO 27001", "name": "Network Security",
        "desc": "Ensures usage of secure communication protocols.",
        "check": lambda d: d.get('ssl', {}).get('supports_tls_1_3') or d.get('ssl', {}).get('supports_tls_1_2'),
        "evidence": lambda d: f"Negotiated protocol: {d.get('ssl', {}).get('protocol_version', 'Unknown')}."
    },
    "ISO_A8_21": {
        "id": "A.8.21", "std": "ISO 27001", "name": "Security of Network Services",
        "desc": "Ensures validity and reliability of SSL/TLS services.",
        "check": lambda d: d.get('ssl', {}).get('certificate_valid', False),
        "evidence": lambda d: f"Certificate {'valid' if d.get('ssl', {}).get('certificate_valid') else 'INVALID'}, expires in {d.get('ssl', {}).get('days_remaining', 0)} days."
    },
    "ISO_A8_24": {
        "id": "A.8.24", "std": "ISO 27001", "name": "Use of Cryptography",
        "desc": "Ensures strong encryption and HSTS usage.",
        "check": lambda d: (d.get('ssl', {}).get('supports_tls_1_3') or d.get('ssl', {}).get('supports_tls_1_2')) and "Strict-Transport-Security" in d.get('headers', {}).get('headers_present', {}),
        "evidence": lambda d: f"Protocol: {d.get('ssl', {}).get('protocol_version', 'N/A')}. HSTS: {'Present' if 'Strict-Transport-Security' in d.get('headers', {}).get('headers_present', {}) else 'MISSING'}."
    },
    "ISO_A8_26": {
        "id": "A.8.26", "std": "ISO 27001", "name": "Application Security Requirements",
        "desc": "Ensures no critical application vulnerabilities like SQLi or XSS.",
        "check": lambda d: not any(f.severity in ['critical', 'high'] for f in d.get('findings_objs', [])),
        "evidence": lambda d: f"{sum(1 for f in d.get('findings_objs', []) if f.severity in ['critical', 'high'])} critical/high findings detected." if any(f.severity in ['critical', 'high'] for f in d.get('findings_objs', [])) else "No critical/high findings."
    },
    "ISO_A8_28": {
        "id": "A.8.28", "std": "ISO 27001", "name": "Secure Coding",
        "desc": "Analyzes scripts for insecure patterns or injection sinks.",
        "check": lambda d: not any(f.category == "Cross-Site Scripting (XSS)" for f in d.get('findings_objs', [])),
        "evidence": lambda d: f"{sum(1 for f in d.get('findings_objs', []) if f.category == 'Cross-Site Scripting (XSS)')} XSS issues found." if any(f.category == "Cross-Site Scripting (XSS)" for f in d.get('findings_objs', [])) else "No XSS patterns detected."
    },
    "ISO_A8_12": {
        "id": "A.8.12", "std": "ISO 27001", "name": "Data Leakage Prevention",
        "desc": "Detects exposure of sensitive keys or credentials.",
        "check": lambda d: not d.get('secrets', {}).get('secrets_found'),
        "evidence": lambda d: f"Found {len(d.get('secrets', {}).get('secrets_found', []))} exposed secrets." if d.get('secrets', {}).get('secrets_found') else "No secrets exposed in public assets."
    },
    "ISO_A8_7": {
        "id": "A.8.7", "std": "ISO 27001", "name": "Protection Against Malware",
        "desc": "Detection of unauthorized script injections.",
        "check": lambda d: not any("injection" in f.title.lower() for f in d.get('findings_objs', [])),
        "evidence": lambda d: f"{sum(1 for f in d.get('findings_objs', []) if 'injection' in f.title.lower())} injection patterns found." if any("injection" in f.title.lower() for f in d.get('findings_objs', [])) else "No injection patterns detected."
    },
    "ISO_A8_16": {
        "id": "A.8.16", "std": "ISO 27001", "name": "Monitoring Activities",
        "desc": "Ensures secure session and cookie attributes.",
        "check": lambda d: len(d.get('cookies', [])) == 0 or all(c.get('has_httponly') and c.get('has_secure') for c in d.get('cookies', [])),
        "evidence": lambda d: f"{len(d.get('cookies', []))} cookies analyzed. {sum(1 for c in d.get('cookies', []) if not c.get('has_httponly') or not c.get('has_secure'))} missing security flags." if d.get('cookies') else "No cookies detected."
    },
    "ISO_A8_5": {
        "id": "A.8.5", "std": "ISO 27001", "name": "Secure Authentication",
        "desc": "Ensures session management follows security best practices.",
        "check": lambda d: len(d.get('cookies', [])) == 0 or all(c.get('has_httponly') for c in d.get('cookies', [])),
        "evidence": lambda d: f"{sum(1 for c in d.get('cookies', []) if not c.get('has_httponly'))} cookies missing HttpOnly." if any(not c.get('has_httponly') for c in d.get('cookies', [])) else "All session cookies have HttpOnly flag."
    },
    "ISO_A8_8": {
        "id": "A.8.8", "std": "ISO 27001", "name": "Technical Vulnerabilities",
        "desc": "Detects outdated software versions (WordPress/Plugins).",
        "check": lambda d: not d.get('cms', {}).get('vulnerabilities_found'),
        "evidence": lambda d: f"Detected {len(d.get('cms', {}).get('vulnerabilities_found', []))} CMS vulnerabilities." if d.get('cms', {}).get('vulnerabilities_found') else "No outdated CMS versions found."
    },
    "ISO_A8_10": {
        "id": "A.8.10", "std": "ISO 27001", "name": "Information Deletion",
        "desc": "Ensures no residual backup or configuration files are exposed.",
        "check": lambda d: not any(f.category == "Sensitive Data Exposure" for f in d.get('findings_objs', [])),
        "evidence": lambda d: f"{sum(1 for f in d.get('findings_objs', []) if f.category == 'Sensitive Data Exposure')} sensitive files exposed." if any(f.category == "Sensitive Data Exposure" for f in d.get('findings_objs', [])) else "No backup or config files exposed."
    },
    "ISO_A8_15": {
        "id": "A.8.15", "std": "ISO 27001", "name": "Logging",
        "desc": "Verifies presence of security logging/monitoring headers.",
        "check": lambda d: "Content-Security-Policy" in d.get('headers', {}).get('headers_present', {}),
        "evidence": lambda d: "CSP header present — enables violation reporting." if "Content-Security-Policy" in d.get('headers', {}).get('headers_present', {}) else "Missing CSP header — no client-side violation monitoring."
    },
    "ISO_A8_23": {
        "id": "A.8.23", "std": "ISO 27001", "name": "Web Filtering",
        "desc": "Monitors connections to external domains for asset security.",
        "check": lambda d: len(d.get('asset_map', {}).get('external', [])) < 20,
        "evidence": lambda d: f"Connected to {len(d.get('asset_map', {}).get('external', []))} external domains."
    },
    "ISO_A8_27": {
        "id": "A.8.27", "std": "ISO 27001", "name": "Secure System Architecture",
        "desc": "Evaluates attack surface and exposure of admin paths.",
        "check": lambda d: not any("admin" in sf.get('path', '').lower() for sf in d.get('recon', {}).get('sensitive_files', [])),
        "evidence": lambda d: f"{sum(1 for sf in d.get('recon', {}).get('sensitive_files', []) if 'admin' in sf.get('path', '').lower())} admin paths exposed." if any("admin" in sf.get('path', '').lower() for sf in d.get('recon', {}).get('sensitive_files', [])) else "No administrative interfaces exposed."
    },
    "SOC2_CC6_1": {
        "id": "CC6.1", "std": "SOC 2", "name": "Logical Access Controls",
        "desc": "Restricts unauthorized access to sensitive sessions.",
        "check": lambda d: len(d.get('cookies', [])) == 0 or all(c.get('has_httponly') for c in d.get('cookies', [])),
        "evidence": lambda d: f"{sum(1 for c in d.get('cookies', []) if not c.get('has_httponly'))} cookies lack HttpOnly protection." if any(not c.get('has_httponly') for c in d.get('cookies', [])) else "Session cookies protected with HttpOnly."
    },
    "SOC2_CC9_1": {
        "id": "CC9.1", "std": "SOC 2", "name": "Risk Mitigation",
        "desc": "Evaluates overall risk posture of the application.",
        "check": lambda d: d.get('risk_rating') not in ['CRITICAL', 'HIGH'],
        "evidence": lambda d: f"Risk rating: {d.get('risk_rating', 'N/A')}."
    },
    "SOC2_A1_2": {
        "id": "A1.2", "std": "SOC 2", "name": "Environmental Protections",
        "desc": "Ensures certificate validity to maintain service availability.",
        "check": lambda d: d.get('ssl', {}).get('certificate_valid', False),
        "evidence": lambda d: f"Certificate expires in {d.get('ssl', {}).get('days_remaining', 0)} days."
    }
}

MALICIOUS_PATTERNS = [
    (r'<script[^>]*>[^<]*eval\s*\(', "Suspicious eval() usage"),
    (r'<script[^>]*>[^<]*document\.write\s*\(', "Document.write injection"),
    (r'<script[^>]*src\s*=\s*["\']http://[^/]*\.tk', "Suspicious .tk domain script"),
    (r'<iframe[^>]*src\s*=\s*["\']javascript:', "JavaScript iframe src"),
    (r'<script[^>]*>[^<]*unescape\s*\(', "unescape obfuscation"),
    (r'<script[^>]*src\s*=\s*["\'][^"\']*\.ru/', "Script from .ru domain (check legitimacy)"),
    (r'CoinHive\.Anonymous', "Cryptojacking Script (CoinHive)"),
    (r'coinhive\.min\.js', "Cryptojacking Library"),
    (r'cryptonight\.wasm', "WebAssembly Cryptominer"),
    (r'<script[^>]*>(?:\\x[0-9a-fA-F]{2}){10,}', "Excessive Hex-encoded obfuscation"),
    (r'String\.fromCharCode\s*\(', "Character code obfuscation"),
    (r'document\.createElement\s*\(\s*["\']iframe["\']', "Dynamic iframe creation (hidden ads)"),
    (r'style\s*=\s*["\'][^"\']*display\s*:\s*none[^"\']*["\'][^>]*<iframe', "Hidden iframe (Clickjacking/Ads)"),
    (r'overflow\s*:\s*hidden[^>]*position\s*:\s*absolute[^>]*left\s*:\s*-', "Hidden element off-screen"),
    (r'bit\.ly|tinyurl\.com|cutt\.ly', "URL Shortener in script (potential redirect)"),
]

SENSITIVE_PATHS = [
    "/.env", "/.git/", "/.svn/", "/.hg/", "/.htaccess",
    "/.htpasswd", "/robots.txt", "/sitemap.xml", "/config.php",
    "/config.ini", "/wp-config.php", "/wp-admin/", "/phpmyadmin/",
    "/.DS_Store", "/backup/", "/backup.zip", "/.bak", "/.old",
    "/.sql", "/dump.sql", "/db.sql", "/database.sql",
    "/api/", "/swagger.json", "/swagger-ui.html", "/api-docs/",
    "/.well-known/security.txt", "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/server-status", "/.aws/", "/.docker/", "/docker-compose.yml",
    "/.github/", "/.gitlab-ci.yml", "/jenkins/", "/actuator/",
    "/actuator/health", "/actuator/env", "/actuator/configprops",
    "/trace", "/metrics", "/heapdump", "/dump", "/health",
]

DANGEROUS_METHODS = ["PUT", "DELETE", "TRACE", "OPTIONS", "PATCH", "CONNECT"]

class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

class Logger:
    _callback = None

    @staticmethod
    def set_callback(func):
        Logger._callback = func

    @staticmethod
    def _log(level, msg):
        formatted = f"[{level}] {msg}"
        print(formatted) # Keep printing to terminal
        if Logger._callback:
            Logger._callback(level, msg)

    @staticmethod
    def info(msg: str) -> None:
        Logger._log("INFO", msg)

    @staticmethod
    def success(msg: str) -> None:
        Logger._log("PASS", msg)

    @staticmethod
    def warning(msg: str) -> None:
        Logger._log("WARN", msg)

    @staticmethod
    def error(msg: str) -> None:
        Logger._log("CRIT", msg)

    @staticmethod
    def scan(msg: str) -> None:
        Logger._log("SCAN", msg)

def normalize_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if not parsed.netloc:
        raise ValueError("Invalid URL provided")
    return urllib.parse.urlunparse(parsed)

def get_domain(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    return parsed.netloc

def get_ip(domain: str) -> Optional[str]:
    try:
        return socket.gethostbyname(domain)
    except socket.gaierror:
        return None

def is_valid_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        # Block private, loopback, and link-local ranges (SSRF Protection)
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return False
        return True
    except ValueError:
        return False

def validate_target_url(url: str):
    """Ensure the target is a public, safe URL."""
    parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc
    ip = get_ip(domain)
    if not ip or not is_valid_ip(ip):
        raise ValueError(f"Security Risk: Target resolves to an internal or invalid IP ({ip})")
    return True

def timestamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def generate_report_filename(domain: str) -> str:
    safe_domain = re.sub(r'[^a-zA-Z0-9.-]', '_', domain)
    date_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"websec_report_{safe_domain}_{date_str}.md"

class HTTPClient:
    def __init__(self, timeout_seconds: int = 15):
        self.timeout = timeout_seconds
        self.session = None
        if REQUESTS_AVAILABLE:
            self.session = requests.Session()
            self.session.headers.update({
                "User-Agent": "TinhVoDigital/2.0 Security Scanner (Authorized Testing Only)"
            })

    def get(self, url: str, allow_redirects: bool = True, verify: bool = True) -> Tuple[int, Dict, str]:
        if self.session:
            try:
                resp = self.session.get(url, timeout=self.timeout, 
                                       allow_redirects=allow_redirects, 
                                       verify=verify)
                return resp.status_code, dict(resp.headers), resp.text
            except requests.exceptions.SSLError as e:
                return -2, {}, f"SSL Error: {str(e)}"
            except requests.exceptions.ConnectionError as e:
                return -1, {}, f"Connection Error: {str(e)}"
            except requests.exceptions.Timeout:
                return -3, {}, "Request Timeout"
            except Exception as e:
                return -4, {}, f"Request Failed: {str(e)}"
        else:
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "TinhVoDigital/2.0 Security Scanner",
                        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
                    }
                )
                ctx = ssl.create_default_context()
                if not verify:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE

                with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as response:
                    body = response.read().decode('utf-8', errors='replace')
                    headers = dict(response.headers)
                    return response.status, headers, body
            except HTTPError as e:
                return e.code, dict(e.headers), ""
            except URLError as e:
                if isinstance(e.reason, timeout):
                    return -3, {}, "Request Timeout"
                return -1, {}, f"URL Error: {str(e.reason)}"
            except Exception as e:
                return -4, {}, f"Request Failed: {str(e)}"

    def options(self, url: str) -> Tuple[int, List[str]]:
        if not self.session:
            return 0, []
        try:
            resp = self.session.options(url, timeout=self.timeout)
            allow = resp.headers.get('Allow', '')
            methods = [m.strip() for m in allow.split(',')] if allow else []
            return resp.status_code, methods
        except:
            return 0, []

    def post(self, url: str, data: Dict) -> Tuple[int, Dict, str]:
        if not self.session:
            return 0, {}, ""
        try:
            resp = self.session.post(url, data=data, timeout=self.timeout)
            return resp.status_code, dict(resp.headers), resp.text
        except Exception as e:
            return -1, {}, str(e)

class SecurityFinding:
    def __init__(self, category: str, severity: str, title: str, 
                 description: str, evidence: str = "", remediation: str = "",
                 cwe_id: str = "", cvss_score: float = 0.0):
        self.category = category
        self.severity = severity
        self.title = title
        self.description = description
        self.evidence = evidence
        self.remediation = remediation
        self.cwe_id = cwe_id
        self.cvss_score = cvss_score
        self.timestamp = timestamp()

    def to_dict(self) -> Dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe_id": self.cwe_id,
            "cvss_score": self.cvss_score,
            "timestamp": self.timestamp
        }

class SSLScanner:
    @staticmethod
    def scan(domain: str, findings: List[SecurityFinding]) -> Dict:
        Logger.scan("Analyzing SSL/TLS configuration...")
        result = {
            "domain": domain,
            "ip": get_ip(domain),
            "certificate_valid": False,
            "issuer": "Unknown",
            "subject": "Unknown",
            "not_before": "",
            "not_after": "",
            "days_remaining": 0,
            "protocol_version": "Unknown",
            "cipher_suite": "Unknown",
            "supports_tls_1_2": False,
            "supports_tls_1_3": False,
            "cert_issues": []
        }

        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    result["protocol_version"] = version
                    result["cipher_suite"] = cipher[0] if cipher else "Unknown"
                    result["certificate_valid"] = True

                    if version in ["TLSv1", "TLSv1.1"]:
                        findings.append(SecurityFinding(
                            category="Transport Layer Security",
                            severity="high",
                            title="Deprecated TLS Version Enabled",
                            description=f"Server supports {version} which is considered insecure.",
                            evidence=f"Negotiated protocol: {version}",
                            remediation="Disable TLS 1.0 and TLS 1.1. Enable TLS 1.2 minimum.",
                            cwe_id="CWE-326",
                            cvss_score=7.5
                        ))
                        Logger.error(f"Deprecated TLS version detected: {version}")
                    elif version == "TLSv1.2":
                        result["supports_tls_1_2"] = True
                        Logger.warning("TLS 1.2 detected - consider upgrading to TLS 1.3")
                    elif version == "TLSv1.3":
                        result["supports_tls_1_3"] = True
                        Logger.success("TLS 1.3 supported")

                    if cert:
                        subject = cert.get('subject', ())
                        issuer = cert.get('issuer', ())
                        not_after = cert.get('notAfter', '')
                        not_before = cert.get('notBefore', '')

                        result["subject"] = str(subject)
                        result["issuer"] = str(issuer)
                        result["not_after"] = not_after
                        result["not_before"] = not_before

                        if not_after:
                            try:
                                expiry = datetime.datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                                now = datetime.datetime.now(datetime.timezone.utc)
                                if expiry.tzinfo is None:
                                    expiry = expiry.replace(tzinfo=datetime.timezone.utc)
                                days = (expiry - now).days
                                result["days_remaining"] = days

                                if days < 0:
                                    findings.append(SecurityFinding(
                                        category="Transport Layer Security",
                                        severity="critical",
                                        title="SSL Certificate Expired",
                                        description="The SSL certificate has expired.",
                                        evidence=f"Expired on: {not_after}",
                                        remediation="Renew and install a new SSL certificate immediately.",
                                        cwe_id="CWE-295",
                                        cvss_score=9.1
                                    ))
                                    Logger.error("SSL CERTIFICATE EXPIRED!")
                                elif days < 30:
                                    findings.append(SecurityFinding(
                                        category="Transport Layer Security",
                                        severity="medium",
                                        title="SSL Certificate Expiring Soon",
                                        description=f"Certificate expires in {days} days.",
                                        evidence=f"Expiry: {not_after}",
                                        remediation="Renew certificate before expiration.",
                                        cwe_id="CWE-295",
                                        cvss_score=5.3
                                    ))
                                    Logger.warning(f"Certificate expires in {days} days")
                                else:
                                    Logger.success(f"Certificate valid for {days} days")
                            except Exception:
                                pass

                        if "CN=" + domain in str(subject) and "CN=" + domain in str(issuer):
                            findings.append(SecurityFinding(
                                category="Transport Layer Security",
                                severity="high",
                                title="Self-Signed Certificate Detected",
                                description="The certificate appears to be self-signed.",
                                evidence=f"Subject: {subject}, Issuer: {issuer}",
                                remediation="Use a certificate from a trusted CA (Let's Encrypt, DigiCert, etc.)",
                                cwe_id="CWE-295",
                                cvss_score=7.5
                            ))
                            Logger.error("Self-signed certificate detected")

        except ssl.SSLError as e:
            findings.append(SecurityFinding(
                category="Transport Layer Security",
                severity="high",
                title="SSL/TLS Connection Error",
                description="Failed to establish secure connection.",
                evidence=str(e),
                remediation="Check SSL configuration and certificate validity.",
                cwe_id="CWE-319"
            ))
            Logger.error(f"SSL Error: {e}")
        except socket.timeout:
            findings.append(SecurityFinding(
                category="Transport Layer Security",
                severity="medium",
                title="SSL Connection Timeout",
                description="Connection timed out during SSL handshake.",
                evidence="Port 443 connection timeout",
                remediation="Check firewall and server availability.",
                cwe_id="CWE-400"
            ))
            Logger.error("SSL connection timeout")
        except Exception as e:
            findings.append(SecurityFinding(
                category="Transport Layer Security",
                severity="info",
                title="SSL Scan Incomplete",
                description="Could not complete SSL/TLS analysis.",
                evidence=str(e),
                remediation="Ensure port 443 is accessible and SSL is configured."
            ))
            Logger.warning(f"SSL scan incomplete: {e}")

        return result

class HeaderScanner:
    @staticmethod
    def scan(url: str, headers: Dict, findings: List[SecurityFinding]) -> Dict:
        Logger.scan("Analyzing security headers...")
        result = {
            "headers_present": {},
            "headers_missing": [],
            "header_score": 0,
            "max_score": len(SECURITY_HEADERS),
            "issues": []
        }

        headers_lower = {k.lower(): v for k, v in headers.items()}

        for header_name, info in SECURITY_HEADERS.items():
            header_key = header_name.lower()

            if header_key in headers_lower:
                value = headers_lower[header_key]
                result["headers_present"][header_name] = value
                result["header_score"] += 1

                if header_name == "X-Frame-Options":
                    if value.upper() not in ["DENY", "SAMEORIGIN", "ALLOW-FROM"]:
                        findings.append(SecurityFinding(
                            category="Security Headers",
                            severity="medium",
                            title="Invalid X-Frame-Options Value",
                            description="X-Frame-Options has an invalid or weak value.",
                            evidence=f"Value: {value}",
                            remediation="Use 'DENY' or 'SAMEORIGIN'",
                            cwe_id="CWE-1021",
                            cvss_score=5.8
                        ))

                if header_name == "Content-Security-Policy":
                    if "unsafe-inline" in value.lower() or "unsafe-eval" in value.lower():
                        findings.append(SecurityFinding(
                            category="Security Headers",
                            severity="medium",
                            title="CSP Contains Unsafe Directives",
                            description="CSP allows unsafe-inline or unsafe-eval, reducing effectiveness.",
                            evidence=f"CSP: {value}",
                            remediation="Remove 'unsafe-inline' and 'unsafe-eval'. Use nonces or hashes.",
                            cwe_id="CWE-79",
                            cvss_score=5.3
                        ))
                    if "default-src *" in value or ("default-src 'none'" not in value and value.count("*") > 0):
                        findings.append(SecurityFinding(
                            category="Security Headers",
                            severity="low",
                            title="CSP Uses Wildcard Sources",
                            description="CSP allows resources from any origin.",
                            evidence=f"CSP: {value}",
                            remediation="Specify explicit allowed domains.",
                            cwe_id="CWE-693"
                        ))

                if header_name == "Strict-Transport-Security":
                    if "max-age=0" in value or "max-age=" not in value:
                        findings.append(SecurityFinding(
                            category="Security Headers",
                            severity="high",
                            title="HSTS Misconfigured or Disabled",
                            description="HSTS is disabled or has no max-age.",
                            evidence=f"HSTS: {value}",
                            remediation="Set max-age to at least 31536000 seconds (1 year).",
                            cwe_id="CWE-319",
                            cvss_score=7.2
                        ))
            else:
                result["headers_missing"].append(header_name)

                severity = "medium"
                if header_name in ["Strict-Transport-Security", "Content-Security-Policy"]:
                    severity = "high"

                findings.append(SecurityFinding(
                    category="Security Headers",
                    severity=severity,
                    title=f"Missing {info['name']}",
                    description=f"{info['description']}",
                    evidence=f"Header '{header_name}' not present in response",
                    remediation=f"Add header: {header_name}: {info['recommendation']}",
                    cwe_id="CWE-693"
                ))
                Logger.warning(f"Missing header: {header_name}")

        server_header = headers_lower.get('server', '')
        x_powered = headers_lower.get('x-powered-by', '')

        if server_header:
            findings.append(SecurityFinding(
                category="Information Disclosure",
                severity="low",
                title="Server Banner Disclosure",
                description="Server header reveals implementation details.",
                evidence=f"Server: {server_header}",
                remediation="Remove or obfuscate Server header. Use 'Server: WebServer'",
                cwe_id="CWE-200"
            ))

        if x_powered:
            findings.append(SecurityFinding(
                category="Information Disclosure",
                severity="low",
                title="Technology Stack Disclosure",
                description="X-Powered-By reveals backend technology.",
                evidence=f"X-Powered-By: {x_powered}",
                remediation="Remove X-Powered-By header from responses.",
                cwe_id="CWE-200"
            ))

        score_pct = (result["header_score"] / result["max_score"]) * 100 if result["max_score"] > 0 else 0
        Logger.info(f"Security headers score: {result['header_score']}/{result['max_score']} ({score_pct:.1f}%)")

        return result

class XSSScanner:
    @staticmethod
    def scan(url: str, client: HTTPClient, body: str, findings: List[SecurityFinding]) -> Dict:
        Logger.scan("Scanning for XSS vulnerabilities and malicious scripts...")
        result = {
            "malicious_patterns_found": [],
            "xss_test_results": [],
            "dom_sources": [],
            "dom_sinks": [],
            "risk_level": "low"
        }

        for pattern, description in MALICIOUS_PATTERNS:
            matches = re.findall(pattern, body, re.IGNORECASE)
            if matches:
                for match in matches[:3]:
                    result["malicious_patterns_found"].append({
                        "pattern": pattern[:50] + "...",
                        "description": description,
                        "match": str(match)[:100]
                    })

                findings.append(SecurityFinding(
                    category="Malicious Code Injection",
                    severity="critical" if "eval" in description or "document.write" in description else "high",
                    title=f"Potentially Malicious Pattern: {description}",
                    description=f"Detected suspicious pattern associated with {description}.",
                    evidence=f"Pattern matched: {pattern[:60]}...",
                    remediation="Review and sanitize all user inputs. Implement CSP. Audit third-party scripts.",
                    cwe_id="CWE-79",
                    cvss_score=8.8
                ))
                Logger.error(f"MALICIOUS PATTERN: {description}")

        inline_events = re.findall(r'<\w+[^>]*\son\w+\s*=\s*["\'][^"\']*["\']', body, re.IGNORECASE)
        if len(inline_events) > 0:
            result["dom_sinks"].append(f"Found {len(inline_events)} inline event handlers")
            findings.append(SecurityFinding(
                category="Cross-Site Scripting (XSS)",
                severity="medium",
                title="Inline Event Handlers Detected",
                description=f"Found {len(inline_events)} elements with inline event handlers.",
                evidence=f"Examples: {str(inline_events[:2])[:150]}",
                remediation="Move event handling to external JS files. Use addEventListener.",
                cwe_id="CWE-79"
            ))

        js_urls = re.findall(r'href\s*=\s*["\']javascript:[^"\']*["\']', body, re.IGNORECASE)
        if js_urls:
            result["dom_sinks"].append(f"Found {len(js_urls)} javascript: URLs")
            findings.append(SecurityFinding(
                category="Cross-Site Scripting (XSS)",
                severity="medium",
                title="JavaScript Protocol URLs Detected",
                description="javascript: protocol in href can lead to XSS.",
                evidence=f"Count: {len(js_urls)}",
                remediation="Remove javascript: URLs. Use event listeners instead.",
                cwe_id="CWE-79"
            ))

        script_tags = re.findall(r'<script[^>]*>(.*?)</script>', body, re.DOTALL | re.IGNORECASE)
        dangerous_functions = ['eval', 'document.write', 'innerHTML', 'outerHTML', 
                              'document.location', 'window.location', 'setTimeout', 'setInterval']

        for script in script_tags:
            for func in dangerous_functions:
                if func in script.lower():
                    result["dom_sinks"].append(f"Script contains {func}()")
                    if func in ['eval', 'document.write']:
                        findings.append(SecurityFinding(
                            category="Code Injection",
                            severity="high",
                            title=f"Dangerous Function '{func}' in Script",
                            description=f"Use of {func}() can lead to code execution.",
                            evidence=f"Found in script block",
                            remediation=f"Avoid {func}(). Use safer alternatives like textContent.",
                            cwe_id="CWE-94"
                        ))

        parsed = urllib.parse.urlparse(url)
        if parsed.query:
            polyglots = [
                "'\"><img src=x onerror=alert(1)>",
                "javascript:/*--></title></style></textarea></script></xmp><svg/onload=+',calc(1)'+>",
                "\"><svg onload=alert(1)>",
                "'-alert(1)-'"
            ]
            for payload in polyglots:
                test_url = url + urllib.parse.quote(payload)
                status, _, test_body = client.get(test_url)
                if payload in test_body or "alert(1)" in test_body or "calc(1)" in test_body:
                    findings.append(SecurityFinding(
                        category="Cross-Site Scripting (XSS)",
                        severity="high",
                        title="Potential Reflected XSS",
                        description="User input reflected in response without encoding.",
                        evidence=f"Polyglot payload reflected: {payload}",
                        remediation="Encode all output based on context. Use htmlspecialchars().",
                        cwe_id="CWE-79",
                        cvss_score=7.1
                    ))
                    Logger.error("REFLECTED XSS VULNERABILITY DETECTED!")
                    break

        dom_sources = ['location.href', 'location.search', 'location.hash', 
                      'document.URL', 'document.documentURI', 'document.referrer',
                      'window.name', 'document.cookie']
        for source in dom_sources:
            if source in body:
                result["dom_sources"].append(source)

        if result["dom_sources"] and result["dom_sinks"]:
            findings.append(SecurityFinding(
                category="Cross-Site Scripting (XSS)",
                severity="high",
                title="Potential DOM-based XSS",
                description="DOM XSS sources and sinks detected in same page.",
                evidence=f"Sources: {', '.join(result['dom_sources'][:3])}",
                remediation="Sanitize DOM inputs. Avoid innerHTML with user-controlled data.",
                cwe_id="CWE-79",
                cvss_score=6.8
            ))

        if len(result["malicious_patterns_found"]) > 3:
            result["risk_level"] = "critical"
        elif len(result["malicious_patterns_found"]) > 0 or len(result["dom_sinks"]) > 5:
            result["risk_level"] = "high"
        elif len(result["dom_sinks"]) > 0:
            result["risk_level"] = "medium"

        return result

class SQLIScanner:
    SQLI_PAYLOADS = [
        "'", "\"", "OR 1=1", "OR '1'='1'", "' OR '1'='1", "\" OR \"1\"=\"1",
        "admin'--", "') OR ('1'='1", "')) OR (('1'='1", "SLEEP(5)", "WAITFOR DELAY '0:0:5'"
    ]
    
    SQL_ERRORS = [
        "SQL syntax", "mysql_fetch", "PostgreSQL query failed", 
        "Microsoft OLE DB Provider for SQL Server", "Oracle Error", 
        "SQLite3::SQLException", "Dynamic SQL Error", "valid MySQL result"
    ]

    @staticmethod
    def scan(url: str, client: HTTPClient, findings: List[SecurityFinding]) -> Dict:
        Logger.scan("Scanning for SQL Injection (SQLi) vulnerabilities...")
        result = {
            "vulnerable_params": [],
            "risk_level": "low"
        }

        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)

        if not params:
            Logger.info("No URL parameters found for SQLi testing.")
            return result

        for param_name in params:
            Logger.info(f"Testing parameter: {param_name} for Blind & Error-based SQLi")
            is_vulnerable = False
            
            for payload in SQLIScanner.SQLI_PAYLOADS: # Test all payloads
                test_params = params.copy()
                test_params[param_name] = [payload]
                
                query_string = urllib.parse.urlencode(test_params, doseq=True)
                test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{query_string}"
                
                try:
                    import time
                    start_time = time.time()
                    status, _, body = client.get(test_url, timeout=10)
                    response_time = time.time() - start_time
                    
                    # Time-based check
                    if response_time >= 4.5 and any(t in payload for t in ["SLEEP", "DELAY", "pg_sleep"]):
                        is_vulnerable = True
                        result["vulnerable_params"].append({
                            "param": param_name,
                            "payload": payload,
                            "error_matched": "Time-based delay detected"
                        })
                        findings.append(SecurityFinding(
                            category="SQL Injection (Blind)",
                            severity="critical",
                            title=f"Time-based Blind SQLi in Parameter: {param_name}",
                            description=f"Parameter '{param_name}' is vulnerable to time-based blind SQLi.",
                            evidence=f"Response delayed by {response_time:.2f}s for payload '{payload}'",
                            remediation="Use parameterized queries.",
                            cwe_id="CWE-89",
                            cvss_score=9.8
                        ))
                        Logger.error(f"BLIND SQL INJECTION DETECTED: {param_name}")
                        break

                    for error in SQLIScanner.SQL_ERRORS:
                        if error.lower() in body.lower():
                            is_vulnerable = True
                            result["vulnerable_params"].append({
                                "param": param_name,
                                "payload": payload,
                                "error_matched": error
                            })
                            
                            findings.append(SecurityFinding(
                                category="SQL Injection",
                                severity="critical",
                                title=f"SQL Injection Detected in Parameter: {param_name}",
                                description=f"The application appears to be vulnerable to SQL injection through the '{param_name}' parameter.",
                                evidence=f"Error message '{error}' found when injecting payload '{payload}'",
                                remediation="Use parameterized queries or prepared statements. Sanitize all user inputs.",
                                cwe_id="CWE-89",
                                cvss_score=9.8
                            ))
                            Logger.error(f"SQL INJECTION VULNERABILITY DETECTED: {param_name}")
                            break
                    
                    if is_vulnerable: break
                except Exception as e:
                    pass
        
        if result["vulnerable_params"]:
            result["risk_level"] = "critical"
            
        return result

class CMSScanner:
    # A list of common vulnerable WP plugins/themes for demonstration
    VULNERABLE_PLUGINS = {
        "contact-form-7": "Multiple vulnerabilities in older versions (< 5.3.2)",
        "wp-file-manager": "Critical RCE vulnerability (6.0 - 6.8)",
        "elementor": "Stored XSS vulnerabilities in multiple versions",
        "woocommerce": "Potential SQL injection and privilege escalation",
        "wp-rocket": "Information disclosure vulnerabilities",
        "revslider": "Well-known RCE and File Inclusion issues",
        "all-in-one-seo-pack": "Potential XSS and privilege escalation"
    }

    @staticmethod
    def scan(url: str, client: HTTPClient, body: str, findings: List[SecurityFinding]) -> Dict:
        Logger.scan("Analyzing WordPress specific security risks...")
        result = {
            "plugins_detected": [],
            "vulnerabilities_found": []
        }

        # Detect plugins from /wp-content/plugins/path
        plugin_matches = re.findall(r'wp-content/plugins/([^/\s\'">]+)', body)
        detected_plugins = list(set(plugin_matches))
        
        for plugin in detected_plugins:
            result["plugins_detected"].append(plugin)
            if plugin in CMSScanner.VULNERABLE_PLUGINS:
                issue = CMSScanner.VULNERABLE_PLUGINS[plugin]
                result["vulnerabilities_found"].append({"plugin": plugin, "issue": issue})
                
                findings.append(SecurityFinding(
                    category="CMS Security",
                    severity="high",
                    title=f"Potentially Vulnerable Plugin: {plugin}",
                    description=f"Detected a plugin with known historical vulnerabilities: {plugin}.",
                    evidence=f"Plugin path found: /wp-content/plugins/{plugin}",
                    remediation=f"Ensure {plugin} is updated to the latest version or replaced with a secure alternative. Details: {issue}",
                    cwe_id="CWE-1104",
                    cvss_score=8.1
                ))
                Logger.warning(f"VULNERABLE PLUGIN DETECTED: {plugin}")

        if detected_plugins:
            Logger.info(f"Detected {len(detected_plugins)} WordPress plugins.")
            
        # New: WP User Enum and XML-RPC checks
        parsed_target = urllib.parse.urlparse(url)
        base_url = f"{parsed_target.scheme}://{parsed_target.netloc}"
        
        Logger.scan("Executing advanced WordPress API & Brute-force checks...")
        try:
            status, _, _ = client.get(base_url + "/?author=1", allow_redirects=False)
            if status in [301, 302]:
                Logger.warning("WORDPRESS USER ENUMERATION VULNERABILITY DETECTED (/?author=1)")
                result["vulnerabilities_found"].append({"plugin": "Core", "issue": "User Enumeration via ?author=1"})
                findings.append(SecurityFinding(
                    category="Information Disclosure", severity="medium",
                    title="WordPress User Enumeration", description="Admin username exposed via author query.",
                    evidence="/?author=1 redirects to username", remediation="Block ?author= scans in WAF/functions.php.", cwe_id="CWE-200"
                ))
            
            status, _, test_body = client.get(base_url + "/wp-json/wp/v2/users")
            if status == 200 and '"slug":' in test_body and '"name":' in test_body:
                Logger.warning("WORDPRESS REST API USER LEAK DETECTED (/wp-json/wp/v2/users)")
                result["vulnerabilities_found"].append({"plugin": "Core API", "issue": "User Enum via REST API"})
                findings.append(SecurityFinding(
                    category="Information Disclosure", severity="high",
                    title="WordPress REST API User Leak", description="WP REST API exposes user data.",
                    evidence="HTTP 200 on /wp-json/wp/v2/users", remediation="Disable users endpoint for unauthenticated users.", cwe_id="CWE-200", cvss_score=5.3
                ))
                
            status, _, test_body = client.post(base_url + "/xmlrpc.php", data="")
            if status == 200 and "XML-RPC server accepts POST" in test_body:
                 Logger.warning("XML-RPC INTERFACE ENABLED (BRUTE-FORCE RISK)")
                 result["vulnerabilities_found"].append({"plugin": "Core", "issue": "XML-RPC enabled"})
                 findings.append(SecurityFinding(
                    category="Authentication Bypass / DoS", severity="high",
                    title="XML-RPC Interface Enabled", description="XML-RPC allows brute-force and DDoS.",
                    evidence="XML-RPC server accepts POST requests", remediation="Disable XML-RPC if not actively used.", cwe_id="CWE-307", cvss_score=7.5
                ))
        except Exception:
            pass
            
        return result

class SecretScanner:
    SECRET_PATTERNS = {
        "Google API Key": r'AIza[0-9A-Za-z-_]{35}',
        "AWS Access Key": r'(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}',
        "Stripe Standard API": r'sk_live_[0-9a-zA-Z]{24}',
        "Stripe Restricted API": r'rk_live_[0-9a-zA-Z]{24}',
        "GitHub Token": r'(ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36}',
        "Slack Token": r'xox[baprs]-[0-9]{12}-[0-9]{12}-[a-zA-Z0-9]{24}',
        "RSA Private Key": r'-----BEGIN (RSA|OPENSSH|DSA|EC) PRIVATE KEY-----',
        "JSON Web Token (JWT)": r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}'
    }

    @staticmethod
    def scan(url: str, client: HTTPClient, body: str, findings: List[SecurityFinding]) -> Dict:
        Logger.scan("Scanning for exposed secrets and API keys in JS files...")
        result = {
            "secrets_found": [],
            "js_files_scanned": 0
        }

        # Find JS files
        js_files = re.findall(r'src\s*=\s*["\']([^"\']+\.js[^"\']*)["\']', body)
        base_url = "/".join(url.split("/")[:3])

        for js_path in list(set(js_files))[:10]: # Scan top 10 JS files to be efficient
            if not js_path.startswith("http"):
                js_url = base_url + ("/" if not js_path.startswith("/") else "") + js_path
            else:
                js_url = js_path

            try:
                status, _, js_content = client.get(js_url)
                if status == 200:
                    result["js_files_scanned"] += 1
                    for name, pattern in SecretScanner.SECRET_PATTERNS.items():
                        matches = re.findall(pattern, js_content)
                        if matches:
                            for match in list(set(matches)):
                                secret_val = match if isinstance(match, str) else match[0]
                                result["secrets_found"].append({"type": name, "file": js_url})
                                
                                findings.append(SecurityFinding(
                                    category="Sensitive Data Exposure",
                                    severity="high" if "Key" in name or "Secret" in name else "medium",
                                    title=f"Potential {name} Exposure",
                                    description=f"A sensitive string matching the pattern for {name} was found in a JavaScript file.",
                                    evidence=f"File: {js_url} | Fragment: {str(secret_val)[:15]}...",
                                    remediation="Review the JS file and ensure no sensitive credentials or private information is hardcoded.",
                                    cwe_id="CWE-798",
                                    cvss_score=7.5
                                ))
                                Logger.error(f"SENSITIVE DATA EXPOSED: {name} in {js_url}")
            except:
                pass

        return result

class ReconScanner:
    @staticmethod
    def scan(url: str, domain: str, client: HTTPClient, findings: List[SecurityFinding]) -> Dict:
        Logger.scan("Performing reconnaissance...")
        result = {
            "ip_address": get_ip(domain),
            "dns_records": {},
            "open_ports": [],
            "technology_stack": [],
            "sensitive_files": [],
            "http_methods": [],
            "redirect_chain": []
        }

        if DNSPYTHON_AVAILABLE:
            record_types = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA', 'CNAME']
            for rtype in record_types:
                try:
                    answers = dns.resolver.resolve(domain, rtype)
                    result["dns_records"][rtype] = [str(rdata) for rdata in answers]
                except Exception:
                    pass

        common_ports = [80, 443, 8080, 8443, 3000, 5000, 8000, 9000]
        for port in common_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result_code = sock.connect_ex((domain if not is_valid_ip(domain) else domain, port))
                if result_code == 0:
                    result["open_ports"].append(port)
                    if port in [80, 8080, 3000, 5000, 8000]:
                        findings.append(SecurityFinding(
                            category="Network Security",
                            severity="low",
                            title=f"Non-Standard HTTP Port Open: {port}",
                            description=f"Port {port} is accessible and may expose additional services.",
                            evidence=f"Port {port}/tcp open",
                            remediation="Close unnecessary ports or restrict via firewall.",
                            cwe_id="CWE-200"
                        ))
                sock.close()
            except:
                pass

        status, headers, body = client.get(url)
        headers_lower = {k.lower(): v for k, v in headers.items()}

        tech_signatures = {
            "WordPress": (r'/wp-content/|wp-includes|generator.*wordpress', 'meta'),
            "Drupal": (r'Drupal|drupal', 'body'),
            "Joomla": (r'Joomla|joomla', 'body'),
            "React": (r'reactroot|data-reactroot|react-', 'body'),
            "Angular": (r'ng-app|angular|ng-controller', 'body'),
            "jQuery": (r'jquery[.\d]*\.js', 'body'),
            "Bootstrap": (r'bootstrap[.\d]*\.css|bootstrap[.\d]*\.js', 'body'),
            "PHP": (r'\.php[^\w]|X-Powered-By.*PHP', 'header'),
            "Nginx": (r'nginx[/\d]*', 'header'),
            "Apache": (r'Apache[/\d]*', 'header'),
            "IIS": (r'Microsoft-IIS', 'header'),
            "Cloudflare": (r'cloudflare', 'header'),
            "AWS": (r'aws|amazonaws', 'header'),
            "Express.js": (r'X-Powered-By.*Express', 'header'),
            "Django": (r'csrftoken|django', 'body'),
            "Laravel": (r'laravel_session', 'header'),
            "Shopify": (r'shopify', 'body'),
            "Wix": (r'wix', 'body'),
            "Next.js": (r'__NEXT_DATA__', 'body'),
            "Nuxt.js": (r'__NUXT__', 'body'),
        }

        for tech, (pattern, source) in tech_signatures.items():
            found = False
            if source == 'header':
                found = bool(re.search(pattern, str(headers), re.IGNORECASE))
            elif source == 'body':
                found = bool(re.search(pattern, body, re.IGNORECASE))
            elif source == 'meta':
                found = bool(re.search(pattern, body, re.IGNORECASE))

            if found and tech not in result["technology_stack"]:
                result["technology_stack"].append(tech)

        if result["technology_stack"]:
            Logger.info(f"Detected technologies: {', '.join(result['technology_stack'][:5])}")

        parsed_target = urllib.parse.urlparse(url)
        base_url = f"{parsed_target.scheme}://{parsed_target.netloc}"
        
        # --- Baseline 404 Check ---
        baseline_200_length = -1
        try:
            import uuid
            random_path = f"/{uuid.uuid4().hex[:12]}_not_exist"
            status_404, _, body_404 = client.get(base_url + random_path, allow_redirects=False)
            if status_404 == 200:
                baseline_200_length = len(body_404)
        except Exception:
            pass

        for path in SENSITIVE_PATHS:
            test_url = base_url + path
            try:
                status, _, test_body = client.get(test_url, allow_redirects=False)
                if status == 200:
                    # False Positive check: If it matches the baseline 404 length, ignore it
                    if baseline_200_length != -1 and abs(len(test_body) - baseline_200_length) < 50:
                        continue
                        
                    result["sensitive_files"].append({"path": path, "status": status})
                    severity = "high" if any(x in path for x in ['.env', 'config', 'wp-config', 'sql', 'dump']) else "medium"

                    findings.append(SecurityFinding(
                        category="Sensitive Data Exposure",
                        severity=severity,
                        title=f"Exposed Sensitive Path: {path}",
                        description=f"Sensitive file or directory accessible: {path}",
                        evidence=f"HTTP {status} on {test_url}",
                        remediation="Restrict access, remove file, or add authentication.",
                        cwe_id="CWE-200",
                        cvss_score=7.5 if severity == "high" else 5.3
                    ))
                    Logger.error(f"SENSITIVE FILE EXPOSED: {path}")
            except:
                pass

        options_status, allowed = client.options(url)
        if options_status > 0:
            result["http_methods"] = allowed
            dangerous = [m for m in allowed if m.upper() in DANGEROUS_METHODS]
            if dangerous:
                findings.append(SecurityFinding(
                    category="Web Server Configuration",
                    severity="medium",
                    title="Dangerous HTTP Methods Enabled",
                    description=f"Server allows potentially dangerous methods: {', '.join(dangerous)}",
                    evidence=f"OPTIONS response: Allow: {', '.join(allowed)}",
                    remediation="Disable PUT, DELETE, TRACE unless required. Use web application firewall.",
                    cwe_id="CWE-650",
                    cvss_score=5.8
                ))
                Logger.warning(f"Dangerous HTTP methods: {dangerous}")

        if REQUESTS_AVAILABLE:
            try:
                resp = requests.request('TRACE', url, timeout=5)
                if resp.status_code == 200:
                    findings.append(SecurityFinding(
                        category="Web Server Configuration",
                        severity="high",
                        title="HTTP TRACE Enabled (Cross-Site Tracing)",
                        description="TRACE method allows XST attacks to bypass HttpOnly cookie protections.",
                        evidence="TRACE request returned 200 OK",
                        remediation="Disable TRACE method in web server configuration.",
                        cwe_id="CWE-693",
                        cvss_score=6.8
                    ))
                    Logger.error("TRACE method enabled - XST vulnerability!")
            except:
                pass

        return result

class CookieScanner:
    @staticmethod
    def scan(headers: Dict, findings: List[SecurityFinding]) -> List[Dict]:
        Logger.scan("Analyzing cookie security...")
        cookies = []

        set_cookie = headers.get('Set-Cookie', '')
        if not set_cookie:
            set_cookie = headers.get('set-cookie', '')

        if set_cookie:
            cookie_list = [set_cookie] if isinstance(set_cookie, str) else set_cookie

            for cookie in cookie_list:
                cookie_info = {
                    "raw": cookie[:200],
                    "has_secure": "Secure" in cookie,
                    "has_httponly": "HttpOnly" in cookie,
                    "has_samesite": "SameSite" in cookie,
                    "samesite_value": "",
                    "has_path": "Path=" in cookie,
                    "has_domain": "Domain=" in cookie,
                    "issues": []
                }

                if not cookie_info["has_secure"]:
                    cookie_info["issues"].append("Missing Secure flag")
                    findings.append(SecurityFinding(
                        category="Session Management",
                        severity="medium",
                        title="Cookie Missing Secure Flag",
                        description="Cookie transmitted over both HTTP and HTTPS connections.",
                        evidence=f"Cookie: {cookie[:80]}...",
                        remediation="Add Secure flag to Set-Cookie header.",
                        cwe_id="CWE-614",
                        cvss_score=5.3
                    ))

                if not cookie_info["has_httponly"]:
                    cookie_info["issues"].append("Missing HttpOnly flag")
                    findings.append(SecurityFinding(
                        category="Session Management",
                        severity="medium",
                        title="Cookie Missing HttpOnly Flag",
                        description="Cookie accessible via JavaScript, increasing XSS impact.",
                        evidence=f"Cookie: {cookie[:80]}...",
                        remediation="Add HttpOnly flag to prevent JavaScript access.",
                        cwe_id="CWE-1004",
                        cvss_score=5.3
                    ))

                if not cookie_info["has_samesite"]:
                    cookie_info["issues"].append("Missing SameSite attribute")
                    findings.append(SecurityFinding(
                        category="Session Management",
                        severity="low",
                        title="Cookie Missing SameSite Attribute",
                        description="Cookie vulnerable to CSRF attacks.",
                        evidence=f"Cookie: {cookie[:80]}...",
                        remediation="Add SameSite=Strict or SameSite=Lax.",
                        cwe_id="CWE-1275",
                        cvss_score=4.3
                    ))
                else:
                    match = re.search(r'SameSite=(\w+)', cookie, re.IGNORECASE)
                    if match:
                        cookie_info["samesite_value"] = match.group(1)
                        if cookie_info["samesite_value"].lower() == "none":
                            if not cookie_info["has_secure"]:
                                findings.append(SecurityFinding(
                                    category="Session Management",
                                    severity="high",
                                    title="SameSite=None Without Secure",
                                    description="SameSite=None requires Secure flag. Chrome rejects this cookie.",
                                    evidence=f"Cookie: {cookie[:80]}...",
                                    remediation="Add Secure flag or change to SameSite=Lax/Strict.",
                                    cwe_id="CWE-1275"
                                ))

                cookies.append(cookie_info)

        return cookies

class ReportGenerator:
    """
    Modular Reporting Engine.
    Supports template-based report assembly (SECURITY, SEO, FULL).
    """
    
    TEMPLATES = {
        "SECURITY": [
            "header", "summary", "target_info", "ssl", "headers", 
            "xss", "sqli", "cms", "secrets", "cookies", "sensitive_files",
            "http_methods", "findings", "recommendations", "compliance", "footer"
        ],
        "SEO": [
            "header", "seo_summary", "target_info", "seo_audit", 
            "recommendations", "footer"
        ],
        "FULL": [
            "header", "summary", "seo_summary", "target_info", "ssl", "headers", 
            "xss", "sqli", "cms", "secrets", "seo_audit", "tech_stack",
            "cookies", "asset_inventory", "sensitive_files", "http_methods", 
            "findings", "recommendations", "compliance", "footer"
        ],
        "COMPLIANCE": [
            "header", "compliance_summary", "iso_details", "soc2_details", 
            "gap_analysis", "footer"
        ]
    }

    @staticmethod
    def generate(template_type: str, data: Dict) -> str:
        if template_type not in ReportGenerator.TEMPLATES:
            template_type = "FULL"
        
        # Ensure compliance results are available
        if 'compliance_results' not in data:
            # Need risk_rating for some compliance checks
            if 'risk_rating' not in data:
                findings = data.get('findings_objs') or data.get('findings', [])
                data['risk_rating'], _, _, _, _ = ReportGenerator._calculate_risk(findings)
            data['compliance_results'] = ReportGenerator._evaluate_compliance(data)
            
        md = []
        modules = ReportGenerator.TEMPLATES[template_type]
        
        for mod_id in modules:
            method_name = f"_gen_{mod_id}"
            if hasattr(ReportGenerator, method_name):
                method = getattr(ReportGenerator, method_name)
                # Pass template_type to some modules that need filtering
                if mod_id in ["summary", "recommendations"]:
                    md.extend(method(data, template_type))
                else:
                    md.extend(method(data))
        
        return "\n".join(md)

    @staticmethod
    def _evaluate_compliance(data):
        results = {}
        for key, config in COMPLIANCE_MAP.items():
            try:
                is_pass = config["check"](data)
                results[key] = {
                    "id": config["id"],
                    "std": config["std"],
                    "name": config["name"],
                    "desc": config["desc"],
                    "status": "PASS" if is_pass else "FAIL",
                    "evidence": config["evidence"](data)
                }
            except Exception as e:
                results[key] = {
                    "id": config["id"], "std": config["std"], "name": config["name"],
                    "desc": config["desc"], "status": "FAIL", "evidence": f"Error during check: {str(e)}"
                }
        return results

    @staticmethod
    def _gen_iso_details(data):
        return ReportGenerator._gen_compliance_details(data, "ISO 27001")

    @staticmethod
    def _gen_soc2_details(data):
        return ReportGenerator._gen_compliance_details(data, "SOC 2")

    @staticmethod
    def _calculate_risk(findings, filter_type=None):
        risk_score = 0
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        
        # Filter findings if needed (e.g., only show security findings in security report)
        filtered = findings
        if filter_type == "SEO":
            filtered = [f for f in findings if f.category == "SEO"]
        elif filter_type == "SECURITY":
            filtered = [f for f in findings if f.category != "SEO"]

        for finding in filtered:
            # Handle both objects (CLI/Internal) and dicts (API/JSON)
            severity = finding.severity if hasattr(finding, 'severity') else finding.get('severity', 'info')
            risk_score += RISK_WEIGHTS.get(severity, 0)
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
        max_possible = len(filtered) * 10 if filtered else 1
        risk_percentage = (risk_score / max_possible) * 100 if max_possible > 0 else 0
        
        risk_rating = "INFORMATIONAL"
        if risk_percentage >= 70 or severity_counts["critical"] > 0: risk_rating = "CRITICAL"
        elif risk_percentage >= 50 or severity_counts["high"] > 0: risk_rating = "HIGH"
        elif risk_percentage >= 30 or severity_counts["medium"] > 3: risk_rating = "MEDIUM"
        elif risk_percentage >= 10: risk_rating = "LOW"
        
        return risk_rating, risk_score, max_possible, risk_percentage, severity_counts

    @staticmethod
    def _gen_header(data):
        target = data.get('target', 'Unknown')
        findings = data.get('findings_objs') or data.get('findings', [])
        risk_rating, risk_score, max_p, risk_p, _ = ReportGenerator._calculate_risk(findings)
        
        md = [
            f"# {SCANNER_NAME} - Assessment Report",
            "",
            "---",
            "",
            "## Executive Summary",
            "",
            "| Field | Value |",
            "|-------|-------|",
            f"| **Target** | `{target}` |",
            f"| **Scan Date** | {timestamp()} |",
            f"| **Scanner Version** | {VERSION} |",
            f"| **Scan Type** | Automated Web Security Assessment |",
            f"| **Risk Rating** | **{risk_rating}** |",
            f"| **Risk Score** | {risk_score}/{max_p} ({risk_p:.1f}%) |",
            f"| **Total Findings** | {len(findings)} |",
            ""
        ]
        return md

    @staticmethod
    def _gen_summary(data, template_type):
        findings = data.get('findings_objs') or data.get('findings', [])
        risk_rating, _, _, _, severity_counts = ReportGenerator._calculate_risk(findings)
        
        md = ["### Severity Distribution", "", "| Severity | Count |", "|----------|-------|"]
        for sev in ["critical", "high", "medium", "low", "info"]:
            md.append(f"| {sev.upper()} | {severity_counts.get(sev, 0)} |")
        md.append("")

        if risk_rating in ["CRITICAL", "HIGH"]:
            md.append("> **WARNING:** This website has significant security weaknesses that should be addressed immediately.")
            md.append("")

        md.append("### 📋 Executive Assessment Checklist")
        md.append("")
        md.append("| Audit Area | Status | Overview | Dev Advisor Recommendation |")
        md.append("|------------|--------|----------|----------------------------|")
        
        checklist = []
        if template_type in ["SECURITY", "FULL"]:
            ssl_res = data.get('ssl', {})
            ssl_ok = ssl_res.get('certificate_valid', False)
            checklist.append(("SSL/TLS Security", ssl_ok, "Valid certificate" if ssl_ok else "Invalid/Expired cert", "Enforce strict HTTPS & auto-renewal."))
            
            headers_res = data.get('headers', {})
            headers_ok = headers_res.get('header_score', 0) >= 60
            checklist.append(("Security Headers", headers_ok, f"Score: {headers_res.get('header_score', 0)}/100", "Implement CSP, HSTS, and X-Frame-Options."))
            
            xss_res = data.get('xss', {})
            xss_ok = xss_res.get('risk_level', 'low') == 'low'
            checklist.append(("XSS Protection", xss_ok, "No direct XSS found" if xss_ok else "XSS vectors detected", "Sanitize all inputs, encode outputs."))
            
            sqli_res = data.get('sqli', {})
            sqli_ok = sqli_res.get('risk_level', 'low') == 'low' if sqli_res else True
            checklist.append(("SQL Injection", sqli_ok, "No SQLi found" if sqli_ok else "SQLi detected", "Use parameterized queries/ORMs."))
            
            cms_res = data.get('cms', {})
            cms_ok = len(cms_res.get('vulnerabilities_found', [])) == 0 if cms_res else True
            checklist.append(("WordPress Security", cms_ok, "Safe" if cms_ok else f"{len(cms_res.get('vulnerabilities_found', []))} issues found", "Keep core/plugins updated, restrict XML-RPC."))
            
            secret_res = data.get('secrets', {})
            secrets_ok = len(secret_res.get('secrets_found', [])) == 0 if secret_res else True
            checklist.append(("Data Leakage", secrets_ok, "Safe" if secrets_ok else "Secrets exposed", "Remove hardcoded API keys from frontend."))

        if template_type in ["SEO", "FULL"]:
            seo_res = data.get('seo')
            seo_ok = seo_res.get('score', 0) >= 80 if seo_res else True
            seo_text = f"Score: {seo_res.get('score', 0)}/100" if seo_res else "N/A"
            checklist.append(("SEO Standards", seo_ok, seo_text, "Optimize Meta, Headings, and JSON-LD."))

        for cat, ok, details, advice in checklist:
            status_icon = "✅ **PASS**" if ok else "❌ **FAIL**"
            md.append(f"| **{cat}** | {status_icon} | {details} | *{advice}* |")
        
        md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_seo_summary(data):
        seo_res = data.get('seo', {})
        score = seo_res.get('score', 0)
        md = [
            "### 📈 SEO Executive Overview",
            "",
            f"**Overall SEO Score: {score}/100**",
            "",
            "This report focuses on search engine optimization and content discoverability.",
            "",
            "---"
        ]
        return md

    @staticmethod
    def _gen_target_info(data):
        recon = data.get('recon', {})
        md = [
            "## Target Information",
            "",
            "### Network Profile",
            "",
            "| Property | Value |",
            "|----------|-------|",
            f"| Domain | {get_domain(data.get('target', ''))} |",
            f"| IP Address | {recon.get('ip_address', 'N/A')} |",
            f"| DNS Records | {len(recon.get('dns_records', {}))} types resolved |",
            f"| Open Ports | {', '.join(map(str, recon.get('open_ports', []))) or 'None detected'} |",
            "",
            "---"
        ]
        return md

    @staticmethod
    def _gen_ssl(data):
        ssl_res = data.get('ssl', {})
        md = [
            "## SSL/TLS Analysis",
            "",
            "| Property | Value |",
            "|----------|-------|",
            f"| Certificate Valid | {'Yes' if ssl_res.get('certificate_valid') else 'No'} |",
            f"| Protocol | {ssl_res.get('protocol_version', 'N/A')} |",
            f"| Cipher Suite | {ssl_res.get('cipher_suite', 'N/A')} |",
            f"| Issuer | {str(ssl_res.get('issuer', 'N/A'))[:80]} |",
            f"| Days Until Expiry | {ssl_res.get('days_remaining', 'N/A')} |",
            f"| TLS 1.2 Support | {'Yes' if ssl_res.get('supports_tls_1_2') else 'No'} |",
            f"| TLS 1.3 Support | {'Yes' if ssl_res.get('supports_tls_1_3') else 'No'} |",
            "",
            "---"
        ]
        return md

    @staticmethod
    def _gen_headers(data):
        h_res = data.get('headers', {})
        score = h_res.get('header_score', 0)
        max_s = h_res.get('max_score', 1)
        pct = (score / max_s) * 100 if max_s > 0 else 0
        md = ["## Security Headers Assessment", "", f"**Score: {score}/{max_s} ({pct:.1f}%)**", ""]
        if h_res.get('headers_present'):
            md.append("### Present Headers")
            md.append("")
            md.append("| Header | Value |")
            md.append("|--------|-------|")
            for h, v in h_res['headers_present'].items():
                val = str(v)[:80] + ("..." if len(str(v)) > 80 else "")
                md.append(f"| `{h}` | `{val}` |")
            md.append("")
            
        if h_res.get('headers_missing'):
            md.append("### Missing Headers")
            md.append("")
            md.append("| Header | Recommendation |")
            md.append("|--------|----------------|")
            for h in h_res['headers_missing']:
                rec = SECURITY_HEADERS.get(h, {}).get('recommendation', 'Add this header')
                md.append(f"| `{h}` | {rec} |")
            md.append("")

        md.append("---")
        return md

    @staticmethod
    def _gen_xss(data):
        xss = data.get('xss', {})
        md = [
            "## Cross-Site Scripting (XSS) and Script Analysis",
            "",
            f"**Risk Level: {xss.get('risk_level', 'unknown').upper()}**",
            ""
        ]
        if xss.get('malicious_patterns_found'):
            md.append("### Potentially Malicious Patterns Detected")
            md.append("")
            md.append("| Pattern | Description | Evidence |")
            md.append("|---------|-------------|----------|")
            for p in xss['malicious_patterns_found'][:10]:
                md.append(f"| `{p['pattern']}` | {p['description']} | `{p['match'][:60]}...` |")
            md.append("")

        if xss.get('dom_sources'):
            md.append("### DOM XSS Sources")
            md.append("")
            for source in xss['dom_sources']:
                md.append(f"- `{source}`")
            md.append("")

        if xss.get('dom_sinks'):
            md.append("### DOM XSS Sinks")
            md.append("")
            for sink in list(set(xss['dom_sinks']))[:10]:
                md.append(f"- {sink}")
            md.append("")

        md.append("---")
        return md

    @staticmethod
    def _gen_sqli(data):
        sqli = data.get('sqli', {})
        if not sqli or not sqli.get('vulnerable_params'): return []
        md = [
            "## SQL Injection (SQLi) Analysis",
            "",
            f"**Risk Level: {sqli.get('risk_level', 'unknown').upper()}**",
            "",
            "| Parameter | Payload | Error Detected |",
            "|-----------|---------|----------------|"
        ]
        for p in sqli['vulnerable_params']:
            md.append(f"| `{p['param']}` | `{p['payload']}` | `{p['error_matched']}` |")
        md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_cms(data):
        cms = data.get('cms', {})
        if not cms: return []
        md = ["## CMS (WordPress) Analysis", "", f"**Plugins Detected:** {len(cms.get('plugins_detected', []))}", ""]
        if cms.get('vulnerabilities_found'):
            md.append("| Plugin | Issue |")
            md.append("|--------|-------|")
            for v in cms['vulnerabilities_found']:
                md.append(f"| `{v['plugin']}` | {v['issue']} |")
        md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_secrets(data):
        sec = data.get('secrets', {})
        if not sec or not sec.get('secrets_found'): return []
        md = [
            "## Sensitive Data & Secrets Exposure",
            "",
            f"**JS Files Scanned:** {sec.get('js_files_scanned', 0)}",
            "",
            "| Type | Source File |",
            "|------|-------------|"
        ]
        for s in sec['secrets_found']:
            md.append(f"| **{s['type']}** | `{s['file'].split('/')[-1]}` |")
        md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_seo_audit(data):
        seo = data.get('seo', {})
        if not seo: return []
        md = [
            f"## 📈 SEO Performance Audit (v{seo.get('version', '2.0')})",
            "",
            f"**Score: {seo.get('score', 0)}/100**",
            "",
            "| Check | Status | Impact | Description |",
            "|-------|--------|--------|-------------|"
        ]
        for f in seo.get('findings', []):
            icon = "✅" if f['status'] == "PASS" else ("⚠️" if f['status'] == "WARN" else "❌")
            md.append(f"| {f['title']} | {icon} {f['status']} | {f['impact']} | {f['description']} |")
        
        if seo.get('metadata'):
            md.append("")
            md.append("### Metadata Details")
            md.append(f"- **Title:** {seo['metadata'].get('title', 'N/A')}")
            md.append(f"- **Description:** {seo['metadata'].get('description', 'N/A')}")
        
        md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_tech_stack(data):
        recon = data.get('recon', {})
        if not recon.get('technology_stack'): return []
        md = ["## Technology Stack Detection", "", "| Technology | Confidence |", "|------------|------------|"]
        for tech in recon['technology_stack']:
            md.append(f"| {tech} | High |")
        md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_cookies(data):
        cookies = data.get('cookies', [])
        if not cookies: return []
        md = ["## Cookie Security Analysis", ""]
        for i, cookie in enumerate(cookies, 1):
            md.append(f"### Cookie #{i}")
            md.append("")
            md.append(f"- **Raw:** `{cookie['raw']}`")
            md.append(f"- **Secure:** {'Yes' if cookie['has_secure'] else 'No'}")
            md.append(f"- **HttpOnly:** {'Yes' if cookie['has_httponly'] else 'No'}")
            md.append(f"- **SameSite:** {cookie['samesite_value'] or 'Not set'}")
            md.append(f"- **Issues:** {', '.join(cookie['issues']) if cookie['issues'] else 'None'}")
            md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_sensitive_files(data):
        recon = data.get('recon', {})
        if not recon.get('sensitive_files'): return []
        md = [
            "## Sensitive File Exposure",
            "",
            "| Path | Status | Risk |",
            "|------|--------|------|"
        ]
        for sf in recon['sensitive_files']:
            md.append(f"| `{sf['path']}` | HTTP {sf['status']} | HIGH |")
        md.append("")
        md.append("---")
        return md
    @staticmethod
    def _gen_asset_inventory(data):
        assets = data.get('asset_map', {})
        if not assets: return []
        
        md = [
            "## 🗂 Asset Inventory & Architecture",
            "",
            "A deep crawl was performed to map the website's technical structure.",
            "",
            "### Summary of Discovered Assets",
            "",
            f"| Asset Type | Count | Status |",
            f"|------------|-------|--------|",
            f"| **Internal Pages** | {len(assets.get('pages', []))} | Tracked |",
            f"| **Javascript Files** | {len(assets.get('scripts', []))} | Analyzed |",
            f"| **Images & Media** | {len(assets.get('images', []))} | Logged |",
            f"| **External Domains** | {len(assets.get('external', []))} | Monitored |",
            f"| **Broken Links (404)** | {len(assets.get('broken', []))} | **ACTION REQUIRED** |",
            "",
            "---"
        ]
        return md

    @staticmethod
    def _gen_compliance_summary(data):
        results = data.get('compliance_results', {})
        total = len(results)
        passed = sum(1 for r in results.values() if r['status'] == "PASS")
        score = (passed / total) * 100 if total > 0 else 0
        
        md = [
            "## Compliance Readiness Overview",
            "",
            f"**Audit Readiness Score: {score:.1f}%** ({passed}/{total} Controls Met)",
            "",
            "> [!NOTE]",
            "> This report evaluates technical controls that can be automated via scanning. Full compliance requires manual audit of policies and human processes.",
            "",
            "---"
        ]
        return md

    @staticmethod
    def _gen_compliance_details(data, standard):
        results = data.get('compliance_results', {})
        relevant = {k: v for k, v in results.items() if v['std'] == standard}
        if not relevant: return []
        
        md = [
            f"## {standard} Assessment Details",
            "",
            "| ID | Name | Status | Evidence |",
            "|----|------|--------|----------|"
        ]
        for cid, r in relevant.items():
            icon = "✅ PASS" if r['status'] == "PASS" else "❌ FAIL"
            md.append(f"| {r['id']} | {r['name']} | {icon} | {r['evidence']} |")
        
        md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_gap_analysis(data):
        results = data.get('compliance_results', {})
        failed = {k: v for k, v in results.items() if v['status'] == "FAIL"}
        if not failed:
            return ["## Gap Analysis", "", "✅ No critical gaps found in automated technical controls.", "", "---"]
            
        md = ["## Gap Analysis — Action Required", ""]
        for cid, r in failed.items():
            md.append(f"### {r['std']} {r['id']}: {r['name']}")
            md.append(f"**Issue:** {r['evidence']}")
            md.append(f"**Description:** {r['desc']}")
            md.append("")
        
        md.append("---")
        return md

    @staticmethod
    def _gen_http_methods(data):
        recon = data.get('recon', {})
        if not recon.get('http_methods'): return []
        md = ["## Allowed HTTP Methods", "", f"**Methods:** {', '.join(recon['http_methods'])}", ""]
        dangerous = [m for m in recon['http_methods'] if m.upper() in DANGEROUS_METHODS]
        if dangerous:
            md.append(f"> **Dangerous methods enabled:** {', '.join(dangerous)}")
            md.append("")
        md.append("---")
        return md

    @staticmethod
    def _gen_findings(data):
        findings = data.get('findings_objs') or data.get('findings', [])
        if not findings: return []
        md = ["## Detailed Security Findings", ""]
        
        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        
        def get_sev(f): return f.severity if hasattr(f, 'severity') else f.get('severity', 'info')
        sorted_findings = sorted(findings, key=lambda x: severity_order.get(get_sev(x), 5))

        for i, f in enumerate(sorted_findings, 1):
            title = f.title if hasattr(f, 'title') else f.get('title', 'N/A')
            severity = get_sev(f)
            category = f.category if hasattr(f, 'category') else f.get('category', 'N/A')
            cvss = f.cvss_score if hasattr(f, 'cvss_score') else f.get('cvss_score')
            cwe = f.cwe_id if hasattr(f, 'cwe_id') else f.get('cwe_id', 'N/A')
            ts = f.timestamp if hasattr(f, 'timestamp') else f.get('timestamp', 'N/A')
            desc = f.description if hasattr(f, 'description') else f.get('description', 'N/A')
            evidence = f.evidence if hasattr(f, 'evidence') else f.get('evidence')
            rem = f.remediation if hasattr(f, 'remediation') else f.get('remediation', 'N/A')
            
            md.append(f"### FINDING-{i:03d}: {title}")
            md.append("")
            md.append(f"| Field | Value |")
            md.append(f"|-------|-------|")
            md.append(f"| **Severity** | {severity.upper()} |")
            md.append(f"| **Category** | {category} |")
            if cvss: md.append(f"| **CVSS Score** | {cvss} |")
            if cwe: md.append(f"| **CWE ID** | {cwe} |")
            md.append(f"| **Timestamp** | {ts} |")
            md.append("")
            md.append(f"**Description:** {desc}")
            md.append("")
            if evidence:
                md.append(f"**Evidence:** `{evidence}`")
                md.append("")
            if rem:
                md.append(f"**Remediation:** {rem}")
                md.append("")
            md.append("---")
            md.append("")

        return md

    @staticmethod
    def _gen_recommendations(data, template_type):
        findings = data.get('findings_objs') or data.get('findings', [])
        md = ["## Priority Recommendations", ""]
        
        def get_sev(f): return f.severity if hasattr(f, 'severity') else f.get('severity', 'info')
        def get_title(f): return f.title if hasattr(f, 'title') else f.get('title', 'N/A')
        def get_rem(f): return f.remediation if hasattr(f, 'remediation') else f.get('remediation', 'N/A')
        
        critical_high = [f for f in findings if get_sev(f) in ['critical', 'high']]
        if critical_high:
            md.append("### Immediate Action Required (Critical/High)")
            md.append("")
            for f in critical_high[:10]:
                md.append(f"- [ ] **{get_title(f)}**: {get_rem(f)[:120]}...")
            md.append("")

        medium = [f for f in findings if get_sev(f) == 'medium']
        if medium:
            md.append("### Short-term Actions (Medium)")
            md.append("")
            for f in medium[:10]:
                md.append(f"- [ ] **{get_title(f)}**: {get_rem(f)[:120]}...")
            md.append("")

        low = [f for f in findings if get_sev(f) == 'low']
        if low:
            md.append("### Best Practices (Low/Info)")
            md.append("")
            for f in low[:10]:
                md.append(f"- [ ] **{get_title(f)}**: {get_rem(f)[:120]}...")
            md.append("")

        md.append("---")
        return md

    @staticmethod
    def _gen_compliance(data):
        md = [
            "## Compliance Mapping",
            "",
            "This assessment references the following standards:",
            "",
            "- [OWASP Top 10 (2021)](https://owasp.org/Top10/)",
            "- [OWASP Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/)",
            "- [NIST SP 800-115](https://csrc.nist.gov/publications/detail/sp/800-115/final)",
            "- [CWE Top 25](https://cwe.mitre.org/top25/)",
            "- [PCI DSS v4.0](https://www.pcisecuritystandards.org/)",
            "",
            "---"
        ]
        return md

    @staticmethod
    def _gen_footer(data):
        md = [
            "## Disclaimer",
            "> Automated report. Manual verification recommended. Authorized use only.",
            "",
            f"*Generated by {SCANNER_NAME} v{VERSION}*"
        ]
        return md

class WebSecAuditor:
    def __init__(self):
        self.client = HTTPClient(timeout_seconds=15)
        self.findings = []

    def print_banner(self):
        banner = f"""
{'='*64}
                    TINH VO DIGITAL v{VERSION}
           OWASP | NIST | ISO 27001 Compliant Scanner
{'='*64}
        """
        print(banner)

    def run_scan(self, target_input: str):
        try:
            target_url = normalize_url(target_input)
            # SSRF Protection Check
            validate_target_url(target_url)
            domain = get_domain(target_url)
        except ValueError as e:
            Logger.error(f"Security Alert: {e}")
            return None

        Logger.info(f"Starting scan for: {target_url}")
        
        Logger.scan("Phase 1/10: Initial reconnaissance...")
        status, headers, body = self.client.get(target_url)

        if status <= 0:
            Logger.error(f"Cannot connect to target: {body}")
            return None

        Logger.success(f"Target reachable (HTTP {status})")

        Logger.scan("Phase 2/10: SSL/TLS analysis...")
        ssl_result = SSLScanner.scan(domain, self.findings)

        Logger.scan("Phase 3/10: Security headers assessment...")
        header_result = HeaderScanner.scan(target_url, headers, self.findings)

        Logger.scan("Phase 4/10: XSS and script injection analysis...")
        xss_result = XSSScanner.scan(target_url, self.client, body, self.findings)

        Logger.scan("Phase 5/10: SQL Injection (SQLi) analysis...")
        sqli_result = SQLIScanner.scan(target_url, self.client, self.findings)

        Logger.scan("Phase 6/10: CMS (WordPress) plugin analysis...")
        cms_result = CMSScanner.scan(target_url, self.client, body, self.findings)

        Logger.scan("Phase 7/10: Secret and API Key exposure analysis...")
        secret_result = SecretScanner.scan(target_url, self.client, body, self.findings)

        Logger.scan("Phase 8/10: Deep reconnaissance and sensitive path detection...")
        recon_result = ReconScanner.scan(target_url, domain, self.client, self.findings)

        Logger.scan("Phase 9/10: Professional SEO Audit (WordPress Standard)...")
        seo_result = SEOAnalyzer.analyze(target_url, body, headers, client=self.client)

        Logger.scan("Phase 10/10: Analyzing cookie security attributes...")
        cookies = CookieScanner.scan(headers, self.findings)

        Logger.scan("Phase 11/12: Mapping visual assets and deep crawling...")
        mapper = AssetMapper(self.client)
        asset_results, graph_data = mapper.scan(target_url)

        Logger.scan("Phase 12/12: Evaluating ISO 27001 & SOC 2 Compliance...")

        # Internal data for report generation
        report_data = {
            "target": target_url,
            "domain": domain,
            "findings": [f.to_dict() for f in self.findings],
            "findings_objs": self.findings, # Needed for _calculate_risk
            "ssl": ssl_result,
            "headers": header_result,
            "xss": xss_result,
            "sqli": sqli_result,
            "cms": cms_result,
            "secrets": secret_result,
            "recon": recon_result,
            "seo": seo_result,
            "cookies": cookies,
            "asset_map": asset_results,
            "graph_data": graph_data
        }
        
        # Final output for API/CLI (JSON-safe)
        final_results = {k: v for k, v in report_data.items() if k != "findings_objs"}
        
        # Pre-generate reports
        final_results["report_security"] = ReportGenerator.generate("SECURITY", report_data)
        final_results["report_seo"] = ReportGenerator.generate("SEO", report_data)
        final_results["report_full"] = ReportGenerator.generate("FULL", report_data)
        final_results["report_compliance"] = ReportGenerator.generate("COMPLIANCE", report_data)
        
        return final_results

    def run(self):
        self.print_banner()

        print("Enter target website (e.g., example.com):", end=" ")
        target_input = input().strip()

        if not target_input:
            print("[ERROR] No target provided. Exiting.")
            sys.exit(1)

        print(f"\n[LEGAL] You must have explicit authorization to scan this target.")
        print("Unauthorized scanning may violate laws (CFAA, Computer Misuse Act, GDPR, etc.)")
        print(f"\nDo you have written authorization to scan '{target_input}'? (yes/no):", end=" ")
        consent = input().strip().lower()

        if consent not in ['yes', 'y']:
            print("[ABORTED] Scan cancelled. Authorization required.")
            sys.exit(1)

        results = self.run_scan(target_input)
        if not results:
            sys.exit(1)

        # Generate and Save Reports
        report_types = ["SECURITY", "SEO", "FULL"]
        domain_safe = re.sub(r'[^a-zA-Z0-9.-]', '_', results['domain'])
        date_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        
        print(f"\n[REPORT] Generating multi-department reports...")
        
        for rtype in report_types:
            try:
                report_content = ReportGenerator.generate(rtype, results)
                filename = f"websec_report_{domain_safe}_{date_str}_{rtype}.md"
                output_path = os.path.join(os.getcwd(), filename)
                
                with open(output_path, 'w', encoding='utf-8') as f:
                    f.write(report_content)
                print(f"  - {rtype} Report: {filename}")
            except Exception as e:
                print(f"  - [ERROR] Failed to generate {rtype} report: {e}")

        print(f"\n[SUCCESS] All reports saved to: {os.getcwd()}")

        print(f"\n{'='*50}")
        print("              SCAN SUMMARY")
        print(f"{'='*50}")

        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        for sev in ["critical", "high", "medium", "low", "info"]:
            if sev_counts[sev] > 0:
                print(f"  {sev.upper()}: {sev_counts[sev]}")

        print(f"  TOTAL:    {len(self.findings)}")
        print(f"{'='*50}")

        if sev_counts["critical"] > 0 or sev_counts["high"] > 0:
            print(f"\n[URGENT] Critical/High findings detected. Immediate action required!")

        print(f"\n[DONE] Scan completed at {timestamp()}")

if __name__ == "__main__":
    try:
        app = WebSecAuditor()
        app.run()
    except KeyboardInterrupt:
        print("\\n[ABORT] Scan interrupted by user.")
        sys.exit(130)
    except Exception as e:
        print(f"\\n[FATAL] Unexpected error: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
