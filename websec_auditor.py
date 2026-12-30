#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
 TINH VO DIGITAL - Website Security & Risk Assessment Scanner
 Standard: OWASP Top 10 | NIST Cybersecurity Framework | ISO 27001
================================================================================
"""

import sys
import os
import re
import json
import ssl
import socket
import threading
import hashlib
import urllib.parse
import urllib.request
import subprocess
import datetime
import time
import ipaddress
from urllib.error import HTTPError, URLError
from socket import timeout
from typing import Dict, List, Tuple, Optional, Any
from backend.seo_analyzer import SEOAnalyzer
from backend.asset_mapper import AssetMapper
from backend import wp_vulns
from backend.scan_control import ScanCancelled, is_challenge, landing_problem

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

# The product version lives in desktop-app/package.json; the desktop app passes it on
VERSION = os.environ.get("XDSCAN_VERSION", "dev")
SCANNER_NAME = "Tinh Vo Digital"

# Areas a full scan may be unable to test, and why (also translated in the PDF's analyze.js)
COVERAGE_LABELS = {"tls": "Mã hoá kết nối", "injection": "Lỗ hổng chèn mã", "exposure": "Lộ lọt thông tin"}
COVERAGE_REASONS = {
    "unreachable": "không kết nối được cổng HTTPS",
    "no_inputs": "không tìm thấy trang nào nhận tham số",
    "blocked": "website chặn request kiểm thử",
}

RISK_WEIGHTS = {
    "critical": 10,
    "high": 7,
    "medium": 4,
    "low": 2,
    "info": 0
}

# "severity" is the rating when the header is missing (OWASP / Mozilla Observatory practice)
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "medium",
        "name": "HTTP Strict Transport Security (HSTS)",
        "description": "Forces HTTPS connections",
        "recommendation": "max-age=31536000; includeSubDomains; preload"
    },
    "Content-Security-Policy": {
        "severity": "medium",
        "name": "Content Security Policy (CSP)",
        "description": "Mitigates XSS and data injection attacks",
        "recommendation": "default-src 'self'; script-src 'self'; object-src 'none'"
    },
    "X-Content-Type-Options": {
        "severity": "low",
        "name": "X-Content-Type-Options",
        "description": "Prevents MIME type sniffing",
        "recommendation": "nosniff"
    },
    "X-Frame-Options": {
        "severity": "medium",
        "name": "X-Frame-Options",
        "description": "Protects against clickjacking",
        "recommendation": "DENY or SAMEORIGIN"
    },
    "Referrer-Policy": {
        "severity": "low",
        "name": "Referrer-Policy",
        "description": "Controls referrer information leakage",
        "recommendation": "strict-origin-when-cross-origin or no-referrer"
    },
    "Permissions-Policy": {
        "severity": "low",
        "name": "Permissions-Policy",
        "description": "Controls browser features/APIs",
        "recommendation": "camera=(), microphone=(), geolocation=()"
    },
    "Cross-Origin-Embedder-Policy": {
        "severity": "info",
        "name": "Cross-Origin-Embedder-Policy (COEP)",
        "description": "Prevents cross-origin resource loading",
        "recommendation": "require-corp"
    },
    "Cross-Origin-Opener-Policy": {
        "severity": "info",
        "name": "Cross-Origin-Opener-Policy (COOP)",
        "description": "Isolates browsing context",
        "recommendation": "same-origin"
    },
    "Cross-Origin-Resource-Policy": {
        "severity": "info",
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
        "id": "A.8.28", "std": "ISO 27001", "name": "Secure Coding", "active_only": True, "area": "injection",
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
        "id": "A.8.7", "std": "ISO 27001", "name": "Protection Against Malware", "active_only": True,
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
        "id": "A.8.8", "std": "ISO 27001", "name": "Technical Vulnerabilities", "active_only": True,
        "desc": "Detects outdated or misconfigured CMS (WordPress) software.",
        "check": lambda d: not (d.get('cms', {}).get('detected') and any(
            r['priority'] in ('CRITICAL', 'HIGH') and r['status'] == 'FAIL'
            for r in d.get('cms', {}).get('improvement_roadmap', [])
        )),
        "evidence": lambda d: (
            f"{sum(1 for r in d.get('cms', {}).get('improvement_roadmap', []) if r['priority'] in ('CRITICAL', 'HIGH') and r['status'] == 'FAIL')} critical/high CMS issues."
            if any(r['priority'] in ('CRITICAL', 'HIGH') and r['status'] == 'FAIL' for r in d.get('cms', {}).get('improvement_roadmap', []))
            else "No critical CMS configuration issues detected."
        )
    },
    "ISO_A8_10": {
        "id": "A.8.10", "std": "ISO 27001", "name": "Information Deletion", "active_only": True, "area": "exposure",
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
        "id": "A.8.27", "std": "ISO 27001", "name": "Secure System Architecture", "active_only": True, "area": "exposure",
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

# Indicators of compromise: patterns that legitimate sites essentially never ship
MALICIOUS_PATTERNS = [
    (r'<script[^>]*src\s*=\s*["\']http://[^/"\']*\.tk[/"\']', "Script loaded from .tk domain over HTTP"),
    (r'<iframe[^>]*src\s*=\s*["\']javascript:', "JavaScript iframe src"),
    (r'CoinHive\.Anonymous', "Cryptojacking Script (CoinHive)"),
    (r'coinhive\.min\.js', "Cryptojacking Library"),
    (r'cryptonight\.wasm', "WebAssembly Cryptominer"),
    (r'<iframe[^>]*style\s*=\s*["\'][^"\']*(?:display\s*:\s*none|visibility\s*:\s*hidden)[^>]*src\s*=\s*["\']https?://', "Hidden iframe to external site"),
]

# Common in minified libraries, analytics and ad tags: worth a manual look, never proof of compromise
SCRIPT_REVIEW_PATTERNS = [
    (r'<script[^>]*>(?:\\x[0-9a-fA-F]{2}){40,}', "Heavily hex-encoded inline script"),
    (r'<script[^>]*>[^<]*\beval\s*\(\s*(?:unescape|atob|String\.fromCharCode)\s*\(', "eval() of decoded string (obfuscation)"),
    (r'<script[^>]*src\s*=\s*["\'][^"\']*\.ru/', "Script loaded from .ru domain"),
]

# (path, content signature that proves the file is real, severity). A bare HTTP 200 is not
# evidence: many sites answer every unknown path with a homepage or soft-404 page.
SENSITIVE_PATHS = [
    ("/.env", r'(?m)^\s*[A-Z][A-Z0-9_]*\s*=\s*\S', "high"),
    ("/.git/HEAD", r'^ref: refs/', "high"),
    ("/.git/config", r'\[core\]', "high"),
    ("/.svn/entries", r'^\d+\s*$|svn:', "high"),
    ("/.hg/requires", r'revlogv1|store|fncache', "high"),
    ("/.htaccess", r'(?mi)^\s*(RewriteEngine|RewriteRule|Deny from|Allow from|Require |<IfModule|Options )', "medium"),
    ("/.htpasswd", r'(?m)^[^:\s<>]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}$)', "high"),
    ("/config.php", r'<\?php|\$\w+\s*=\s*[\'"]', "high"),
    ("/config.ini", r'(?m)^\s*\[\w+\]\s*$', "medium"),
    ("/wp-config.php", r'DB_PASSWORD|DB_NAME', "critical"),
    ("/phpmyadmin/", r'phpMyAdmin', "medium"),
    ("/.DS_Store", r'^\x00\x00\x00\x01Bud1', "low"),
    ("/backup/", r'<title>Index of', "medium"),
    ("/backup.zip", r'^PK\x03\x04', "critical"),
    ("/dump.sql", r'CREATE TABLE|INSERT INTO|-- MySQL dump', "critical"),
    ("/db.sql", r'CREATE TABLE|INSERT INTO|-- MySQL dump', "critical"),
    ("/database.sql", r'CREATE TABLE|INSERT INTO|-- MySQL dump', "critical"),
    ("/swagger.json", r'"(swagger|openapi)"\s*:', "low"),
    ("/swagger-ui.html", r'SwaggerUIBundle|swagger-ui-bundle', "low"),
    ("/api-docs/", r'"(swagger|openapi)"\s*:|SwaggerUIBundle', "low"),
    ("/crossdomain.xml", r'allow-access-from\s+domain="\*"', "medium"),
    ("/clientaccesspolicy.xml", r'<domain\s+uri="\*"', "medium"),
    ("/server-status", r'Apache Server Status', "medium"),
    ("/.aws/credentials", r'aws_access_key_id', "critical"),
    ("/docker-compose.yml", r'(?m)^services\s*:', "medium"),
    ("/.gitlab-ci.yml", r'(?m)^\s*(stages|script|image)\s*:', "low"),
    ("/jenkins/", r'Jenkins', "medium"),
    ("/actuator/env", r'"propertySources"|"activeProfiles"', "high"),
    ("/actuator/configprops", r'"contexts"\s*:', "high"),
    ("/actuator/heapdump", r'JAVA PROFILE', "critical"),
]

# OPTIONS itself is harmless (CORS preflight needs it)
DANGEROUS_METHODS = ["PUT", "DELETE", "TRACE", "CONNECT"]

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

import contextvars
_current_logger_callback = contextvars.ContextVar('current_logger_callback', default=None)

class Logger:
    _global_callback = None

    @staticmethod
    def set_callback(func):
        _current_logger_callback.set(func)
        Logger._global_callback = func

    @staticmethod
    def _log(level, msg):
        formatted = f"[{level}] {msg}"
        print(formatted) # Keep printing to terminal
        cb = _current_logger_callback.get() or Logger._global_callback
        if cb:
            try:
                cb(level, msg)
            except Exception:
                pass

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
        # Unwrap IPv4-mapped IPv6 (::ffff:10.0.0.1) so it cannot bypass the IPv4 checks
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        # SSRF Protection: only globally routable unicast addresses. is_global excludes
        # private, loopback, link-local (cloud metadata), CGNAT, reserved and unspecified.
        return addr.is_global and not addr.is_multicast
    except ValueError:
        return False

class SSRFBlockedError(OSError, ValueError):
    """Target is not publicly routable. OSError so urllib3 treats it as a failed connection,
    ValueError so existing validation handlers catch it."""

def resolve_public_addrs(host: str, port: int) -> List[tuple]:
    """Resolve host and return getaddrinfo entries; raise if ANY address is non-public."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise SSRFBlockedError(f"Cannot resolve host {host}: {e}")
    if not infos:
        raise SSRFBlockedError(f"Cannot resolve host {host}")
    for info in infos:
        ip = info[4][0]
        if not is_valid_ip(ip):
            raise SSRFBlockedError(f"Security Risk: {host} resolves to an internal or invalid IP ({ip})")
    return infos

def safe_create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, socket_options=None):
    """Drop-in for socket.create_connection that validates the resolved IP at connect time
    and connects to that exact IP (pinning), defeating DNS rebinding and redirects to internal hosts."""
    host, port = address
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    last_err = None
    for family, socktype, proto, _, sockaddr in resolve_public_addrs(host, port):
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            if socket_options:
                for opt in socket_options:
                    sock.setsockopt(*opt)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as e:
            last_err = e
            if sock is not None:
                sock.close()
    raise last_err or OSError(f"Could not connect to {host}:{port}")

# Route every requests/urllib3 connection (incl. redirects, TRACE, crawler, SEO checks) through the guard.
# SSRFBlockedError surfaces as a requests ConnectionError, so callers degrade gracefully.
if REQUESTS_AVAILABLE:
    import urllib3.util.connection as _urllib3_connection
    _urllib3_connection.create_connection = safe_create_connection

def validate_target_url(url: str):
    """Ensure the target is a public, safe URL."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http(s) URLs with a hostname are allowed")
    resolve_public_addrs(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    return True

def timestamp() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def generate_report_filename(domain: str) -> str:
    safe_domain = re.sub(r'[^a-zA-Z0-9.-]', '_', domain)
    date_str = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"websec_report_{safe_domain}_{date_str}.md"

MAX_BODY_BYTES = 5 * 1024 * 1024  # Never buffer more than 5 MB per response

def _read_capped(resp) -> str:
    """Read at most MAX_BODY_BYTES from a streamed requests response and decode it."""
    chunks, size = [], 0
    try:
        for chunk in resp.iter_content(65536):
            chunks.append(chunk)
            size += len(chunk)
            if size >= MAX_BODY_BYTES:
                break
    finally:
        resp.close()
    raw = b"".join(chunks)[:MAX_BODY_BYTES]
    try:
        return raw.decode(resp.encoding or 'utf-8', errors='replace')
    except LookupError:
        return raw.decode('utf-8', errors='replace')

class HTTPClient:
    def __init__(self, timeout_seconds: int = 15):
        self.timeout = timeout_seconds
        self.session = None
        self._cancel = threading.Event()
        # Outcome counters, used to tell "tested and clean" from "the site refused our tests"
        self.sent = self.refused = self.throttled = 0
        self._count_lock = threading.Lock()
        if REQUESTS_AVAILABLE:
            self.session = requests.Session()
            self.session.headers.update({
                "User-Agent": "TinhVoDigital/2.0 Security Scanner (Authorized Testing Only)"
            })

    def cancel(self) -> None:
        """Stop the scan: no request is started after this call."""
        self._cancel.set()

    def check_cancelled(self) -> None:
        if self._cancel.is_set():
            raise ScanCancelled()

    def counts(self) -> Tuple[int, int, int]:
        with self._count_lock:
            return self.sent, self.refused, self.throttled

    def get(self, url: str, allow_redirects: bool = True, verify: bool = True, timeout: Optional[int] = None) -> Tuple[int, Dict, str]:
        self.check_cancelled()
        status, headers, body = self._get(url, allow_redirects, verify, timeout)
        throttled = status <= 0 or status in (429, 503) or is_challenge(headers, body)
        with self._count_lock:
            self.sent += 1
            self.throttled += throttled
            self.refused += throttled or status in (403, 406)
        return status, headers, body

    def _get(self, url: str, allow_redirects: bool, verify: bool, timeout: Optional[int]) -> Tuple[int, Dict, str]:
        req_timeout = timeout if timeout is not None else self.timeout
        if self.session:
            try:
                resp = self.session.get(url, timeout=req_timeout, 
                                       allow_redirects=allow_redirects, 
                                       verify=verify, stream=True)
                return resp.status_code, dict(resp.headers), _read_capped(resp)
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

                with urllib.request.urlopen(req, timeout=req_timeout, context=ctx) as response:
                    body = response.read(MAX_BODY_BYTES).decode('utf-8', errors='replace')
                    headers = dict(response.headers)
                    return response.status, headers, body
            except HTTPError as e:
                return e.code, dict(e.headers), ""
            except URLError as e:
                if isinstance(e.reason, (socket.timeout, TimeoutError)):
                    return -3, {}, "Request Timeout"
                return -1, {}, f"URL Error: {str(e.reason)}"
            except Exception as e:
                return -4, {}, f"Request Failed: {str(e)}"

    def options(self, url: str) -> Tuple[int, List[str]]:
        if not self.session:
            return 0, []
        self.check_cancelled()
        try:
            resp = self.session.options(url, timeout=self.timeout)
            allow = resp.headers.get('Allow', '')
            methods = [m.strip() for m in allow.split(',')] if allow else []
            return resp.status_code, methods
        except Exception:
            return 0, []

    def post(self, url: str, data: Dict) -> Tuple[int, Dict, str]:
        if not self.session:
            return 0, {}, ""
        self.check_cancelled()
        try:
            resp = self.session.post(url, data=data, timeout=self.timeout, stream=True)
            return resp.status_code, dict(resp.headers), _read_capped(resp)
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
            "assessed": False,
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
            with safe_create_connection((domain, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

                    result["assessed"] = True
                    result["protocol_version"] = version
                    result["cipher_suite"] = cipher[0] if cipher else "Unknown"
                    result["certificate_valid"] = True

                    # Old protocol support is probed per version below; the negotiated
                    # version is always the highest both sides share, so it cannot reveal it.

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

                        subject_cns = [v for rdn in subject for k, v in rdn if k == 'commonName']
                        issuer_cns = [v for rdn in issuer for k, v in rdn if k == 'commonName']
                        is_self_signed = (bool(subject) and subject == issuer) or (bool(subject_cns) and subject_cns == issuer_cns)
                        if is_self_signed:
                            findings.append(SecurityFinding(
                                category="Transport Layer Security",
                                severity="high",
                                title="Self-Signed Certificate Detected",
                                description="The certificate appears to be self-signed.",
                                evidence=f"Subject: {subject_cns or subject}, Issuer: {issuer_cns or issuer}",
                                remediation="Use a certificate from a trusted CA (Let's Encrypt, DigiCert, etc.)",
                                cwe_id="CWE-295",
                                cvss_score=7.5
                            ))
                            Logger.error("Self-signed certificate detected")

        except ssl.SSLError as e:
            err_msg = str(e)
            if "self-signed" in err_msg.lower() or "self signed" in err_msg.lower():
                findings.append(SecurityFinding(
                    category="Transport Layer Security",
                    severity="high",
                    title="Self-Signed Certificate Detected",
                    description="The server certificate is self-signed and untrusted by system trust stores.",
                    evidence=err_msg,
                    remediation="Install a certificate issued by a trusted CA (e.g., Let's Encrypt, DigiCert).",
                    cwe_id="CWE-295",
                    cvss_score=7.5
                ))
                Logger.error(f"Self-signed certificate detected: {err_msg}")
            else:
                findings.append(SecurityFinding(
                    category="Transport Layer Security",
                    severity="high",
                    title="SSL/TLS Connection Error",
                    description="Failed to establish secure connection.",
                    evidence=err_msg,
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

        SSLScanner.probe_protocols(domain, result, findings)
        return result

    # (label, TLSVersion) pairs probed one at a time
    PROTOCOLS = [
        ("TLS 1.0", ssl.TLSVersion.TLSv1),
        ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
        ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
        ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
    ]
    WEAK_CIPHERS = "RC4:3DES:DES:NULL:EXPORT:aNULL:eNULL:@SECLEVEL=0"

    @staticmethod
    def _handshake(host: str, version, ciphers: Optional[str] = None, timeout: int = 6, port: int = 443) -> Optional[bool]:
        """True = server accepted, False = server refused, None = could not be determined
        (e.g. the local OpenSSL cannot offer that protocol/cipher, or the network failed)."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
            if ciphers:
                ctx.set_ciphers(ciphers)
            elif version < ssl.TLSVersion.TLSv1_2:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            return None
        try:
            with safe_create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    return True
        except ssl.SSLError as e:
            reason = (getattr(e, "reason", "") or str(e)).upper()
            # Raised by the local library before the server is involved
            if "NO_PROTOCOLS_AVAILABLE" in reason or "NO_CIPHERS_AVAILABLE" in reason:
                return None
            return False
        except (OSError, ValueError):
            return None

    @staticmethod
    def probe_protocols(domain: str, result: Dict, findings: List[SecurityFinding]) -> None:
        host = domain.split(":")[0]
        support = {label: SSLScanner._handshake(host, v) for label, v in SSLScanner.PROTOCOLS}
        result["protocols"] = support
        result["supports_tls_1_2"] = bool(support.get("TLS 1.2"))
        result["supports_tls_1_3"] = bool(support.get("TLS 1.3"))

        legacy = [label for label in ("TLS 1.0", "TLS 1.1") if support.get(label)]
        if legacy:
            findings.append(SecurityFinding(
                category="Transport Layer Security",
                severity="medium",
                title="Deprecated TLS Version Enabled",
                description=f"Server still accepts {', '.join(legacy)}, which have known weaknesses.",
                evidence="Accepted handshakes: " + ", ".join(legacy),
                remediation="Disable TLS 1.0 and TLS 1.1; allow only TLS 1.2 and TLS 1.3.",
                cwe_id="CWE-326",
                cvss_score=5.9
            ))
            Logger.error(f"Deprecated TLS versions accepted: {', '.join(legacy)}")
        if support.get("TLS 1.3"):
            Logger.success("TLS 1.3 supported")
        elif support.get("TLS 1.2"):
            Logger.warning("TLS 1.3 not supported (TLS 1.2 only)")

        weak = SSLScanner._handshake(host, ssl.TLSVersion.TLSv1_2, ciphers=SSLScanner.WEAK_CIPHERS)
        result["weak_ciphers"] = weak
        if weak:
            findings.append(SecurityFinding(
                category="Transport Layer Security",
                severity="medium",
                title="Weak Cipher Suites Accepted",
                description="Server negotiates obsolete ciphers (RC4, 3DES, DES, NULL or EXPORT).",
                evidence="TLS 1.2 handshake succeeded with a weak-only cipher list",
                remediation="Restrict ciphers to modern AEAD suites (AES-GCM, ChaCha20-Poly1305).",
                cwe_id="CWE-327",
                cvss_score=5.9
            ))
            Logger.error("Weak cipher suites accepted")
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
                            severity="medium",
                            title="HSTS Misconfigured or Disabled",
                            description="HSTS is disabled or has no max-age.",
                            evidence=f"HSTS: {value}",
                            remediation="Set max-age to at least 31536000 seconds (1 year).",
                            cwe_id="CWE-319",
                            cvss_score=5.3
                        ))
            else:
                result["headers_missing"].append(header_name)

                findings.append(SecurityFinding(
                    category="Security Headers",
                    severity=info.get("severity", "medium"),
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

MAX_INJECTION_POINTS = 10
MAX_PARAMS_PER_POINT = 5


def _point_url(base: str, params: Dict[str, str]) -> str:
    return f"{base}?{urllib.parse.urlencode(params)}" if params else base


def collect_injection_points(target_url: str, body: str, crawl: Optional[Dict] = None) -> List[Dict]:
    """GET endpoints with named parameters: the target URL itself, GET forms on the home
    page, and parameterized links/forms found by the crawler. POST forms are never
    submitted so a scan cannot create orders, comments or contact requests."""
    points: List[Dict] = []
    seen = set()

    def add(url: str, params: Dict[str, str]):
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not params:
            return
        base = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        key = (base, tuple(sorted(params)))
        if key in seen or len(points) >= MAX_INJECTION_POINTS:
            return
        seen.add(key)
        points.append({"url": base, "params": dict(list(params.items())[:MAX_PARAMS_PER_POINT])})

    def add_url(url: str):
        q = urllib.parse.parse_qsl(urllib.parse.urlparse(url).query, keep_blank_values=True)
        add(url, {k: v for k, v in q})

    add_url(target_url)
    for form in parse_get_forms(target_url, body):
        add(form["url"], form["params"])
    for item in (crawl or {}).get("param_urls", []):
        add_url(item)
    for form in (crawl or {}).get("forms", []):
        add(form["url"], form["params"])
    return points


def parse_get_forms(page_url: str, body: str) -> List[Dict]:
    forms = []
    for m in re.finditer(r'<form\b([^>]*)>(.*?)</form>', body or "", re.I | re.S):
        attrs, inner = m.group(1), m.group(2)
        method = re.search(r'method\s*=\s*["\']?(\w+)', attrs, re.I)
        if method and method.group(1).lower() != "get":
            continue
        action = re.search(r'action\s*=\s*["\']([^"\']*)["\']', attrs, re.I)
        url = urllib.parse.urljoin(page_url, action.group(1) if action else page_url)
        params = {}
        for inp in re.finditer(r'<(?:input|textarea|select)\b([^>]*)>', inner, re.I):
            a = inp.group(1)
            name = re.search(r'name\s*=\s*["\']([^"\']+)["\']', a, re.I)
            typ = re.search(r'type\s*=\s*["\']?(\w+)', a, re.I)
            if not name or (typ and typ.group(1).lower() in ("submit", "button", "image", "file", "password", "hidden")):
                continue
            value = re.search(r'value\s*=\s*["\']([^"\']*)["\']', a, re.I)
            params[name.group(1)] = value.group(1) if value else "test"
        if params:
            forms.append({"url": url.split("#")[0], "params": params})
    return forms


class XSSScanner:
    DANGEROUS_SINKS = [(r'\beval\s*\(', "eval()"), (r'\bdocument\.write(?:ln)?\s*\(', "document.write()"),
                       (r'\.innerHTML\s*=', "innerHTML"), (r'\.outerHTML\s*=', "outerHTML")]
    DOM_SOURCES = ['location.search', 'location.hash', 'document.URL', 'document.documentURI',
                   'document.referrer', 'window.name']

    @staticmethod
    def scan(url: str, client: HTTPClient, body: str, findings: List[SecurityFinding], active: bool = True,
             points: Optional[List[Dict]] = None) -> Dict:
        Logger.scan("Scanning for XSS vulnerabilities and malicious scripts...")
        result = {
            "malicious_patterns_found": [],
            "review_patterns_found": [],
            "xss_test_results": [],
            "points_tested": 0,
            "dom_sources": [],
            "dom_sinks": [],
            "risk_level": "low"
        }

        for pattern, description in MALICIOUS_PATTERNS:
            matches = re.findall(pattern, body, re.IGNORECASE)
            if not matches:
                continue
            result["malicious_patterns_found"].append({"description": description, "match": str(matches[0])[:100]})
            findings.append(SecurityFinding(
                category="Malicious Code Injection",
                severity="high",
                title=f"Potentially Malicious Pattern: {description}",
                description=f"Detected an indicator commonly associated with compromised sites: {description}.",
                evidence=f"Match: {str(matches[0])[:120]}",
                remediation="Identify where this code comes from (theme, plugin, manual edit). If unknown, run a full malware scan and rotate admin/FTP/database passwords.",
                cwe_id="CWE-506",
                cvss_score=7.5
            ))
            Logger.error(f"MALICIOUS PATTERN: {description}")

        review = [d for p, d in SCRIPT_REVIEW_PATTERNS if re.search(p, body, re.IGNORECASE)]
        scripts = "\n".join(re.findall(r'<script[^>]*>(.*?)</script>', body, re.DOTALL | re.IGNORECASE))
        sinks = [label for pattern, label in XSSScanner.DANGEROUS_SINKS if re.search(pattern, scripts)]
        result["dom_sinks"] = sinks
        result["dom_sources"] = [s for s in XSSScanner.DOM_SOURCES if s in scripts]
        if result["dom_sources"] and sinks:
            review.append(f"DOM source ({', '.join(result['dom_sources'][:3])}) and sink ({', '.join(sinks[:3])}) in inline scripts")
        inline_events = len(re.findall(r'<\w+[^>]*\son[a-z]+\s*=\s*["\']', body, re.IGNORECASE))
        js_urls = len(re.findall(r'href\s*=\s*["\']javascript:(?!\s*(?:void\s*\(?0\)?|;)?\s*["\'])', body, re.IGNORECASE))
        if inline_events:
            review.append(f"{inline_events} inline event handlers (block a strict CSP)")
        if js_urls:
            review.append(f"{js_urls} javascript: links")
        result["review_patterns_found"] = review
        if review:
            # One aggregated item: these are code-quality signals, not proven vulnerabilities
            findings.append(SecurityFinding(
                category="Cross-Site Scripting (XSS)",
                severity="info",
                title="Script Patterns Need Manual Review",
                description="Inline JavaScript uses patterns that can lead to XSS if they handle user input. No exploitation was confirmed.",
                evidence="; ".join(review)[:300],
                remediation="Have a developer review these scripts. Prefer textContent over innerHTML, avoid eval/document.write, move inline handlers to addEventListener.",
                cwe_id="CWE-79"
            ))

        if active:
            for point in (points or [])[:MAX_INJECTION_POINTS]:
                result["points_tested"] += 1
                hit = XSSScanner._test_point(client, point)
                if hit:
                    result["xss_test_results"].append(hit)
                    findings.append(SecurityFinding(
                        category="Cross-Site Scripting (XSS)",
                        severity="high" if hit["context"] == "html" else "medium",
                        title="Reflected XSS Confirmed" if hit["context"] == "html" else "Reflected XSS Possible (Script Context)",
                        description=(f"Parameter '{hit['param']}' is written into the page without HTML encoding: an injected tag was rendered as markup."
                                     if hit["context"] == "html" else
                                     f"Parameter '{hit['param']}' is written unescaped inside a <script> block; breaking out of the string is likely."),
                        evidence=f"GET {hit['url']}",
                        remediation="Encode output for its context (HTML entity encoding, JSON-encode inside scripts). Add a strict CSP as defense in depth.",
                        cwe_id="CWE-79",
                        cvss_score=6.1 if hit["context"] == "html" else 5.4
                    ))
                    Logger.error(f"REFLECTED XSS: {hit['param']} @ {point['url']}")

        if result["malicious_patterns_found"] or result["xss_test_results"]:
            result["risk_level"] = "high"
        elif review:
            result["risk_level"] = "medium"
        return result

    @staticmethod
    def _test_point(client: HTTPClient, point: Dict) -> Optional[Dict]:
        for param in point["params"]:
            token = os.urandom(4).hex()
            marker = f"xd{token}"
            # Harmless probe: an unknown tag and quote characters, no script execution
            probe = f"{marker}'\"><xdtag{token}>"
            params = dict(point["params"])
            params[param] = probe
            test_url = _point_url(point["url"], params)
            status, headers, test_body = client.get(test_url)
            if status <= 0 or marker not in test_body:
                continue
            ctype = {k.lower(): v for k, v in headers.items()}.get("content-type", "text/html")
            if "html" not in ctype.lower():
                continue
            if f"<xdtag{token}>" in test_body:
                return {"param": param, "url": test_url, "context": "html"}
            for script in re.findall(r'<script[^>]*>(.*?)</script>', test_body, re.DOTALL | re.IGNORECASE):
                if f"{marker}'" in script or f'{marker}"' in script:
                    return {"param": param, "url": test_url, "context": "script"}
        return None


class SQLIScanner:
    # Syntax-breaking probes for error-based detection
    ERROR_PAYLOADS = ["'", "\"", "')", "\\"]
    # (true condition, false condition); both are valid SQL suffixes for a quoted string parameter
    BOOLEAN_PAIRS = [("' AND '1'='1", "' AND '1'='2"), (" AND 1=1", " AND 1=2")]
    TIME_PAYLOADS = ["' AND SLEEP({d})-- -", " AND SLEEP({d})", "'; WAITFOR DELAY '0:0:{d}'--", "' AND pg_sleep({d}) IS NULL-- -"]
    DELAY = 5

    SQL_ERRORS = [
        r"You have an error in your SQL syntax", r"mysql_fetch_\w+\(", r"Warning: mysqli?_",
        r"PostgreSQL query failed", r"pg_query\(\)", r"unterminated quoted string at or near",
        r"Microsoft OLE DB Provider for SQL Server", r"Unclosed quotation mark after the character string",
        r"ORA-\d{5}", r"SQLite3?::(?:SQL)?Exception", r"SQLSTATE\[\w+\]", r"Dynamic SQL Error",
        r"supplied argument is not a valid MySQL result",
    ]

    @staticmethod
    def _errors_in(body: str) -> List[str]:
        return [p for p in SQLIScanner.SQL_ERRORS if re.search(p, body or "", re.I)]

    @staticmethod
    def _timed_get(client: HTTPClient, url: str) -> Tuple[int, str, float]:
        start = time.monotonic()
        status, _, body = client.get(url, timeout=SQLIScanner.DELAY * 3)
        return status, body, time.monotonic() - start

    @staticmethod
    def scan(url: str, client: HTTPClient, findings: List[SecurityFinding], points: Optional[List[Dict]] = None) -> Dict:
        Logger.scan("Scanning for SQL Injection (SQLi) vulnerabilities...")
        result = {"vulnerable_params": [], "points_tested": 0, "risk_level": "low"}
        if points is None:
            points = collect_injection_points(url, "")
        if not points:
            Logger.info("No parameterized endpoints found for SQLi testing.")
            return result

        for point in points[:MAX_INJECTION_POINTS]:
            result["points_tested"] += 1
            base_status, base_body, base_time = SQLIScanner._timed_get(client, _point_url(point["url"], point["params"]))
            if base_status <= 0:
                continue
            base_errors = set(SQLIScanner._errors_in(base_body))
            for param in point["params"]:
                hit = (SQLIScanner._error_based(client, point, param, base_errors)
                       or SQLIScanner._boolean_based(client, point, param, base_body)
                       or SQLIScanner._time_based(client, point, param, base_time))
                if not hit:
                    continue
                result["vulnerable_params"].append(hit)
                findings.append(SecurityFinding(
                    category="SQL Injection (Blind)" if hit["technique"] != "error" else "SQL Injection",
                    severity="critical",
                    title=(f"SQL Injection Detected in Parameter: {param}" if hit["technique"] == "error"
                           else f"{'Time' if hit['technique'] == 'time' else 'Boolean'}-based Blind SQLi in Parameter: {param}"),
                    description=f"Parameter '{param}' at {point['url']} changes database behavior when SQL syntax is injected.",
                    evidence=hit["evidence"],
                    remediation="Use parameterized queries or prepared statements. Sanitize all user inputs.",
                    cwe_id="CWE-89",
                    cvss_score=9.8
                ))
                Logger.error(f"SQL INJECTION ({hit['technique']}): {param} @ {point['url']}")
                break

        if result["vulnerable_params"]:
            result["risk_level"] = "critical"
        return result

    @staticmethod
    def _with(point: Dict, param: str, suffix: str) -> str:
        params = dict(point["params"])
        params[param] = f"{params[param]}{suffix}"
        return _point_url(point["url"], params)

    @staticmethod
    def _error_based(client, point, param, base_errors) -> Optional[Dict]:
        for payload in SQLIScanner.ERROR_PAYLOADS:
            test_url = SQLIScanner._with(point, param, payload)
            _, _, body = client.get(test_url)
            new = [e for e in SQLIScanner._errors_in(body) if e not in base_errors]
            if new:
                return {"param": param, "technique": "error", "payload": payload,
                        "evidence": f"Database error pattern '{new[0]}' appeared only after injecting {payload!r}: GET {test_url}"}
        return None

    @staticmethod
    def _similar(a: str, b: str) -> float:
        import difflib
        # Line-level diff: fast on large pages and insensitive to small inline changes
        return difflib.SequenceMatcher(None, (a or "").splitlines(), (b or "").splitlines()).ratio()

    @staticmethod
    def _boolean_based(client, point, param, base_body) -> Optional[Dict]:
        for true_s, false_s in SQLIScanner.BOOLEAN_PAIRS:
            # Repeat once so a page that changes on every load is never reported
            confirmed = True
            for _ in range(2):
                _, _, t_body = client.get(SQLIScanner._with(point, param, true_s))
                _, _, f_body = client.get(SQLIScanner._with(point, param, false_s))
                if not (SQLIScanner._similar(base_body, t_body) > 0.98 and SQLIScanner._similar(t_body, f_body) < 0.9):
                    confirmed = False
                    break
            if confirmed:
                return {"param": param, "technique": "boolean", "payload": f"{true_s} / {false_s}",
                        "evidence": f"Page with {true_s!r} matched the original; with {false_s!r} it differed. Reproduced twice."}
        return None

    @staticmethod
    def _time_based(client, point, param, base_time) -> Optional[Dict]:
        d = SQLIScanner.DELAY
        for tpl in SQLIScanner.TIME_PAYLOADS:
            _, _, t1 = SQLIScanner._timed_get(client, SQLIScanner._with(point, param, tpl.format(d=d)))
            if t1 - base_time < d * 0.8:
                continue
            # Confirm: zero delay must be fast, the full delay must be slow again
            _, _, t0 = SQLIScanner._timed_get(client, SQLIScanner._with(point, param, tpl.format(d=0)))
            _, _, t2 = SQLIScanner._timed_get(client, SQLIScanner._with(point, param, tpl.format(d=d)))
            if t0 - base_time < d * 0.5 and t2 - base_time >= d * 0.8:
                return {"param": param, "technique": "time", "payload": tpl.format(d=d),
                        "evidence": f"Baseline {base_time:.1f}s, SLEEP(0) {t0:.1f}s, SLEEP({d}) {t1:.1f}s and {t2:.1f}s: delay follows the injected value."}
        return None

class WordPressQualityAnalyzer:
    WP_BASE_PATHS = ["/wp-content/", "/wp-includes/", "/wp-admin/", "/xmlrpc.php"]
    SENSITIVE_WP_PATHS = [
        "/wp-config.php", "/wp-config.php.bak", "/wp-config.php~",
        "/wp-config.bak", "/wp-config.old", "/wp-config.txt",
        "/wp-config.save", "/wp-config.php.swp", "/wp-config.php.sav",
    ]
    BACKUP_FILES = [
        "/wp-config.php.bak", "/wp-config.php~", "/wp-config.bak",
        "/wp-config.old", "/wp-config.txt", "/wp-config.save",
        "/wp-config.php.swp", "/wp-config.php.sav",
    ]
    PHP_INFO_PATHS = ["/phpinfo.php", "/info.php", "/php_info.php", "/test.php"]

    # Libraries bundled under wp-includes carry their own version, not the WordPress one
    VENDORED_WP_ASSETS = re.compile(
        r'/wp-includes/(?:js/(?:jquery|underscore|backbone|imagesloaded|masonry|hoverintent|clipboard|codemirror|'
        r'mediaelement|plupload|tinymce|thickbox|swfobject|swfupload|json2|zxcvbn|twemoji|crop|jcrop|dist/vendor)'
        r'|css/(?:jquery|mediaelement))', re.I)

    @staticmethod
    def _extract_wp_version(body: str, feed: str = "") -> tuple:
        # Strong signals first: the generator meta tag, then the RSS feed generator
        m = re.search(r'<meta\s+name=[\'"]generator[\'"]\s+content=[\'"]WordPress\s+(\d+\.\d+(?:\.\d+)?)', body, re.I)
        if m:
            return m.group(1), "generator meta tag"
        m = re.search(r'<generator>\s*https?://wordpress\.org/\?v=(\d+\.\d+(?:\.\d+)?)\s*</generator>', feed or "", re.I)
        if m:
            return m.group(1), "RSS feed generator"
        # Weak signal: ?ver= on core files, only when at least two distinct core files agree
        votes: Dict[str, set] = {}
        for path, ver in re.findall(r'(/wp-includes/[^"\'?\s]+)\?ver=(\d+\.\d+(?:\.\d+)?)\b', body):
            if WordPressQualityAnalyzer.VENDORED_WP_ASSETS.search(path) or not re.match(r'^[2-9]\.\d', ver):
                continue
            votes.setdefault(ver, set()).add(path)
        agreed = [(len(paths), ver) for ver, paths in votes.items() if len(paths) >= 2]
        if agreed:
            return max(agreed)[1], "core asset version strings"
        return None, None

    @staticmethod
    def _extract_theme(body: str) -> tuple:
        m = re.search(r'/wp-content/themes/([^/"\']+)/', body)
        if m:
            name = m.group(1)
            ver_m = re.search(r'/wp-content/themes/' + re.escape(name) + r'/[^"\']+\?ver=([\d.]+)', body)
            version = ver_m.group(1) if ver_m else None
            return name, version
        return None, None

    @staticmethod
    def scan(url: str, client: HTTPClient, body: str, findings: List[SecurityFinding]) -> Dict:
        Logger.scan("Analyzing WordPress backend quality...")
        parsed = urllib.parse.urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        result = {
            "detected": False,
            "version": None,
            "version_source": None,
            "theme": None,
            "theme_version": None,
            "environment": {},
            "config": {},
            "security": {},
            "performance": {},
            "plugins_detected": [],
            "improvement_roadmap": [],
        }

        # --- Detect WordPress ---
        if not re.search(r'/wp-content/|wp-includes|generator.*WordPress', body, re.I):
            Logger.info("Target does not appear to be WordPress.")
            return result

        result["detected"] = True
        Logger.success("WordPress detected.")

        # --- Core version ---
        version, source = WordPressQualityAnalyzer._extract_wp_version(body)
        if not version:
            _, _, feed = client.get(f"{parsed.scheme}://{parsed.netloc}/feed/")
            version, source = WordPressQualityAnalyzer._extract_wp_version(body, feed)
        result["version"] = version
        result["version_source"] = source
        if version:
            Logger.info(f"WordPress version {version} detected via {source}.")

        # --- Theme ---
        theme_name, theme_ver = WordPressQualityAnalyzer._extract_theme(body)
        result["theme"] = theme_name
        result["theme_version"] = theme_ver
        if theme_name:
            Logger.info(f"Theme: {theme_name} v{theme_ver or 'unknown'}")

        # --- Plugins (keep backward compat) ---
        plugin_matches = re.findall(r'wp-content/plugins/([^/\s\'">]+)', body)
        result["plugins_detected"] = list(set(plugin_matches))
        if result["plugins_detected"]:
            Logger.info(f"Detected {len(result['plugins_detected'])} plugins in use.")

        # === ENVIRONMENT FINGERPRINTING ===
        env_info = {}
        server_h = None
        php_h = None

        # Web server from headers we already have in this scan — but we re-request env endpoints
        try:
            status, headers, _ = client.get(base_url + "/")
            server_h = headers.get("Server")
            php_h = headers.get("X-Powered-By")
        except Exception:
            pass

        # Also try a non-existent path to trigger server error header
        try:
            _, err_headers, err_body = client.get(base_url + "/xdscan-nx-test-404")
            if not server_h:
                server_h = err_headers.get("Server")
            if not php_h:
                php_h = err_headers.get("X-Powered-By")
            # Try to extract PHP version from error page
            php_in_err = re.search(r'PHP\s+([\d.]+)', err_body, re.I)
            if php_in_err and not php_h:
                php_h = f"PHP {php_in_err.group(1)}"
        except Exception:
            pass

        env_info["web_server"] = server_h
        env_info["php_version"] = php_h
        result["environment"] = env_info

        if server_h:
            Logger.info(f"Web server: {server_h}")
        if php_h:
            Logger.info(f"PHP: {php_h}")

        # === CONFIGURATION CHECKS ===
        config_results = {}

        # wp-config.php exposure
        wp_config_exposed = False
        try:
            c_status, _, c_body = client.get(base_url + "/wp-config.php")
            # Must verify that PHP source code or DB configuration is actually leaked
            # (normal PHP execution returns 200 with an empty body)
            if c_status == 200 and any(k in c_body for k in ['DB_NAME', 'DB_PASSWORD', 'AUTH_KEY', 'SECURE_AUTH_KEY', '<?php']):
                wp_config_exposed = True
                findings.append(SecurityFinding(
                    category="Critical Exposure", severity="critical",
                    title="wp-config.php Exposed",
                    description="WordPress configuration file is publicly accessible — exposes DB credentials, salts, and keys.",
                    evidence="HTTP 200 on /wp-config.php with PHP code leakage",
                    remediation="Block /wp-config.php via .htaccess or nginx config immediately.",
                    cwe_id="CWE-540", cvss_score=9.5
                ))
                Logger.warning("CRITICAL: wp-config.php is publicly accessible!")
        except Exception:
            pass
        config_results["wp_config_exposed"] = wp_config_exposed

        # Backup config files
        backup_found = []
        for bp in WordPressQualityAnalyzer.BACKUP_FILES:
            try:
                bs, _, b_body = client.get(base_url + bp)
                if bs == 200 and len(b_body.strip()) > 0 and any(k in b_body for k in ['DB_NAME', 'DB_PASSWORD', 'AUTH_KEY', 'define(', '<?php']):
                    backup_found.append(bp)
                    findings.append(SecurityFinding(
                        category="Sensitive Data Exposure", severity="high",
                        title=f"Backup config file exposed: {bp}",
                        description="Backup of wp-config.php is publicly accessible.",
                        evidence=f"HTTP 200 on {bp}",
                        remediation="Remove backup files from web root. Store backups outside public_html.",
                        cwe_id="CWE-540", cvss_score=7.5
                    ))
            except Exception:
                pass
        config_results["backup_files"] = backup_found
        if backup_found:
            Logger.warning(f"Backup config files exposed: {', '.join(backup_found)}")

        # WP_DEBUG detection: request a non-existent admin page and check for PHP errors
        debug_enabled = None
        try:
            _, _, debug_body = client.get(base_url + "/wp-admin/xdscan-test-nx")
            debug_signals = [
                r"Fatal error", r"Warning:", r"Notice:", r"Parse error",
                r"WP_DEBUG", r"wp-content/debug.log", r"PHP Fatal error",
            ]
            for sig in debug_signals:
                if re.search(sig, debug_body, re.I):
                    debug_enabled = True
                    findings.append(SecurityFinding(
                        category="Configuration", severity="high",
                        title="WP_DEBUG Enabled in Production",
                        description="WordPress debug mode is active — exposes file paths, DB queries, and PHP errors to visitors.",
                        evidence=f"Error message on admin page: '{sig}'",
                        remediation="Set WP_DEBUG and WP_DEBUG_DISPLAY to false in wp-config.php.",
                        cwe_id="CWE-200", cvss_score=6.5
                    ))
                    Logger.warning("WP_DEBUG is enabled — sensitive info leak!")
                    break
            if debug_enabled is None:
                debug_enabled = False
        except Exception:
            pass
        config_results["debug_enabled"] = debug_enabled

        # DISALLOW_FILE_EDIT check
        file_editor_disabled = None
        try:
            fe_status, _, fe_body = client.get(base_url + "/wp-admin/theme-editor.php")
            if fe_status == 200 and "theme-editor" in fe_body.lower() and "wp-admin" in fe_body.lower():
                file_editor_disabled = False
                findings.append(SecurityFinding(
                    category="Configuration", severity="medium",
                    title="File Editor Enabled in Admin",
                    description="Theme/plugin file editor is enabled — if admin access is compromised, attacker can inject code.",
                    evidence="/wp-admin/theme-editor.php returns 200",
                    remediation="Add define('DISALLOW_FILE_EDIT', true); to wp-config.php.",
                    cwe_id="CWE-284", cvss_score=5.5
                ))
                Logger.warning("File editor is enabled in WordPress admin.")
            elif fe_status in [301, 302, 403]:
                file_editor_disabled = True
        except Exception:
            pass
        config_results["file_editor_disabled"] = file_editor_disabled

        # Default table prefix probe
        default_prefix = None
        try:
            _, _, sqli_body = client.get(base_url + "/?p=1'")
            if "table 'wp_" in sqli_body or "Table 'wp_" in sqli_body:
                default_prefix = True
                table_name = re.search(r"Table '([^']+wp_[^']+)'", sqli_body)
                evidence = table_name.group(1) if table_name else "wp_ prefix"
                findings.append(SecurityFinding(
                    category="Configuration", severity="medium",
                    title="Default WordPress Table Prefix (wp_)",
                    description="Database table prefix is the default wp_ — makes SQL injection and mass attacks easier.",
                    evidence=f"Table name leaked: {evidence}",
                    remediation="Change wp_ prefix to a custom value in wp-config.php.",
                    cwe_id="CWE-284", cvss_score=4.5
                ))
                Logger.warning(f"Default table prefix detected: {evidence}")
            else:
                default_prefix = False
        except Exception:
            pass
        config_results["default_prefix"] = default_prefix

        # Auto-update check
        auto_updates = None
        try:
            _, _, auto_body = client.get(base_url + "/wp-content/plugins/")
            if auto_body and "update" in auto_body.lower() and "core" in auto_body.lower():
                auto_updates = True
            elif auto_body:
                auto_updates = False
        except Exception:
            pass
        # Also check header
        try:
            if auto_updates is None:
                _, au_headers, _ = client.get(base_url + "/wp-admin/update-core.php")
                if au_headers.get("X-Redirect-By") or "location" in str(au_headers).lower():
                    auto_updates = False
        except Exception:
            pass
        config_results["auto_updates"] = auto_updates

        result["config"] = config_results

        # === SECURITY CHECKS ===
        sec_results = {}

        # XML-RPC (keep existing)
        xmlrpc_enabled = False
        try:
            x_status, _, x_body = client.post(base_url + "/xmlrpc.php", data="")
            if x_status == 200 and "XML-RPC server accepts POST" in x_body:
                xmlrpc_enabled = True
                findings.append(SecurityFinding(
                    category="Authentication Bypass / DoS", severity="high",
                    title="XML-RPC Interface Enabled",
                    description="XML-RPC allows brute-force attacks and DDoS amplification.",
                    evidence="XML-RPC server accepts POST requests",
                    remediation="Disable XML-RPC if not actively used. Add to .htaccess or use a plugin.",
                    cwe_id="CWE-307", cvss_score=7.5
                ))
                Logger.warning("XML-RPC is enabled.")
        except Exception:
            pass
        sec_results["xmlrpc_enabled"] = xmlrpc_enabled

        # User enumeration via ?author=1 (keep existing)
        user_enum_author = False
        try:
            a_status, _, _ = client.get(base_url + "/?author=1", allow_redirects=False)
            if a_status in [301, 302]:
                user_enum_author = True
                findings.append(SecurityFinding(
                    category="Information Disclosure", severity="medium",
                    title="WordPress User Enumeration",
                    description="Admin usernames exposed via ?author=1 redirect.",
                    evidence="/?author=1 redirects to username-based URL",
                    remediation="Block ?author= scans in WAF or functions.php.",
                    cwe_id="CWE-200", cvss_score=4.5
                ))
                Logger.warning("User enumeration via ?author=1 works.")
        except Exception:
            pass
        sec_results["user_enum_author"] = user_enum_author

        # User enumeration via REST API (keep existing)
        user_enum_rest = False
        try:
            r_status, _, r_body = client.get(base_url + "/wp-json/wp/v2/users")
            if r_status == 200 and '"slug":' in r_body and '"name":' in r_body:
                user_enum_rest = True
                findings.append(SecurityFinding(
                    category="Information Disclosure", severity="high",
                    title="WordPress REST API User Leak",
                    description="WP REST API exposes user data to unauthenticated requests.",
                    evidence="HTTP 200 on /wp-json/wp/v2/users",
                    remediation="Disable users endpoint for unauthenticated users.",
                    cwe_id="CWE-200", cvss_score=5.3
                ))
                Logger.warning("REST API user enumeration works.")
        except Exception:
            pass
        sec_results["user_enum_rest"] = user_enum_rest

        # Login protection
        login_protected = None
        try:
            l_status, l_headers, l_body = client.get(base_url + "/wp-login.php")
            if l_status == 200:
                # Check for rate-limit or captcha evidence
                if "captcha" in l_body.lower() or "recaptcha" in l_body.lower() or "limit_login" in l_body.lower():
                    login_protected = True
                elif "invalid_username" in l_body or "incorrect_password" in l_body:
                    login_protected = False
                else:
                    # Check if there's any lockout evidence
                    if "too many" in l_body.lower() or "locked" in l_body.lower():
                        login_protected = True
                    else:
                        login_protected = False
        except Exception:
            pass
        if login_protected is False:
            findings.append(SecurityFinding(
                category="Authentication", severity="medium",
                title="Login Page Lacks Brute-Force Protection",
                description="No rate-limiting, captcha, or lockout detected on wp-login.php.",
                evidence="/wp-login.php returns 200 with login form",
                remediation="Install a login security plugin (Limit Login Attempts, WPS Hide Login, reCAPTCHA).",
                cwe_id="CWE-307", cvss_score=5.5
            ))
            Logger.warning("Login page lacks brute-force protection.")
        elif login_protected:
            Logger.success("Login page has brute-force protection.")
        sec_results["login_protected"] = login_protected

        # Application Passwords probe
        app_passwords = None
        try:
            ap_status, _, ap_body = client.get(base_url + "/wp-json/wp/v2/users/me/application-passwords")
            if ap_status == 200:
                app_passwords = True
            elif ap_status in [401, 403]:
                app_passwords = False
            else:
                app_passwords = None
        except Exception:
            pass
        sec_results["application_passwords"] = app_passwords

        # Two-factor detection
        two_factor = None
        try:
            if "two-factor" in body.lower() or "2fa" in body.lower():
                two_factor = True
            else:
                # Check common 2FA plugin paths
                for plugin_path in ["/wp-content/plugins/two-factor/", "/wp-content/plugins/wp-2fa/",
                                     "/wp-content/plugins/miniorange-2fa/", "/wp-content/plugins/google-authenticator/"]:
                    tf_status, _, _ = client.get(base_url + plugin_path)
                    if tf_status == 200 or tf_status == 403:
                        two_factor = True
                        break
                if two_factor is None:
                    two_factor = False
        except Exception:
            pass
        sec_results["two_factor"] = two_factor

        # Directory listing
        dir_listing = []
        for dpath in ["/wp-content/uploads/", "/wp-includes/", "/wp-content/plugins/"]:
            try:
                dl_status, _, dl_body = client.get(base_url + dpath)
                if dl_status == 200 and ("Index of" in dl_body or "Parent Directory" in dl_body):
                    dir_listing.append(dpath)
                    findings.append(SecurityFinding(
                        category="Information Disclosure", severity="medium",
                        title=f"Directory Listing Enabled: {dpath}",
                        description=f"Directory listing is enabled — exposes file inventory to attackers.",
                        evidence=f"HTTP 200 on {dpath} with directory index",
                        remediation="Disable directory listing in web server config.",
                        cwe_id="CWE-548", cvss_score=4.0
                    ))
            except Exception:
                pass
        sec_results["directory_listing"] = dir_listing
        if dir_listing:
            Logger.warning(f"Directory listing enabled on: {', '.join(dir_listing)}")

        # PHP info exposure
        php_info_exposed = []
        for pp in WordPressQualityAnalyzer.PHP_INFO_PATHS:
            try:
                pi_status, _, pi_body = client.get(base_url + pp)
                if pi_status == 200 and ("PHP Version" in pi_body or "PHP License" in pi_body):
                    php_info_exposed.append(pp)
                    findings.append(SecurityFinding(
                        category="Information Disclosure", severity="high",
                        title=f"PHP Info Exposed: {pp}",
                        description="PHP info page reveals server configuration details.",
                        evidence=f"HTTP 200 on {pp} with PHP configuration",
                        remediation="Delete {pp} from web root.",
                        cwe_id="CWE-200", cvss_score=6.0
                    ))
            except Exception:
                pass
        sec_results["php_info_exposed"] = php_info_exposed

        # Auto-updates from config check
        sec_results["auto_updates"] = config_results.get("auto_updates")

        result["security"] = sec_results

        # === PERFORMANCE BASELINE ===
        perf_results = {}
        try:
            _, perf_headers, _ = client.get(base_url + "/")
            # Page cache headers
            cache_indicators = ["X-Cache", "CF-Cache-Status", "Age", "Cache-Control", "X-Varnish"]
            cache_found = {k: perf_headers.get(k) for k in cache_indicators if k in perf_headers}
            perf_results["page_cache"] = bool(cache_found)
            perf_results["cache_headers"] = cache_found
            if cache_found:
                Logger.info(f"Page cache detected: {cache_found}")

            # Object cache — check headers & common patterns
            obj_cache = None
            if "X-Cache" in perf_headers:
                obj_cache = "Redis" if "redis" in str(perf_headers).lower() else "page_cache"
            if not obj_cache:
                try:
                    _, oc_headers, _ = client.get(base_url + "/wp-content/")
                    if "x-object-cache" in str(oc_headers).lower() or "object-cache" in str(oc_headers).lower():
                        obj_cache = "Object Cache"
                except Exception:
                    pass
            perf_results["object_cache"] = bool(obj_cache) if obj_cache else None

            # CDN detection
            cdn = None
            cf = perf_headers.get("CF-Ray")
            if cf:
                cdn = "Cloudflare"
            else:
                via = perf_headers.get("Via", "")
                if "cloudfront" in via.lower():
                    cdn = "CloudFront"
                elif "cloudflare" in via.lower():
                    cdn = "Cloudflare"
                elif "fastly" in via.lower():
                    cdn = "Fastly"
                elif "akamai" in via.lower():
                    cdn = "Akamai"
            perf_results["cdn"] = cdn
            if cdn:
                Logger.info(f"CDN detected: {cdn}")
        except Exception:
            pass

        result["performance"] = perf_results

        # === GENERATE IMPROVEMENT ROADMAP ===
        roadmap = []
        def add_roadmap(priority, area, check, status, title, description, remediation, estimation, evidence=""):
            roadmap.append({
                "priority": priority, "area": area, "check": check, "status": status,
                "title": title, "description": description, "remediation": remediation,
                "estimation": estimation, "evidence": evidence,
            })

        # CRITICAL checks
        if wp_config_exposed:
            add_roadmap("CRITICAL", "Configuration", "wp_config_exposed", "FAIL",
                "wp-config.php is publicly accessible",
                "Database credentials, salts, and keys are exposed to the internet.",
                "Block /wp-config.php via .htaccess (Apache) or location block (nginx).",
                "5 minutes",
                "HTTP 200 on /wp-config.php")

        if backup_found:
            add_roadmap("CRITICAL", "Configuration", "backup_config", "FAIL",
                "Backup config files exposed",
                f"Found {len(backup_found)} backup copies of wp-config.php in web root.",
                "Remove all backup files from public_html. Store backups outside web root.",
                "10 minutes",
                f"Files: {', '.join(backup_found)}")

        if debug_enabled:
            add_roadmap("CRITICAL", "Configuration", "debug_mode", "FAIL",
                "WP_DEBUG enabled in production",
                "PHP error reporting is on — exposes file paths, DB errors, and stack traces.",
                "Set WP_DEBUG and WP_DEBUG_DISPLAY to false in wp-config.php.",
                "5 minutes",
                "PHP error messages visible on admin pages")

        # HIGH checks
        if version:
            parts = [int(x) for x in version.split(".")[:2]]
            if len(parts) == 2 and (parts[0] < 6 or (parts[0] == 6 and parts[1] < 4)):
                add_roadmap("HIGH", "Core Updates", "wp_version", "FAIL",
                    f"WordPress {version} is outdated",
                    f"Version {version} may have unpatched security vulnerabilities.",
                    "Update WordPress core to the latest version via Dashboard → Updates.",
                    "15 minutes",
                    f"Detected version: {version} via {source}")

        if not user_enum_rest:
            add_roadmap("HIGH", "Security Hardening", "rest_api_user_enum", "PASS",
                "REST API user enumeration blocked",
                "Unauthenticated users endpoint is properly restricted.",
                "No action needed — keep current configuration.",
                "N/A")

        if xmlrpc_enabled:
            add_roadmap("HIGH", "Security Hardening", "xmlrpc", "FAIL",
                "XML-RPC enabled",
                "XML-RPC allows brute-force attacks and DDoS amplification.",
                "Disable XML-RPC or restrict to specific IPs via .htaccess/nginx.",
                "10 minutes",
                "XML-RPC server accepts POST requests")

        if php_info_exposed:
            add_roadmap("HIGH", "Configuration", "php_info", "FAIL",
                f"PHP info page exposed: {', '.join(php_info_exposed)}",
                "Server configuration details are publicly visible.",
                "Delete phpinfo files from web root immediately.",
                "2 minutes",
                f"HTTP 200 on {', '.join(php_info_exposed)}")

        # MEDIUM checks
        if file_editor_disabled is False:
            add_roadmap("MEDIUM", "Security Hardening", "file_editor", "FAIL",
                "File editor enabled in admin",
                "Attackers with admin access can modify theme/plugin files.",
                "Add define('DISALLOW_FILE_EDIT', true); to wp-config.php.",
                "5 minutes",
                "/wp-admin/theme-editor.php accessible")

        if default_prefix:
            add_roadmap("MEDIUM", "Configuration", "wp_prefix", "FAIL",
                "Default table prefix (wp_)",
                "SQL injection impact is amplified with default prefix.",
                "Change $table_prefix in wp-config.php to a random value.",
                "30 minutes (requires DB update)",
                "wp_ prefix leaked in error message")

        if user_enum_author:
            add_roadmap("MEDIUM", "Security Hardening", "user_enum_author", "FAIL",
                "User enumeration via ?author=1",
                "Usernames can be discovered via redirect pattern.",
                "Block ?author= parameter or redirect to 404.",
                "10 minutes",
                "/?author=1 redirects to username URL")

        if dir_listing:
            add_roadmap("MEDIUM", "Configuration", "directory_listing", "FAIL",
                f"Directory listing on {', '.join(dir_listing)}",
                "File inventory is visible to attackers.",
                "Disable directory listing in web server config (Options -Indexes).",
                "5 minutes",
                f"Index of pages on: {', '.join(dir_listing)}")

        if login_protected is False:
            add_roadmap("MEDIUM", "Security Hardening", "login_protection", "FAIL",
                "Login page lacks brute-force protection",
                "Attackers can attempt unlimited password guesses.",
                "Install login security plugin (Limit Login Attempts, reCAPTCHA).",
                "15 minutes",
                "/wp-login.php without rate-limiting headers")

        if not perf_results.get("page_cache"):
            add_roadmap("MEDIUM", "Performance", "page_cache", "FAIL",
                "No page cache detected",
                "Every request hits PHP/DB — increases TTFB and server load.",
                "Enable page caching (WP Rocket, W3 Total Cache, or server-level cache).",
                "30 minutes",
                "No X-Cache or Age headers in response")

        # LOW checks — take immediate action but lower security impact
        if auto_updates is False:
            add_roadmap("LOW", "Configuration", "auto_updates", "WARN",
                "Automatic updates may not be configured",
                "Critical security updates may not be applied automatically.",
                "Enable automatic updates for minor core releases.",
                "10 minutes")

        if not perf_results.get("object_cache"):
            add_roadmap("LOW", "Performance", "object_cache", "WARN",
                "No object cache detected",
                "Without Redis/Memcached, DB query load is higher.",
                "Install Redis + Redis Object Cache plugin.",
                "30 minutes")

        if not perf_results.get("cdn"):
            add_roadmap("LOW", "Performance", "cdn", "WARN",
                "No CDN detected",
                "Global latency may be higher for international visitors.",
                "Consider Cloudflare (free plan works for most sites).",
                "15 minutes")

        if two_factor is False:
            add_roadmap("LOW", "Security Hardening", "two_factor", "WARN",
                "Two-factor authentication not detected",
                "Admin accounts lack an additional authentication layer.",
                "Install a 2FA plugin (WP 2FA, Two-Factor).",
                "15 minutes")

        result["improvement_roadmap"] = roadmap

        # Summary
        fail_count = sum(1 for r in roadmap if r["status"] == "FAIL")
        warn_count = sum(1 for r in roadmap if r["status"] == "WARN")
        priority_count = sum(1 for r in roadmap if r["priority"] in ("CRITICAL", "HIGH"))
        Logger.info(f"WP Quality: {fail_count} checks failing, {warn_count} warnings, {priority_count} critical/high priority items.")

        return result

class WordPressVulnScanner:
    """Matches WordPress core, plugins and themes against published vulnerabilities."""
    KIND_LABEL = {"core": "core", "plugin": "plugin", "theme": "theme"}

    @staticmethod
    def scan(url: str, client: HTTPClient, body: str, core_version: Optional[str], findings: List[SecurityFinding]) -> List[Dict]:
        Logger.scan("Checking WordPress core, plugins and themes against known vulnerabilities...")
        parsed = urllib.parse.urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        def fetch(u):
            status, _, text = client.get(u, timeout=10)
            return status, text

        components = wp_vulns.scan(base_url, body, core_version, fetch)
        for comp in components:
            vulns = comp["vulnerabilities"]
            if not vulns:
                continue
            label = f"{comp['name']} {comp['version']}"
            top = vulns[0]
            refs = "; ".join(f"{v['cve'] or 'no CVE'}: {v['title']}" for v in vulns[:3])
            target = f"version {comp['fixed_in']} or later" if comp["fixed_in"] else "the latest version (or replace it if no fix exists)"
            findings.append(SecurityFinding(
                category="Vulnerable Component",
                severity=comp["severity"],
                title=f"Vulnerable WordPress {WordPressVulnScanner.KIND_LABEL[comp['kind']]}: {label}",
                description=f"{label} has {len(vulns)} publicly disclosed vulnerabilit{'y' if len(vulns) == 1 else 'ies'}.",
                evidence=f"{len(vulns)} known: {refs}" + (f" (+{len(vulns) - 3} more)" if len(vulns) > 3 else ""),
                remediation=f"Update {comp['name']} to {target}.",
                cwe_id=top["cwe"] or "CWE-1104",
                cvss_score=top["cvss"],
            ))
            Logger.error(f"Vulnerable component: {label} ({len(vulns)} known vulnerabilities)")
        unchecked = [c["name"] for c in components if c["version"] and not c["checked"]]
        if unchecked:
            Logger.warning(f"Không tra cứu được dữ liệu lỗ hổng cho: {', '.join(unchecked[:8])}. Nên quét lại sau.")
        unknown = [c["name"] for c in components if not c["version"]]
        if unknown:
            Logger.info(f"Version not exposed, not assessed: {', '.join(unknown[:8])}")
        return components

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
        for js_path in list(set(js_files))[:10]: # Scan top 10 JS files to be efficient
            js_url = urllib.parse.urljoin(url, js_path)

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
            except Exception:
                pass

        return result

class ReconScanner:
    @staticmethod
    def probe_sensitive_paths(base_url: str, client: HTTPClient, findings: List[SecurityFinding], result: Dict) -> None:
        # --- Baseline 404 Check ---
        baseline_200_length = -1
        try:
            import uuid
            random_path = f"/{uuid.uuid4().hex[:12]}_not_exist"
            status_404, headers_404, body_404 = client.get(base_url + random_path, allow_redirects=False)
            # A site that refuses even a made-up path hides whether the sensitive ones exist
            result["paths_blocked"] = (status_404 <= 0 or status_404 in (403, 406, 429, 503)
                                       or is_challenge(headers_404, body_404))
            if status_404 == 200:
                baseline_200_length = len(body_404)
        except Exception:
            pass

        cvss = {"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.7}
        for path, signature, severity in SENSITIVE_PATHS:
            test_url = base_url + path
            status, _, test_body = client.get(test_url, allow_redirects=False)
            if status != 200 or not test_body:
                continue
            if baseline_200_length != -1 and abs(len(test_body) - baseline_200_length) < 50:
                continue
            # Error pages often echo the requested path; it must not count as the file's content
            if not re.search(signature, test_body[:65536].replace(path.lstrip("/"), "")):
                continue
            result["sensitive_files"].append({"path": path, "status": status})
            findings.append(SecurityFinding(
                category="Sensitive Data Exposure",
                severity=severity,
                title=f"Exposed Sensitive Path: {path}",
                description=f"Sensitive file or directory is publicly readable: {path}",
                evidence=f"HTTP 200 on {test_url}; content matches the expected file format",
                remediation="Remove the file from the web root or deny access in the web server configuration.",
                cwe_id="CWE-538" if severity in ("critical", "high") else "CWE-200",
                cvss_score=cvss[severity]
            ))
            Logger.error(f"SENSITIVE FILE EXPOSED: {path}")

    @staticmethod
    def scan(url: str, domain: str, client: HTTPClient, findings: List[SecurityFinding], active: bool = True) -> Dict:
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

        common_ports = [80, 443, 8080, 8443, 3000, 5000, 8000, 9000] if active else []
        for port in common_ports:
            client.check_cancelled()
            try:
                # Raises on closed ports and on non-public IPs (SSRF guard)
                sock = safe_create_connection((domain, port), timeout=1)
                sock.close()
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
            except (OSError, ValueError):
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

        if not active:
            # Passive mode: no path brute-forcing, OPTIONS or TRACE probes
            return result

        parsed_target = urllib.parse.urlparse(url)
        base_url = f"{parsed_target.scheme}://{parsed_target.netloc}"
        
        ReconScanner.probe_sensitive_paths(base_url, client, findings, result)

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
            client.check_cancelled()
            try:
                resp = requests.request('TRACE', url, timeout=5)
                if resp.status_code == 200:
                    findings.append(SecurityFinding(
                        category="Web Server Configuration",
                        severity="low",
                        title="HTTP TRACE Enabled (Cross-Site Tracing)",
                        description="TRACE echoes requests back. Modern browsers block cross-site TRACE, so this is mainly a hardening issue.",
                        evidence="TRACE request returned 200 OK",
                        remediation="Disable TRACE method in web server configuration.",
                        cwe_id="CWE-693",
                        cvss_score=3.7
                    ))
                    Logger.error("TRACE method enabled - XST vulnerability!")
            except Exception:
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
        passive = data.get('scan_mode') == 'passive'
        for key, config in COMPLIANCE_MAP.items():
            if passive and config.get("active_only"):
                results[key] = {
                    "id": config["id"], "std": config["std"], "name": config["name"],
                    "desc": config["desc"], "status": "NOT_TESTED",
                    "evidence": "Requires an active (authorized) scan."
                }
                continue
            try:
                is_pass = config["check"](data)
                gap = data.get('coverage', {}).get(config.get("area"))
                if is_pass and gap:
                    results[key] = {
                        "id": config["id"], "std": config["std"], "name": config["name"],
                        "desc": config["desc"], "status": "NOT_TESTED",
                        "evidence": f"Chưa đánh giá được: {COVERAGE_REASONS[gap]}."
                    }
                    continue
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
            f"| **Scan Type** | {'Passive (non-intrusive) Web Security Assessment' if data.get('scan_mode') == 'passive' else 'Automated Web Security Assessment'} |",
            f"| **Risk Rating** | **{risk_rating}** |",
            f"| **Risk Score** | {risk_score}/{max_p} ({risk_p:.1f}%) |",
            f"| **Total Findings** | {len(findings)} |",
            ""
        ]
        if data.get('scan_mode') == 'passive':
            md += [
                "> [!NOTE]",
                "> Passive scan: only publicly visible information was analyzed (TLS, headers, cookies, DNS, page content).",
                "> Active tests (SQL injection, XSS payloads, sensitive file discovery, port scan, CMS probing) were NOT performed.",
                "> Request an authorized deep scan for full coverage.",
                ""
            ]
        if data.get('coverage'):
            md += ["> [!WARNING]", "> Các hạng mục chưa đánh giá được, không nên hiểu là an toàn:"]
            md += [f"> - {COVERAGE_LABELS[a]}: {COVERAGE_REASONS[r]}" for a, r in data['coverage'].items()]
            md.append("")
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
            h_max = headers_res.get('max_score', 0) or 1
            headers_ok = headers_res.get('header_score', 0) / h_max >= 0.6
            checklist.append(("Security Headers", headers_ok, f"Score: {headers_res.get('header_score', 0)}/{h_max}", "Implement CSP, HSTS, and X-Frame-Options."))
            
            xss_res = data.get('xss', {})
            xss_ok = xss_res.get('risk_level', 'low') == 'low'
            checklist.append(("XSS Protection", xss_ok, "No direct XSS found" if xss_ok else "XSS vectors detected", "Sanitize all inputs, encode outputs."))
            
            sqli_res = data.get('sqli', {})
            sqli_ok = sqli_res.get('risk_level', 'low') == 'low' if sqli_res else True
            checklist.append(("SQL Injection", sqli_ok, "No SQLi found" if sqli_ok else "SQLi detected", "Use parameterized queries/ORMs."))
            
            cms_res = data.get('cms', {})
            if cms_res.get('detected'):
                roadmap = cms_res.get('improvement_roadmap', [])
                fail_count = sum(1 for r in roadmap if r["status"] == "FAIL")
                cms_ok = fail_count == 0
                checklist.append(("WordPress Backend Quality", cms_ok,
                    f"✅ All checks passed" if cms_ok else f"{fail_count} items need action — see report",
                    "Review improvement roadmap for prioritized fixes."))
            else:
                checklist.append(("WordPress Backend Quality", True, "N/A — not a WordPress site", "N/A"))
            
            secret_res = data.get('secrets', {})
            secrets_ok = len(secret_res.get('secrets_found', [])) == 0 if secret_res else True
            checklist.append(("Data Leakage", secrets_ok, "Safe" if secrets_ok else "Secrets exposed", "Remove hardcoded API keys from frontend."))

        if template_type in ["SEO", "FULL"]:
            seo_res = data.get('seo')
            seo_ok = seo_res.get('grade', 'F') in ('A', 'B') if seo_res else True
            seo_text = f"Score: {seo_res.get('score', 0)}/100, grade {seo_res.get('grade', '-')}" if seo_res else "N/A"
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
            f"**Overall SEO Score: {score}/100 (grade {seo_res.get('grade', '-')})**",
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
        if not cms or not cms.get('detected'):
            if cms and cms.get('plugins_detected'):
                md = ["## CMS (WordPress) Analysis", "", f"**Plugins Detected:** {len(cms.get('plugins_detected', []))}", ""]
                md.append("---")
                return md
            return []

        md = ["## WordPress Backend Quality Assessment", ""]

        # Environment summary
        env = cms.get("environment", {})
        md.append("### 1. Environment Fingerprint")
        md.append("")
        md.append("| Property | Value |")
        md.append("|----------|-------|")
        md.append(f"| **WordPress Version** | {cms.get('version', 'N/A')} ({cms.get('version_source', 'N/A')}) |")
        md.append(f"| **Theme** | {cms.get('theme', 'N/A')} v{cms.get('theme_version', '?')} |")
        md.append(f"| **Web Server** | {env.get('web_server', 'N/A')} |")
        md.append(f"| **PHP** | {env.get('php_version', 'N/A')} |")
        md.append(f"| **Plugins** | {len(cms.get('plugins_detected', []))} detected |")
        md.append("")

        # Configuration
        cfg = cms.get("config", {})
        md.append("### 2. Configuration Security")
        md.append("")
        md.append("| Check | Status |")
        md.append("|-------|--------|")
        md.append(f"| wp-config.php Exposed | {'❌ FAIL' if cfg.get('wp_config_exposed') else '✅ PASS'} |")
        md.append(f"| Backup Config Files | {'❌ FAIL (' + ', '.join(cfg.get('backup_files', [])) + ')' if cfg.get('backup_files') else '✅ PASS'} |")
        md.append(f"| WP_DEBUG in Production | {'❌ FAIL' if cfg.get('debug_enabled') else '✅ PASS'} |")
        md.append(f"| File Editor Disabled | {'❌ FAIL' if cfg.get('file_editor_disabled') is False else '✅ PASS'} |")
        md.append(f"| Default DB Prefix (wp_) | {'❌ FAIL' if cfg.get('default_prefix') else '✅ PASS'} |")
        md.append("")

        # Security
        sec = cms.get("security", {})
        md.append("### 3. Security Hardening")
        md.append("")
        md.append("| Check | Status |")
        md.append("|-------|--------|")
        md.append(f"| XML-RPC | {'❌ FAIL' if sec.get('xmlrpc_enabled') else '✅ PASS'} |")
        md.append(f"| User Enum (?author=x) | {'❌ FAIL' if sec.get('user_enum_author') else '✅ PASS'} |")
        md.append(f"| REST API User Leak | {'❌ FAIL' if sec.get('user_enum_rest') else '✅ PASS'} |")
        md.append(f"| Login Brute-Force Protection | {'✅ PASS' if sec.get('login_protected') else '❌ FAIL' if sec.get('login_protected') is False else 'ℹ️ N/A'} |")
        md.append(f"| Two-Factor Auth | {'✅ Detected' if sec.get('two_factor') else '❌ Not detected' if sec.get('two_factor') is False else 'ℹ️ N/A'} |")
        md.append(f"| Directory Listing | {'❌ FAIL (' + ', '.join(sec.get('directory_listing', [])) + ')' if sec.get('directory_listing') else '✅ PASS'} |")
        md.append(f"| PHP Info Exposed | {'❌ FAIL (' + ', '.join(sec.get('php_info_exposed', [])) + ')' if sec.get('php_info_exposed') else '✅ PASS'} |")
        md.append("")

        # Performance
        perf = cms.get("performance", {})
        md.append("### 4. Performance Baseline")
        md.append("")
        md.append("| Check | Status |")
        md.append("|-------|--------|")
        md.append(f"| Page Cache | {'✅ Detected' if perf.get('page_cache') else '❌ Not detected'} |")
        md.append(f"| Object Cache (Redis/Memcached) | {'✅ Detected' if perf.get('object_cache') else '❌ Not detected'} |")
        md.append(f"| CDN | {'✅ ' + perf.get('cdn', 'Detected') if perf.get('cdn') else '❌ Not detected'} |")
        md.append("")

        # Improvement Roadmap
        roadmap = cms.get("improvement_roadmap", [])
        if roadmap:
            md.append("### 5. WordPress Improvement Roadmap")
            md.append("")
            md.append("| Priority | Area | Check | Status | Estimation |")
            md.append("|----------|------|-------|--------|------------|")
            for item in roadmap:
                icon = "🔴" if item["priority"] == "CRITICAL" else "🟠" if item["priority"] == "HIGH" else "🟡" if item["priority"] == "MEDIUM" else "🔵"
                status_icon = "❌" if item["status"] == "FAIL" else "⚠️" if item["status"] == "WARN" else "✅"
                md.append(f"| {icon} **{item['priority']}** | {item['area']} | {item['title']} | {status_icon} | {item['estimation']} |")
            md.append("")

            # Detailed breakdown by priority
            for priority in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                items = [i for i in roadmap if i["priority"] == priority]
                if not items:
                    continue
                md.append(f"#### {priority} Priority")
                for item in items:
                    md.append("")
                    md.append(f"**{item['title']}**")
                    md.append(f"- *Description:* {item['description']}")
                    md.append(f"- *Remediation:* {item['remediation']}")
                    md.append(f"- *Estimation:* {item['estimation']}")
                    if item.get("evidence"):
                        md.append(f"- *Evidence:* `{item['evidence']}`")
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
            f"**Score: {seo.get('score', 0)}/100 (grade {seo.get('grade', '-')})**",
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
        total = sum(1 for r in results.values() if r['status'] != "NOT_TESTED")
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
            icon = {"PASS": "✅ PASS", "FAIL": "❌ FAIL"}.get(r['status'], "⚪ NOT TESTED")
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
    def __init__(self, callback=None):
        self.client = HTTPClient(timeout_seconds=15)
        self.findings = []
        self.callback = callback
        # Set when the scan ends without results, for the operator
        self.failure = None

    def cancel(self) -> None:
        self.client.cancel()

    @staticmethod
    def _coverage(ssl_result, points, injection_counts, recon_result, path_counts) -> Dict[str, str]:
        """Report areas that could not be tested, with a reason code. Areas left out were tested."""
        gaps = {}
        if ssl_result.get("assessed") is False:
            gaps["tls"] = "unreachable"
        sent, refused, _ = injection_counts
        if not points:
            gaps["injection"] = "no_inputs"
        elif sent and refused * 2 >= sent:
            gaps["injection"] = "blocked"
        sent, _, throttled = path_counts
        if recon_result.get("paths_blocked") or (sent and throttled * 2 >= sent):
            gaps["exposure"] = "blocked"
        return gaps

    def print_banner(self):
        banner = f"""
{'='*64}
                    TINH VO DIGITAL v{VERSION}
           OWASP | NIST | ISO 27001 Compliant Scanner
{'='*64}
        """
        print(banner)

    def run_scan(self, target_input: str, mode: str = "full"):
        """mode='passive' only reads public content (safe for untrusted/public users);
        mode='full' adds intrusive tests and must only run against authorized targets."""
        active = mode != "passive"
        if self.callback:
            _current_logger_callback.set(self.callback)
        try:
            target_url = normalize_url(target_input)
            # SSRF Protection Check
            validate_target_url(target_url)
            domain = get_domain(target_url)
        except ValueError as e:
            Logger.error(f"Security Alert: {e}")
            self.failure = "Địa chỉ không hợp lệ, không phân giải được hoặc thuộc mạng nội bộ."
            return None

        Logger.info(f"Starting {'full' if active else 'passive'} scan for: {target_url}")
        
        Logger.scan("Phase 1/12: Initial reconnaissance...")
        status, headers, body = self.client.get(target_url)

        if status <= 0:
            Logger.error(f"Cannot connect to target: {body}")
            self.failure = "Không kết nối được tới website."
            return None

        # Grading an error or anti-bot page would hand the client a good grade for a site nobody assessed
        problem = landing_problem(status, headers, body)
        if problem:
            Logger.error(problem)
            self.failure = problem
            return None

        Logger.success(f"Target reachable (HTTP {status})")

        Logger.scan("Phase 2/12: SSL/TLS analysis...")
        ssl_result = SSLScanner.scan(domain, self.findings)

        self.client.check_cancelled()

        Logger.scan("Phase 3/12: Security headers assessment...")
        header_result = HeaderScanner.scan(target_url, headers, self.findings)

        Logger.scan("Phase 4/12: Crawling for injection points, XSS and script analysis...")
        # Crawl first so the injection checks cover parameterized pages and GET forms, not only the typed URL
        mapper = AssetMapper(self.client) if active else AssetMapper(self.client, max_urls=10, max_depth=1)
        asset_results, graph_data = mapper.scan(target_url)
        points = collect_injection_points(target_url, body, asset_results) if active else []
        if active:
            Logger.info(f"Found {len(points)} parameterized endpoint(s) to test.")
        before = self.client.counts()
        xss_result = XSSScanner.scan(target_url, self.client, body, self.findings, active=active, points=points)

        Logger.scan("Phase 5/12: SQL Injection (SQLi) analysis" + ("..." if active else " skipped (passive mode)"))
        sqli_result = SQLIScanner.scan(target_url, self.client, self.findings, points=points) if active else {}
        injection_counts = tuple(b - a for a, b in zip(before, self.client.counts()))

        Logger.scan("Phase 6/12: WordPress backend quality analysis" + ("..." if active else " skipped (passive mode)"))
        cms_result = WordPressQualityAnalyzer.scan(target_url, self.client, body, self.findings) if active else {}
        if active and cms_result.get("detected"):
            cms_result["components"] = WordPressVulnScanner.scan(target_url, self.client, body, cms_result.get("version"), self.findings)

        Logger.scan("Phase 7/12: Secret and API Key exposure analysis...")
        secret_result = SecretScanner.scan(target_url, self.client, body, self.findings)

        Logger.scan("Phase 8/12: Deep reconnaissance and sensitive path detection...")
        before = self.client.counts()
        recon_result = ReconScanner.scan(target_url, domain, self.client, self.findings, active=active)
        path_counts = tuple(b - a for a, b in zip(before, self.client.counts()))
        coverage = self._coverage(ssl_result, points, injection_counts, recon_result, path_counts) if active else {}
        for area, reason in coverage.items():
            Logger.warning(f"{COVERAGE_LABELS[area]}: chưa đánh giá được ({COVERAGE_REASONS[reason]})")

        Logger.scan("Phase 9/12: Professional SEO Audit...")
        seo_result = SEOAnalyzer.analyze(target_url, body, headers, client=self.client)

        Logger.scan("Phase 10/12: Analyzing cookie security attributes...")
        cookies = CookieScanner.scan(headers, self.findings)

        Logger.scan(f"Phase 11/12: Asset map built ({len(graph_data.get('nodes', []))} nodes)...")

        Logger.scan("Phase 12/12: Evaluating ISO 27001 & SOC 2 Compliance...")

        # Internal data for report generation
        report_data = {
            "target": target_url,
            "domain": domain,
            "scan_mode": "full" if active else "passive",
            "coverage": coverage,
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
