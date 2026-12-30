"""WordPress core / plugin / theme vulnerability matching.

Components are discovered from the page HTML, their installed version is read from the
copy shipped on the site (plugin readme.txt "Stable tag", theme style.css "Version"),
and matched against WPVulnerability.net (free aggregate of CVE, Wordfence, Patchstack,
WPScan data). A component whose version cannot be determined is listed but never
reported as vulnerable, to avoid false positives. A failed lookup is marked
`checked: False`, so it is never presented as "no known vulnerabilities".

Pure module: network access goes through the `fetch(url) -> (status, body)` callable
the caller provides (the scanner's SSRF-guarded HTTP client).
"""
import html
import json
import re
import time
from typing import Callable, Dict, List, Optional, Tuple

API = "https://www.wpvulnerability.net"
MAX_PLUGINS = 20
MAX_THEMES = 3
CACHE_TTL = 12 * 3600

Fetch = Callable[[str], Tuple[int, str]]

_SEVERITY = {"c": "critical", "h": "high", "m": "medium", "l": "low", "n": "info",
             "critical": "critical", "high": "high", "medium": "medium", "low": "low", "none": "info"}
_ORDER = ["critical", "high", "medium", "low", "info"]
_cache: Dict[str, Tuple[float, dict]] = {}


def parse_version(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


def _cmp(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def affects(version: str, op: dict) -> bool:
    """Whether `version` falls inside the vulnerable range described by WPVulnerability's operator."""
    v = parse_version(version)
    if not v:
        return False
    lo, lo_op = op.get("min_version"), op.get("min_operator")
    hi, hi_op = op.get("max_version"), op.get("max_operator")
    if not lo and not hi:
        return str(op.get("unfixed")) == "1"
    if lo:
        c = _cmp(v, parse_version(lo))
        if (lo_op == "gt" and c <= 0) or (lo_op in (None, "ge") and c < 0):
            return False
    if hi:
        c = _cmp(v, parse_version(hi))
        if (hi_op == "lt" and c >= 0) or (hi_op in (None, "le") and c > 0):
            return False
    return True


def discover(body: str) -> Tuple[List[str], List[str]]:
    plugins = list(dict.fromkeys(re.findall(r"/wp-content/plugins/([a-z0-9_-]+)/", body or "", re.I)))
    themes = list(dict.fromkeys(re.findall(r"/wp-content/themes/([a-z0-9_-]+)/", body or "", re.I)))
    return [p.lower() for p in plugins][:MAX_PLUGINS], [t.lower() for t in themes][:MAX_THEMES]


def installed_version(kind: str, slug: str, base_url: str, body: str, fetch: Fetch,
                      core_version: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    if kind == "plugin":
        status, text = fetch(f"{base_url}/wp-content/plugins/{slug}/readme.txt")
        m = re.search(r"^\s*Stable tag:\s*([0-9][\w.\-]*)", text or "", re.I | re.M) if status == 200 else None
        if m:
            return m.group(1), "readme.txt"
        # Weak signal: asset ?ver= is often the WordPress version, so ignore it when equal
        m = re.search(rf"/wp-content/plugins/{re.escape(slug)}/[^\"'\s]+\?ver=([0-9][\w.\-]*)", body or "")
        if m and m.group(1) != core_version:
            return m.group(1), "asset version"
    else:
        status, text = fetch(f"{base_url}/wp-content/themes/{slug}/style.css")
        m = re.search(r"^\s*\*?\s*Version:\s*([0-9][\w.\-]*)", text or "", re.I | re.M) if status == 200 else None
        if m:
            return m.group(1), "style.css"
    return None, None


def lookup(kind: str, slug: str, fetch: Fetch) -> Optional[dict]:
    """The service's record (also returned for components it does not know, with no
    vulnerabilities), or None when the lookup failed. Failures are not cached."""
    key = f"{kind}/{slug}"
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return hit[1]
    data = None
    status, text = fetch(f"{API}/{kind}/{slug}/")
    if status == 200:
        try:
            payload = json.loads(text)
            if not payload.get("error"):
                data = payload.get("data") or None
        except (ValueError, AttributeError):
            data = None
    if data:
        _cache[key] = (time.time(), data)
    return data


def _vuln_summary(v: dict) -> dict:
    impact = v.get("impact") or {}
    cvss = impact.get("cvss3") or impact.get("cvss") or {}
    sources = v.get("source") or []
    cve = next((s.get("id") for s in sources if str(s.get("id", "")).startswith("CVE-")), None)
    # Prefer a human-readable advisory name; core records often only carry the CVE text
    title = next((s.get("name") for s in sources if s.get("name") and not str(s.get("id", "")).startswith("CVE-")), None)
    title = title or next((s.get("name") for s in sources if s.get("name") and s.get("name") != s.get("id")), None)
    title = title or next((re.sub(r"^\[\w+\]\s*", "", s.get("description") or "")[:140] for s in sources if s.get("description")), None)
    op = v.get("operator") or {}
    cwe = (impact.get("cwe") or [{}])[0].get("cwe")
    return {
        "title": html.unescape(title or v.get("name") or ""),
        "cve": cve,
        "severity": _SEVERITY.get(str(cvss.get("severity", "")).lower(), "medium"),
        "cvss": float(cvss.get("score") or 0),
        "cwe": cwe,
        "fixed_in": op.get("max_version") if op.get("max_operator") == "lt" else None,
        "unfixed": str(op.get("unfixed")) == "1",
    }


def assess(kind: str, slug: str, version: Optional[str], fetch: Fetch) -> dict:
    data = lookup(kind, slug, fetch)
    comp = {"kind": kind, "slug": slug, "name": (data or {}).get("name") or slug, "version": version,
            "checked": bool(data and version), "vulnerabilities": [], "severity": None, "fixed_in": None, "closed": bool((data or {}).get("closed"))}
    if not data or not version:
        return comp
    # Core lookups are per exact version, so every returned record applies (no range operator)
    vulns = [_vuln_summary(v) for v in data.get("vulnerability") or []
             if kind == "core" or affects(version, v.get("operator") or {})]
    vulns.sort(key=lambda x: (_ORDER.index(x["severity"]), -x["cvss"]))
    comp["vulnerabilities"] = vulns
    if vulns:
        comp["severity"] = vulns[0]["severity"]
        fixes = [parse_version(x["fixed_in"]) for x in vulns if x["fixed_in"]]
        if fixes and not any(x["unfixed"] for x in vulns):
            comp["fixed_in"] = ".".join(str(n) for n in max(fixes))
    return comp


def scan(base_url: str, body: str, core_version: Optional[str], fetch: Fetch) -> List[dict]:
    components = []
    if core_version:
        components.append(assess("core", core_version, core_version, fetch))
        components[-1].update(name="WordPress core", slug="wordpress")
    plugins, themes = discover(body)
    for kind, slugs in (("plugin", plugins), ("theme", themes)):
        for slug in slugs:
            version, source = installed_version(kind, slug, base_url, body, fetch, core_version)
            comp = assess(kind, slug, version, fetch)
            comp["version_source"] = source
            components.append(comp)
    return components
