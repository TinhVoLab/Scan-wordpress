"""SEO audit: multi-page crawl, indexability, on-page, links, rich results and Core Web Vitals.

Output keeps the legacy shape (`score`, `findings` with status/impact) used by the terminal
UI and Markdown report, and adds `issues` (one entry per problem, with severity and the
affected URLs), `pages`, `pagespeed` and `stats` for the client PDF.

All requests go through the scanner's SSRF-guarded HTTP client. The crawl only reads
public pages a search engine would read and honours robots.txt.
"""
import json
import os
import re
import urllib.parse
import urllib.robotparser
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BeautifulSoup = None
    BS4_AVAILABLE = False

MAX_PAGES = int(os.getenv("SEO_MAX_PAGES", "25"))
MAX_LINK_CHECKS = int(os.getenv("SEO_MAX_LINK_CHECKS", "60"))
CRAWL_WORKERS = 4
PSI_API = "https://www.googleapis.com/pagespeedonline/v5/runPagespeed"
SKIP_EXT = re.compile(r"\.(jpe?g|png|gif|webp|avif|svg|ico|pdf|zip|rar|7z|mp4|mp3|webm|css|js|json|xml|txt|docx?|xlsx?|pptx?)$", re.I)

# Area ids shared with the report
AREAS = {
    "performance": "Performance",
    "indexing": "Indexing",
    "onpage": "On-page",
    "links": "Links",
    "rich": "Rich results",
}
LEGACY_IMPACT = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
PENALTY = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}


def _host(u: str) -> str:
    h = (urllib.parse.urlparse(u).hostname or "").lower()
    return h[4:] if h.startswith("www.") else h


def _normalize(u: str) -> str:
    p = urllib.parse.urlparse(u)
    path = p.path or "/"
    return urllib.parse.urlunparse((p.scheme.lower(), p.netloc.lower(), path, "", p.query, ""))


def parse_page(url: str, html: str, headers: Dict) -> Dict:
    """Extract every SEO-relevant fact from one HTML page."""
    soup = BeautifulSoup(html or "", "html.parser")
    h = {k.lower(): v for k, v in (headers or {}).items()}

    def meta(name=None, prop=None):
        tag = soup.find("meta", attrs={"name": re.compile(f"^{name}$", re.I)} if name else {"property": prop})
        return (tag.get("content") or "").strip() if tag else ""

    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    robots = f"{meta('robots')} {h.get('x-robots-tag', '')}".lower()
    canon_tag = soup.find("link", rel=lambda v: v and "canonical" in [x.lower() for x in (v if isinstance(v, list) else [v])])
    canonical = urllib.parse.urljoin(url, canon_tag.get("href", "")) if canon_tag and canon_tag.get("href") else ""

    links = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("#", "mailto:", "tel:", "javascript:", "zalo:", "sms:")):
            continue
        absu = urllib.parse.urljoin(url, href).split("#")[0]
        if absu.startswith(("http://", "https://")):
            links.append(absu)

    images = []
    for img in soup.find_all("img"):
        images.append({
            "src": urllib.parse.urljoin(url, img.get("src") or img.get("data-src") or ""),
            "alt": bool((img.get("alt") or "").strip()) or img.get("role") == "presentation",
            "sized": bool(img.get("width") and img.get("height")),
        })

    schema_types = []
    for s in soup.find_all("script", type="application/ld+json"):
        try:
            data = json.loads(s.string or s.get_text() or "")
        except ValueError:
            continue
        stack = data if isinstance(data, list) else [data]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                t = node.get("@type")
                schema_types += t if isinstance(t, list) else ([t] if t else [])
                stack += node.get("@graph", []) if isinstance(node.get("@graph"), list) else []

    body = soup.body or soup
    for t in body.find_all(["script", "style", "noscript", "template"]):
        t.decompose()
    words = len(body.get_text(" ", strip=True).split())

    html_tag = soup.find("html")
    return {
        "url": url,
        "title": title,
        "description": meta("description"),
        "h1": [x.get_text(" ", strip=True) for x in soup.find_all("h1")],
        "canonical": canonical,
        "noindex": "noindex" in robots,
        "viewport": bool(meta("viewport")),
        "lang": (html_tag.get("lang") or "").strip() if html_tag else "",
        "og_title": meta(prop="og:title"),
        "og_image": meta(prop="og:image"),
        "schema": sorted(set(str(t) for t in schema_types)),
        "words": words,
        "links": list(dict.fromkeys(links)),
        "images": images,
    }


def _robots(base_url: str, client):
    rp = urllib.robotparser.RobotFileParser()
    status, _, text = client.get(f"{base_url}/robots.txt", timeout=10)
    found = status == 200 and bool(text.strip())
    rp.parse(text.splitlines() if found else [])
    return rp, found, (rp.site_maps() or []) if found else [], text if found else ""


def crawl(start_url: str, first_html: str, first_headers: Dict, client, robots) -> Dict:
    """Breadth-first crawl of same-site HTML pages, honouring robots.txt."""
    site = _host(start_url)
    pages, redirects, link_status = [], {}, {}
    seen = {_normalize(start_url)}
    first = parse_page(start_url, first_html, first_headers)
    first["status"] = 200
    pages.append(first)
    frontier = [l for l in first["links"] if _host(l) == site]

    def fetch(u):
        status, headers, body = client.get(u, allow_redirects=False, timeout=12)
        return u, status, headers, body

    with ThreadPoolExecutor(CRAWL_WORKERS) as pool:
        while frontier and len(pages) < MAX_PAGES:
            batch = []
            for u in frontier:
                n = _normalize(u)
                if n in seen or SKIP_EXT.search(urllib.parse.urlparse(u).path) or not robots.can_fetch("*", u):
                    continue
                seen.add(n)
                batch.append(u)
                if len(pages) + len(batch) >= MAX_PAGES:
                    break
            frontier = []
            for u, status, headers, body in pool.map(fetch, batch):
                link_status[u] = status
                if 300 <= status < 400:
                    loc = urllib.parse.urljoin(u, {k.lower(): v for k, v in headers.items()}.get("location", ""))
                    redirects[u] = loc
                    if _host(loc) == site:
                        frontier.append(loc)
                    continue
                ctype = {k.lower(): v for k, v in headers.items()}.get("content-type", "")
                if status != 200 or "html" not in ctype:
                    continue
                page = parse_page(u, body, headers)
                page["status"] = status
                pages.append(page)
                frontier += [l for l in page["links"] if _host(l) == site]

        # Status of internal links that were linked but not crawled
        linked = {}
        for p in pages:
            for l in p["links"]:
                if _host(l) == site and not SKIP_EXT.search(urllib.parse.urlparse(l).path) and robots.can_fetch("*", l):
                    linked.setdefault(l, p["url"])
        unchecked = [l for l in linked if l not in link_status and _normalize(l) not in {_normalize(p["url"]) for p in pages}]
        for u, status, headers, _ in pool.map(fetch, unchecked[:MAX_LINK_CHECKS]):
            link_status[u] = status
            if 300 <= status < 400:
                redirects[u] = urllib.parse.urljoin(u, {k.lower(): v for k, v in headers.items()}.get("location", ""))

    broken = [{"url": u, "status": s, "source": linked.get(u, "")} for u, s in link_status.items() if s >= 400]
    via_redirect = [{"url": u, "to": t, "source": linked.get(u, "")} for u, t in redirects.items() if u in linked]
    return {"pages": pages, "broken": broken, "redirect_links": via_redirect,
            "links_checked": len(link_status), "links_total": len(linked)}


def pagespeed(url: str, client, strategy: str) -> Optional[Dict]:
    """Lighthouse lab metrics + Chrome UX field data via PageSpeed Insights (needs PAGESPEED_API_KEY)."""
    key = os.getenv("PAGESPEED_API_KEY", "")
    settings = os.getenv("XDSCAN_SETTINGS")
    if not key and settings:
        try:
            with open(settings, encoding="utf-8") as fh:
                key = json.load(fh).get("pagespeedApiKey", "")
        except (OSError, ValueError):
            key = ""
    if not key:
        return {"error": "PAGESPEED_API_KEY not configured"}
    q = urllib.parse.urlencode({
        "url": url, "strategy": strategy, "category": "performance", "key": key,
        "fields": "lighthouseResult(categories/performance/score,audits),loadingExperience(overall_category,metrics)",
    })
    status, _, body = client.get(f"{PSI_API}?{q}", timeout=90)
    if status != 200:
        return {"error": f"PageSpeed HTTP {status}"}
    try:
        d = json.loads(body)
        lh = d["lighthouseResult"]
        a = lh["audits"]
    except (ValueError, KeyError):
        return {"error": "Unexpected PageSpeed response"}
    if (lh.get("categories", {}).get("performance") or {}).get("score") is None:
        # Lighthouse could not finish (blocked, timeout): report "not measured", never 0/100
        return {"error": "Lighthouse returned no performance score"}

    def num(k):
        return (a.get(k) or {}).get("numericValue")

    opportunities = []
    for k, v in a.items():
        savings = (v.get("details") or {}).get("overallSavingsMs") or (v.get("metricSavings") or {}).get("LCP") or 0
        if savings and (v.get("score") is None or v.get("score") < 0.9):
            opportunities.append({"id": k, "title": v.get("title", k), "savings_ms": round(savings)})
    opportunities.sort(key=lambda o: -o["savings_ms"])

    field_metrics = (d.get("loadingExperience") or {}).get("metrics") or {}
    field = {k: m.get("percentile") for k, m in field_metrics.items()
             if k in ("LARGEST_CONTENTFUL_PAINT_MS", "CUMULATIVE_LAYOUT_SHIFT_SCORE", "INTERACTION_TO_NEXT_PAINT")}
    return {
        "score": round(lh["categories"]["performance"]["score"] * 100),
        "lcp_ms": num("largest-contentful-paint"),
        "cls": num("cumulative-layout-shift"),
        "tbt_ms": num("total-blocking-time"),
        "fcp_ms": num("first-contentful-paint"),
        "field": field,
        "field_category": (d.get("loadingExperience") or {}).get("overall_category"),
        "opportunities": opportunities[:5],
    }


class _Issues:
    def __init__(self):
        self.items, self.passed = [], []

    def add(self, id_, area, severity, title, detail, urls=None):
        urls = list(dict.fromkeys(urls or []))
        self.items.append({"id": id_, "area": area, "severity": severity, "title": title,
                           "detail": detail, "urls": urls[:15], "count": len(urls)})

    def ok(self, id_, area, title):
        self.passed.append({"id": id_, "area": area, "title": title})


def evaluate(start_url: str, robots_found: bool, robots_text: str, sitemap_found: bool,
             https_redirect: Optional[bool], crawl_result: Dict, psi: Dict) -> _Issues:
    """Turn crawl facts into scored issues."""
    I = _Issues()
    pages = crawl_result["pages"]
    home = pages[0]

    def canonicalized(p):
        return bool(p["canonical"]) and _normalize(p["canonical"]) != _normalize(p["url"])

    # Variants that canonicalize elsewhere (e.g. ?utm=, ?ref=) are treated as Google treats them:
    # not separate pages, so they are excluded from duplicate and on-page checks.
    indexable = [p for p in pages if not p["noindex"] and not canonicalized(p)]

    # --- Indexing ---
    if not robots_found:
        I.add("robots_missing", "indexing", "low", "robots.txt missing", "No robots.txt; crawlers get no guidance or sitemap location.")
    elif re.search(r"(?im)^\s*disallow:\s*/\s*$", robots_text) and not re.search(r"(?im)^\s*allow:\s*/\S", robots_text):
        I.add("robots_blocks_all", "indexing", "critical", "robots.txt blocks the whole site", "A 'Disallow: /' rule blocks search engines from crawling the site.")
    else:
        I.ok("robots", "indexing", "robots.txt present")
    if sitemap_found:
        I.ok("sitemap", "indexing", "XML sitemap found")
    else:
        I.add("sitemap_missing", "indexing", "medium", "XML sitemap not found", "No sitemap in robots.txt or at /sitemap.xml, /sitemap_index.xml, /wp-sitemap.xml.")
    if home["noindex"]:
        I.add("home_noindex", "indexing", "critical", "Homepage is set to noindex", "The homepage tells search engines not to index it.", [home["url"]])
    noindex = [p["url"] for p in pages[1:] if p["noindex"]]
    if noindex:
        I.add("pages_noindex", "indexing", "medium", "Pages excluded from search (noindex)", "Verify these pages are meant to be hidden from Google.", noindex)
    if urllib.parse.urlparse(start_url).scheme != "https":
        I.add("no_https", "indexing", "high", "Site is not served over HTTPS", "Google prefers HTTPS and browsers mark HTTP pages as not secure.")
    elif https_redirect is False:
        I.add("https_redirect_missing", "indexing", "medium", "HTTP does not redirect to HTTPS", "Two versions of the site may be indexed.")
    # A parameter variant pointing to its clean URL is correct; a distinct page pointing elsewhere is suspicious
    canon_elsewhere = [p["url"] for p in pages if canonicalized(p) and not urllib.parse.urlparse(p["url"]).query]
    missing_canon = [p["url"] for p in indexable if not p["canonical"]]
    if missing_canon:
        I.add("canonical_missing", "indexing", "low", "Canonical tag missing", "Without a canonical URL, duplicate URLs can split ranking signals.", missing_canon)
    if canon_elsewhere:
        I.add("canonical_other", "indexing", "info", "Canonical points to another URL", "These pages declare a different canonical URL; confirm this is intended.", canon_elsewhere)

    # --- On-page ---
    def dupes(field):
        seen = {}
        for p in indexable:
            v = p[field].strip().lower()
            if v:
                seen.setdefault(v, []).append(p["url"])
        return [u for urls in seen.values() if len(urls) > 1 for u in urls]

    no_title = [p["url"] for p in indexable if not p["title"]]
    bad_title = [p["url"] for p in indexable if p["title"] and not 30 <= len(p["title"]) <= 65]
    no_desc = [p["url"] for p in indexable if not p["description"]]
    bad_desc = [p["url"] for p in indexable if p["description"] and not 70 <= len(p["description"]) <= 160]
    no_h1 = [p["url"] for p in indexable if not p["h1"]]
    multi_h1 = [p["url"] for p in indexable if len(p["h1"]) > 1]
    thin = [p["url"] for p in indexable if p["words"] < 250]
    for cond, args in [
        (no_title, ("title_missing", "onpage", "high", "Missing title tag", "The title is the main headline shown on Google.")),
        (dupes("title"), ("title_duplicate", "onpage", "medium", "Duplicate title tags", "Several pages share the same title, so Google cannot tell them apart.")),
        (bad_title, ("title_length", "onpage", "low", "Title too short or too long", "Aim for 30 to 65 characters so the title is not cut off.")),
        (no_desc, ("desc_missing", "onpage", "medium", "Missing meta description", "Google writes its own snippet, often less persuasive.")),
        (dupes("description"), ("desc_duplicate", "onpage", "low", "Duplicate meta descriptions", "Repeated descriptions reduce click-through.")),
        (bad_desc, ("desc_length", "onpage", "low", "Meta description length", "Aim for 70 to 160 characters.")),
        (no_h1, ("h1_missing", "onpage", "medium", "Missing H1 heading", "Each page needs one main heading describing its topic.")),
        (multi_h1, ("h1_multiple", "onpage", "low", "Multiple H1 headings", "Use a single H1 per page.")),
        (thin, ("thin_content", "onpage", "low", "Thin content (under 250 words)", "Pages with little text rarely rank for competitive queries.")),
    ]:
        if cond:
            I.add(*args, urls=cond)
        else:
            I.ok(args[0], args[1], args[3])
    if not home["viewport"]:
        I.add("viewport_missing", "onpage", "high", "Not mobile-friendly (no viewport)", "Google indexes the mobile version first.", [home["url"]])
    if not home["lang"]:
        I.add("lang_missing", "onpage", "low", "Page language not declared", "Add lang=\"vi\" so search engines and screen readers know the language.", [home["url"]])
    no_alt = [p["url"] for p in pages if any(not i["alt"] for i in p["images"])]
    alt_count = sum(1 for p in pages for i in p["images"] if not i["alt"])
    if no_alt:
        I.add("img_alt_missing", "onpage", "low", f"{alt_count} images missing alt text", "Alt text helps images rank in Google Images and aids accessibility.", no_alt)

    # --- Links ---
    if crawl_result["broken"]:
        I.add("broken_links", "links", "high", f"{len(crawl_result['broken'])} broken internal links",
              "Links leading to error pages waste crawl budget and frustrate visitors.",
              [f"{b['url']} (HTTP {b['status']}, linked from {b['source']})" for b in crawl_result["broken"]])
    else:
        I.ok("broken_links", "links", "No broken internal links found")
    if crawl_result["redirect_links"]:
        I.add("redirect_links", "links", "low", "Internal links pointing to redirects",
              "Link directly to the final URL to save a round trip and keep link equity.",
              [f"{r['url']} → {r['to']}" for r in crawl_result["redirect_links"]])

    # --- Rich results / social ---
    if not home["schema"]:
        I.add("schema_missing", "rich", "low", "No structured data (schema.org)",
              "Structured data (Organization, LocalBusiness, Product…) enables rich results on Google.", [home["url"]])
    else:
        I.ok("schema", "rich", f"Structured data: {', '.join(home['schema'][:5])}")
    no_og = [p["url"] for p in indexable if not (p["og_title"] and p["og_image"])]
    if no_og:
        I.add("og_missing", "rich", "low", "Missing Open Graph tags", "Links shared on Facebook and Zalo show no proper title or image.", no_og)

    # --- Performance (PageSpeed) ---
    for strategy, label in (("mobile", "mobile"), ("desktop", "desktop")):
        r = (psi or {}).get(strategy) or {}
        if not r or r.get("error"):
            continue
        sev_score = "high" if r["score"] < 50 else "medium" if r["score"] < 90 else None
        if sev_score:
            I.add(f"perf_score_{strategy}", "performance", sev_score if strategy == "mobile" else ("medium" if sev_score == "high" else "low"),
                  f"Slow {label} performance ({r['score']}/100)", f"Google PageSpeed {label} score is {r['score']}/100.")
        else:
            I.ok(f"perf_score_{strategy}", "performance", f"Fast {label} performance ({r['score']}/100)")
        if strategy != "mobile":
            continue
        lcp, cls, inp = r.get("lcp_ms") or 0, r.get("cls") or 0, (r.get("field") or {}).get("INTERACTION_TO_NEXT_PAINT")
        if lcp > 2500:
            I.add("lcp", "performance", "high" if lcp > 4000 else "medium", f"Slow main content load (LCP {lcp / 1000:.1f}s)",
                  "Largest Contentful Paint should be under 2.5 seconds.")
        if cls > 0.1:
            I.add("cls", "performance", "high" if cls > 0.25 else "medium", f"Layout shifts while loading (CLS {cls:.2f})",
                  "Cumulative Layout Shift should be under 0.1.")
        if inp and inp > 200:
            I.add("inp", "performance", "high" if inp > 500 else "medium", f"Slow response to interaction (INP {inp} ms)",
                  "Interaction to Next Paint should be under 200 ms (real-user data).")
    return I


SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def grade_of(score: int, worst: Optional[str]) -> str:
    """Same rule as the PDF (frontend/src/report/analyze.js gradeOf): a severe issue caps the
    grade, so a critical problem can never hide behind a good average."""
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    cap = {"critical": "D", "high": "C", "medium": "B"}.get(worst or "")
    return max(grade, cap) if cap else grade


def score_of(items: List[Dict], performance_measured: bool = True) -> int:
    # Performance is only scored when PageSpeed data exists; an unmeasured area is not a perfect one
    areas = {a: 100 for a in AREAS if a != "performance" or performance_measured}
    for it in items:
        if it["area"] in areas:
            areas[it["area"]] = max(0, areas[it["area"]] - PENALTY.get(it["severity"], 0))
    return round(sum(areas.values()) / len(areas))


def worst_of(items: List[Dict]) -> Optional[str]:
    return next((s for s in SEVERITY_ORDER if any(i["severity"] == s for i in items)), None)


class SEOAnalyzer:
    @staticmethod
    def analyze(url: str, html_content: str, headers: Dict, client=None) -> Dict:
        if not BS4_AVAILABLE:
            return {"score": 0, "findings": [{"category": "System", "title": "BeautifulSoup Missing", "status": "WARN",
                                              "impact": "High", "description": "Install beautifulsoup4.", "weight": 0}],
                    "issues": [], "version": "SEO Pro v3"}
        parsed = urllib.parse.urlparse(url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"

        if client is None:
            crawl_result = {"pages": [dict(parse_page(url, html_content, headers), status=200)], "broken": [],
                            "redirect_links": [], "links_checked": 0, "links_total": 0}
            robots_found, robots_text, sitemap_found, https_redirect, psi = True, "", True, None, {}
        else:
            # PageSpeed runs in parallel with the crawl (each call takes ~30 s)
            with ThreadPoolExecutor(2) as pool:
                psi_jobs = {s: pool.submit(pagespeed, url, client, s) for s in ("mobile", "desktop")}
                robots, robots_found, sitemaps, robots_text = _robots(base_url, client)
                sitemap_found = False
                for sm in list(sitemaps) + [f"{base_url}/sitemap.xml", f"{base_url}/sitemap_index.xml", f"{base_url}/wp-sitemap.xml"]:
                    st, _, body = client.get(sm, timeout=10)
                    if st == 200 and re.search(r"<(urlset|sitemapindex)\b", body or "", re.I):
                        sitemap_found = True
                        break
                https_redirect = None
                if parsed.scheme == "https":
                    st, h, _ = client.get(f"http://{parsed.netloc}{parsed.path or '/'}", allow_redirects=False, timeout=10)
                    loc = {k.lower(): v for k, v in h.items()}.get("location", "")
                    https_redirect = (300 <= st < 400 and loc.startswith("https://")) if st > 0 else None
                crawl_result = crawl(url, html_content, headers, client, robots)
                psi = {s: job.result() for s, job in psi_jobs.items()}

        issues = evaluate(url, robots_found, robots_text, sitemap_found, https_redirect, crawl_result, psi)
        pages = crawl_result["pages"]
        findings = [{"category": AREAS[i["area"]], "title": i["title"],
                     "status": "FAIL" if i["severity"] in ("critical", "high") else "WARN",
                     "impact": LEGACY_IMPACT[i["severity"]],
                     "description": i["detail"] + (f" ({i['count']} URL)" if i["count"] > 1 else ""), "weight": 0}
                    for i in issues.items]
        findings += [{"category": AREAS[p["area"]], "title": p["title"], "status": "PASS", "impact": "Info",
                      "description": "OK", "weight": 0} for p in issues.passed]
        home = pages[0]
        measured = bool((psi or {}).get("mobile") and not psi["mobile"].get("error"))
        score, worst = score_of(issues.items, measured), worst_of(issues.items)
        grade = grade_of(score, worst)
        return {
            "score": score,
            "grade": grade,
            # Set when the grade was lowered by the most severe issue
            "capped_by": worst if grade != grade_of(score, None) else None,
            "performance_measured": measured,
            "findings": findings,
            "issues": issues.items,
            "passed": issues.passed,
            "pages": [{k: p[k] for k in ("url", "status", "title", "description", "words", "noindex", "canonical")} | {"h1": p["h1"][:1]}
                      for p in pages],
            "pagespeed": psi,
            "stats": {"pages_crawled": len(pages), "links_checked": crawl_result["links_checked"],
                      "links_total": crawl_result["links_total"], "broken_links": len(crawl_result["broken"])},
            "metadata": {"title": home["title"], "description": home["description"]},
            "total_checks": len(issues.items) + len(issues.passed),
            "passed_count": len(issues.passed),
            "version": "SEO Pro v3",
        }
