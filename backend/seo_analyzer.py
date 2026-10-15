import re
import urllib.parse
from typing import Dict, List, Any

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BeautifulSoup = None
    BS4_AVAILABLE = False

class SEOAnalyzer:
    # Weighted scoring system based on SEO impact
    IMPACT_WEIGHTS = {
        "Critical": 15,  # Title, Canonical, Viewport
        "High": 10,      # Meta desc, H1, Internal links, robots.txt, sitemap, HTTPS
        "Medium": 5,     # H2, Word count, Alt text, Structured Data, Hierarchy
        "Low": 2,        # Favicon, Twitter Cards, Lazy loading, URL structure, Lang
        "Info": 0        # WordPress plugin detection
    }

    @staticmethod
    def analyze(url: str, html_content: str, headers: Dict, client=None) -> Dict:
        if not BS4_AVAILABLE or not BeautifulSoup:
            return {
                "score": 0,
                "total_checks": 1,
                "passed": 0,
                "findings": [{
                    "category": "System",
                    "title": "BeautifulSoup Missing",
                    "status": "WARN",
                    "impact": "High",
                    "description": "bs4 package is not installed; install beautifulsoup4 to enable HTML SEO analysis.",
                    "weight": 0
                }],
                "metadata": {},
                "content_analysis": {},
                "links": {},
                "social": {},
                "technical": {},
                "wordpress_specific": {},
                "version": "SEO Pro v2.1"
            }
        soup = BeautifulSoup(html_content, 'html.parser')
        parsed_url = urllib.parse.urlparse(url)
        base_domain = parsed_url.netloc
        base_url = f"{parsed_url.scheme}://{base_domain}"
        
        results = {
            "score": 0,
            "total_checks": 0,
            "passed": 0,
            "findings": [],
            "metadata": {},
            "content_analysis": {},
            "links": {},
            "social": {},
            "technical": {},
            "wordpress_specific": {},
            "version": "SEO Pro v2.1"
        }

        def add_finding(category, title, status, impact, description):
            results["total_checks"] += 1
            if status == "PASS":
                results["passed"] += 1
            
            results["findings"].append({
                "category": category,
                "title": title,
                "status": status,
                "impact": impact,
                "description": description,
                "weight": SEOAnalyzer.IMPACT_WEIGHTS.get(impact, 0)
            })

        # --- 1. METADATA ANALYSIS ---
        title_tag = soup.find('title')
        if title_tag:
            title_text = title_tag.get_text().strip()
            results["metadata"]["title"] = title_text
            if 30 <= len(title_text) <= 60:
                add_finding("Metadata", "Title Tag Length", "PASS", "Critical", f"Optimal length ({len(title_text)} chars).")
            else:
                add_finding("Metadata", "Title Tag Length", "WARN", "Critical", f"Length is {len(title_text)} chars. Recommended: 30-60.")
        else:
            add_finding("Metadata", "Missing Title Tag", "FAIL", "Critical", "No <title> tag found. Fundamental for SEO.")

        meta_desc = soup.find('meta', attrs={'name': 'description'})
        if meta_desc and meta_desc.get('content'):
            desc_text = meta_desc.get('content').strip()
            results["metadata"]["description"] = desc_text
            if 120 <= len(desc_text) <= 160:
                add_finding("Metadata", "Meta Description", "PASS", "High", f"Optimal length ({len(desc_text)} chars).")
            else:
                add_finding("Metadata", "Meta Description", "WARN", "High", f"Length is {len(desc_text)} chars. Recommended: 120-160.")
        else:
            add_finding("Metadata", "Missing Meta Description", "FAIL", "High", "Missing meta description. Search engines will auto-generate it.")

        # --- 2. HEADING STRUCTURE & HIERARCHY ---
        h_tags = soup.find_all(['h1', 'h2', 'h3', 'h4', 'h5', 'h6'])
        h1_tags = [h for h in h_tags if h.name == 'h1']
        
        if len(h1_tags) == 1:
            add_finding("Content", "H1 Tag Usage", "PASS", "High", "Exactly one H1 tag found.")
        elif len(h1_tags) == 0:
            add_finding("Content", "Missing H1 Tag", "FAIL", "High", "No H1 tag found.")
        else:
            add_finding("Content", "Multiple H1 Tags", "WARN", "Medium", f"Found {len(h1_tags)} H1 tags. Best practice is one per page.")

        # Hierarchy check
        prev_level = 0
        has_hierarchy_issue = False
        for h in h_tags:
            current_level = int(h.name[1])
            if current_level > prev_level + 1 and prev_level != 0:
                has_hierarchy_issue = True
                break
            prev_level = current_level
        
        if not has_hierarchy_issue:
            add_finding("Content", "Heading Hierarchy", "PASS", "Medium", "Headings follow a logical nested order.")
        else:
            add_finding("Content", "Heading Hierarchy", "WARN", "Medium", "Skip levels detected in headings (e.g., H1 followed by H3).")

        # --- 3. ROBOTS.TXT & SITEMAP & HTTPS (Requires Client) ---
        if client:
            # Robots.txt
            try:
                r_status, _, r_body = client.get(f"{base_url}/robots.txt")
                if r_status == 200:
                    if "Disallow: /" in r_body and "Allow: /" not in r_body:
                        add_finding("Technical", "Robots.txt", "WARN", "Critical", "robots.txt exists but may be blocking important paths.")
                    else:
                        add_finding("Technical", "Robots.txt", "PASS", "High", "robots.txt is present and valid.")
                else:
                    add_finding("Technical", "Robots.txt", "FAIL", "High", f"robots.txt not found (HTTP {r_status}).")
            except:
                add_finding("Technical", "Robots.txt", "FAIL", "High", "Could not fetch robots.txt.")

            # Sitemap
            try:
                s_status, _, _ = client.get(f"{base_url}/sitemap.xml")
                if s_status == 200:
                    add_finding("Technical", "XML Sitemap", "PASS", "High", "XML sitemap found and accessible.")
                else:
                    add_finding("Technical", "XML Sitemap", "FAIL", "High", "XML sitemap not found at standard location.")
            except:
                pass

            # HTTPS Redirect
            if parsed_url.scheme == 'https':
                try:
                    http_url = f"http://{base_domain}{parsed_url.path}"
                    h_status, h_headers, _ = client.get(http_url, allow_redirects=False)
                    if h_status in [301, 302]:
                        target = h_headers.get('Location', '')
                        if target.startswith('https://'):
                            add_finding("Technical", "HTTPS Redirect", "PASS", "High", f"HTTP is properly redirected to HTTPS (Status {h_status}).")
                        else:
                            add_finding("Technical", "HTTPS Redirect", "WARN", "High", "Redirect exists but doesn't point to HTTPS version.")
                    else:
                        add_finding("Technical", "HTTPS Redirect", "FAIL", "High", "No automatic redirect from HTTP to HTTPS.")
                except:
                    pass

        # --- 4. CONTENT & IMAGES ---
        text_content = ' '.join(soup.stripped_strings)
        word_count = len(text_content.split())
        if word_count > 300:
            add_finding("Content", "Word Count", "PASS", "Medium", f"Content length is good ({word_count} words).")
        else:
            add_finding("Content", "Word Count", "WARN", "Medium", f"Thin content detected ({word_count} words).")

        images = soup.find_all('img')
        missing_alt = [img for img in images if not img.get('alt')]
        if images:
            if not missing_alt:
                add_finding("Images", "Alt Attributes", "PASS", "Medium", "All images have alt text.")
            else:
                add_finding("Images", "Alt Attributes", "WARN", "Medium", f"{len(missing_alt)} images missing alt text.")

        # --- 5. URL STRUCTURE ---
        has_query = bool(parsed_url.query)
        has_underscore = '_' in parsed_url.path
        if not has_query and not has_underscore:
            add_finding("Technical", "URL Structure", "PASS", "Low", "URL is clean and SEO-friendly.")
        else:
            desc = "URL contains query parameters." if has_query else ""
            if has_underscore: desc += " URL uses underscores instead of hyphens."
            add_finding("Technical", "URL Structure", "WARN", "Low", desc)

        # --- 6. PERFORMANCE SIGNALS ---
        html_size_kb = len(html_content) / 1024
        css_count = len(soup.find_all('link', rel='stylesheet'))
        js_count = len(soup.find_all('script', src=True))
        
        if html_size_kb < 100:
            add_finding("Performance", "Page Size", "PASS", "Medium", f"HTML size is optimal ({html_size_kb:.1f} KB).")
        else:
            add_finding("Performance", "Page Size", "WARN", "Medium", f"HTML size is large ({html_size_kb:.1f} KB).")
            
        if (css_count + js_count) < 20:
            add_finding("Performance", "Resource Count", "PASS", "Low", f"Moderate number of resources ({css_count} CSS, {js_count} JS).")
        else:
            add_finding("Performance", "Resource Count", "WARN", "Low", f"High number of resources ({css_count} CSS, {js_count} JS).")

        # --- 7. DEPRECATED TAGS ---
        meta_keywords = soup.find('meta', attrs={'name': 'keywords'})
        if meta_keywords:
            add_finding("Metadata", "Meta Keywords", "WARN", "Low", "Meta keywords tag detected. Search engines ignore this (deprecated).")

        # --- 8. TECHNICAL & CANONICAL ---
        canonical = soup.find('link', rel='canonical')
        if canonical:
            add_finding("Technical", "Canonical URL", "PASS", "Critical", "Canonical URL is properly set.")
        else:
            add_finding("Technical", "Canonical URL", "FAIL", "Critical", "Missing canonical URL. Risk of duplicate content.")

        viewport = soup.find('meta', attrs={'name': 'viewport'})
        if viewport:
            add_finding("Technical", "Mobile Viewport", "PASS", "Critical", "Mobile viewport tag present.")
        else:
            add_finding("Technical", "Mobile Viewport", "FAIL", "Critical", "Missing viewport tag. Page not mobile-optimized.")

        # --- 9. WORDPRESS SPECIFIC ---
        is_wp = bool(re.search(r'/wp-content/|wp-includes', html_content))
        if is_wp:
            results["wordpress_specific"]["detected"] = True
            html_lower = html_content.lower()
            if any(p in html_lower for p in ["yoast", "rank-math", "all-in-one-seo"]):
                add_finding("WordPress", "SEO Plugin", "PASS", "Info", "Active SEO plugin detected.")
            else:
                add_finding("WordPress", "SEO Plugin", "WARN", "Medium", "No major WP SEO plugin detected.")

        # --- FINAL WEIGHTED SCORING ---
        total_possible_weight = 0
        total_earned_weight = 0
        
        for f in results["findings"]:
            weight = f["weight"]
            total_possible_weight += weight
            if f["status"] == "PASS":
                total_earned_weight += weight
            elif f["status"] == "WARN":
                total_earned_weight += (weight * 0.5)
        
        if total_possible_weight > 0:
            results["score"] = int((total_earned_weight / total_possible_weight) * 100)
        else:
            results["score"] = 0

        return results
