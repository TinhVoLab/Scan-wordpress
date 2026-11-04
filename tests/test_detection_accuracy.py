"""Detection accuracy against simulated sites: each check must fire on a vulnerable
fixture and stay silent on a safe look-alike. False positives end up in client PDFs."""
import html
import re
import unittest
import urllib.parse
from unittest import mock

import websec_auditor
from websec_auditor import (
    ReconScanner,
    SQLIScanner,
    WordPressQualityAnalyzer,
    XSSScanner,
    collect_injection_points,
)
from backend.seo_analyzer import grade_of, score_of

BASE = "https://shop.test"


class FakeApp:
    """Routes requests to a handler(path, params) -> (status, headers, body[, delay_seconds])
    and keeps a virtual clock so time-based checks run instantly."""

    def __init__(self, handler):
        self.handler = handler
        self.clock = 0.0
        self.calls = []

    def now(self):
        return self.clock

    def get(self, url, allow_redirects=True, verify=True, timeout=None):
        self.calls.append(url)
        parsed = urllib.parse.urlparse(url)
        params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        out = self.handler(parsed.path or "/", params)
        status, headers, body = out[:3]
        self.clock += 0.2 + (out[3] if len(out) > 3 else 0)
        return status, headers, body


HTML = {"Content-Type": "text/html; charset=utf-8"}


def page(content):
    return f"<html><head><title>Shop</title></head><body>{content}</body></html>"


def run_xss(handler, url=f"{BASE}/search?q=shoes", body=""):
    app, findings = FakeApp(handler), []
    points = collect_injection_points(url, body)
    XSSScanner.scan(url, app, body, findings, active=True, points=points)
    return findings


def run_sqli(handler, url=f"{BASE}/product?id=7"):
    app, findings = FakeApp(handler), []
    with mock.patch.object(websec_auditor.time, "monotonic", app.now):
        SQLIScanner.scan(url, app, findings, points=collect_injection_points(url, ""))
    return findings


def titles(findings, severity=None):
    return [f.title for f in findings if severity is None or f.severity == severity]


class TestReflectedXSS(unittest.TestCase):
    def test_raw_reflection_is_confirmed(self):
        f = run_xss(lambda p, q: (200, HTML, page(f"Results for {q.get('q', '')}")))
        self.assertEqual(titles(f, "high"), ["Reflected XSS Confirmed"])
        self.assertIn("q=", f[0].evidence)

    def test_encoded_reflection_is_not_reported(self):
        # The old check matched "alert(1)" anywhere and flagged this safe page
        f = run_xss(lambda p, q: (200, HTML, page(f"Results for {html.escape(q.get('q', ''))}")))
        self.assertEqual(titles(f), [])

    def test_unescaped_string_in_script_is_medium(self):
        def handler(path, q):
            value = q.get("q", "").replace("<", "\\u003c").replace(">", "\\u003e")
            return 200, HTML, page(f'<script>var term = "{value}";</script>')
        f = run_xss(handler)
        self.assertEqual(titles(f, "medium"), ["Reflected XSS Possible (Script Context)"])

    def test_json_reflection_is_not_xss(self):
        f = run_xss(lambda p, q: (200, {"Content-Type": "application/json"}, f'{{"q": "{q.get("q", "")}"}}'))
        self.assertEqual(titles(f), [])

    def test_bare_domain_is_tested_through_its_get_form(self):
        home = page('<form action="/search" method="get"><input name="s"><input type="hidden" name="t" value="x">'
                    '<button type="submit">Go</button></form>')

        def handler(path, q):
            if path == "/search":
                return 200, HTML, page(f"Results for {q.get('s', '')}")
            return 200, HTML, home
        f = run_xss(handler, url=f"{BASE}/", body=home)
        self.assertEqual(titles(f, "high"), ["Reflected XSS Confirmed"])

    def test_post_forms_are_never_submitted(self):
        home = page('<form action="/contact" method="post"><input name="email"></form>')
        self.assertEqual(collect_injection_points(f"{BASE}/", home), [])


class TestScriptPatterns(unittest.TestCase):
    def test_ordinary_library_code_is_info_only(self):
        body = page("<script>var retrieval = 1; var s = String.fromCharCode(65); eval(json);"
                    "document.write('x'); el.innerHTML = location.hash;"
                    "var f = document.createElement('iframe'); var u = 'https://bit.ly/x';</script>"
                    '<a onclick="go()">x</a>')
        findings = []
        XSSScanner.scan(f"{BASE}/", FakeApp(lambda p, q: (200, HTML, body)), body, findings, active=False)
        self.assertEqual([(f.title, f.severity) for f in findings], [("Script Patterns Need Manual Review", "info")])

    def test_cryptominer_is_high(self):
        body = page('<script src="https://cdn.test/coinhive.min.js"></script>')
        findings = []
        XSSScanner.scan(f"{BASE}/", FakeApp(lambda p, q: (200, HTML, body)), body, findings, active=False)
        self.assertEqual(titles(findings, "high"), ["Potentially Malicious Pattern: Cryptojacking Library"])


class TestSQLi(unittest.TestCase):
    def test_error_based(self):
        def handler(path, q):
            if "'" in q.get("id", ""):
                return 200, HTML, page("You have an error in your SQL syntax near ''7''")
            return 200, HTML, page("Product 7")
        self.assertEqual(titles(run_sqli(handler), "critical"), ["SQL Injection Detected in Parameter: id"])

    def test_error_text_already_on_page_is_ignored(self):
        # A tutorial page about SQL errors is not a vulnerability
        body = page("Common error: You have an error in your SQL syntax")
        self.assertEqual(titles(run_sqli(lambda p, q: (200, HTML, body))), [])

    def test_time_based_when_delay_follows_the_payload(self):
        def handler(path, q):
            m = re.search(r"SLEEP\((\d+)\)", q.get("id", ""))
            return 200, HTML, page("Product 7"), int(m.group(1)) if m else 0
        self.assertEqual(titles(run_sqli(handler), "critical"), ["Time-based Blind SQLi in Parameter: id"])

    def test_uniformly_slow_page_is_not_sqli(self):
        # The old check reported any response slower than 4.5s as critical
        self.assertEqual(titles(run_sqli(lambda p, q: (200, HTML, page("Product 7"), 6))), [])

    def test_one_off_slow_response_is_not_sqli(self):
        # Only the first SLEEP probe is slow (server hiccup); the confirmation rounds are fast
        seen = {"sleep": 0}

        def handler(path, q):
            if "SLEEP(5)" in q.get("id", ""):
                seen["sleep"] += 1
                return 200, HTML, page("Product 7"), 6 if seen["sleep"] == 1 else 0
            return 200, HTML, page("Product 7")
        self.assertEqual(titles(run_sqli(handler)), [])

    def test_boolean_based(self):
        def handler(path, q):
            v = q.get("id", "")
            if v.endswith("1=2") or v.endswith("'1'='2"):
                return 200, HTML, page("No products found")
            lines = "\n".join(f"<li>Item {i}</li>" for i in range(30))
            return 200, HTML, page(f"<ul>\n{lines}\n</ul>")
        self.assertEqual(titles(run_sqli(handler), "critical"), ["Boolean-based Blind SQLi in Parameter: id"])

    def test_page_that_changes_every_load_is_not_sqli(self):
        counter = {"n": 0}

        def handler(path, q):
            counter["n"] += 1
            return 200, HTML, page("\n".join(f"<li>Random {counter['n']}-{i}</li>" for i in range(30)))
        self.assertEqual(titles(run_sqli(handler)), [])

    def test_no_parameters_means_no_requests(self):
        app, findings = FakeApp(lambda p, q: (200, HTML, page(""))), []
        SQLIScanner.scan(f"{BASE}/", app, findings, points=[])
        self.assertEqual(app.calls, [])


class TestWordPressCoreVersion(unittest.TestCase):
    def test_vendored_jquery_is_not_the_wordpress_version(self):
        body = '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>' \
               '<link href="/wp-content/themes/astra/style.css?ver=4.1.0">'
        self.assertEqual(WordPressQualityAnalyzer._extract_wp_version(body), (None, None))

    def test_bundled_libraries_never_vote(self):
        body = '<script src="/wp-includes/js/masonry.min.js?ver=4.2.2"></script>' \
               '<script src="/wp-includes/js/imagesloaded.min.js?ver=4.2.2"></script>'
        self.assertEqual(WordPressQualityAnalyzer._extract_wp_version(body), (None, None))

    def test_generator_tag_wins(self):
        body = '<meta name="generator" content="WordPress 6.4.2" />' \
               '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
        self.assertEqual(WordPressQualityAnalyzer._extract_wp_version(body)[0], "6.4.2")

    def test_rss_feed_generator(self):
        feed = "<rss><channel><generator>https://wordpress.org/?v=6.5.3</generator></channel></rss>"
        self.assertEqual(WordPressQualityAnalyzer._extract_wp_version("", feed), ("6.5.3", "RSS feed generator"))

    def test_core_assets_need_two_agreeing_files(self):
        one = '<link href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.2">'
        two = one + '<script src="/wp-includes/js/wp-emoji-release.min.js?ver=6.4.2"></script>'
        self.assertEqual(WordPressQualityAnalyzer._extract_wp_version(one), (None, None))
        self.assertEqual(WordPressQualityAnalyzer._extract_wp_version(two)[0], "6.4.2")


class TestSensitivePaths(unittest.TestCase):
    def probe(self, handler):
        findings, result = [], {"sensitive_files": []}
        ReconScanner.probe_sensitive_paths(BASE, FakeApp(handler), findings, result)
        return findings

    def test_catch_all_site_produces_nothing(self):
        # Every path answers 200 with the homepage (common on SPAs and some WordPress themes)
        home = page("<h1>Welcome</h1>" + "x" * 3000)
        self.assertEqual(self.probe(lambda p, q: (200, HTML, home)), [])

    def test_soft_404_of_varying_length_produces_nothing(self):
        # Length comparison alone fails when the error page echoes the requested path
        self.assertEqual(self.probe(lambda p, q: (200, HTML, page(f"Page {p * 30} not found"))), [])

    def test_empty_config_php_is_not_exposed(self):
        self.assertEqual(self.probe(lambda p, q: (200, HTML, "") if p == "/config.php" else (404, HTML, "nf")), [])

    def test_real_git_and_env_files(self):
        files = {"/.git/HEAD": "ref: refs/heads/main\n", "/.env": "APP_KEY=base64:abc\nDB_PASSWORD=secret\n"}
        f = self.probe(lambda p, q: (200, {}, files[p]) if p in files else (404, HTML, "nf"))
        self.assertEqual(sorted(titles(f)), ["Exposed Sensitive Path: /.env", "Exposed Sensitive Path: /.git/HEAD"])

    def test_public_files_are_not_probed(self):
        app = FakeApp(lambda p, q: (404, HTML, "nf"))
        ReconScanner.probe_sensitive_paths(BASE, app, [], {"sensitive_files": []})
        probed = {urllib.parse.urlparse(u).path for u in app.calls}
        self.assertFalse(probed & {"/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/health", "/api/"})


class TestSeoGrading(unittest.TestCase):
    def test_critical_issue_caps_the_grade(self):
        items = [{"area": "indexing", "severity": "critical"}]
        score = score_of(items, performance_measured=False)
        self.assertEqual(score, 90)
        self.assertEqual(grade_of(score, "critical"), "D")

    def test_unmeasured_performance_is_not_a_perfect_score(self):
        items = [{"area": "onpage", "severity": "high"}]
        self.assertEqual(score_of(items, performance_measured=False), 95)  # (80 + 3 x 100) / 4
        self.assertEqual(score_of(items, performance_measured=True), 96)   # (80 + 4 x 100) / 5

    def test_grade_matches_pdf_rule(self):
        self.assertEqual(grade_of(95, None), "A")
        self.assertEqual(grade_of(95, "medium"), "B")
        self.assertEqual(grade_of(95, "high"), "C")
        self.assertEqual(grade_of(40, "critical"), "F")


if __name__ == "__main__":
    unittest.main()
