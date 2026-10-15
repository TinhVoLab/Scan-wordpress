import os
import unittest
from unittest import mock

from backend.seo_analyzer import SEOAnalyzer, parse_page

BASE = "https://shop.vn"


def page(title, links=(), desc="Mô tả trang dài vừa đủ để vượt qua ngưỡng bảy mươi ký tự tối thiểu cho thẻ description.",
         h1="Tiêu đề", words=400, extra=""):
    anchors = "".join(f'<a href="{l}">x</a>' for l in links)
    body = " ".join(["chữ"] * words)
    return (f'<html lang="vi"><head><title>{title}</title><meta name="description" content="{desc}">'
            f'<meta name="viewport" content="width=device-width"><link rel="canonical" href="{{url}}">'
            f'<meta property="og:title" content="t"><meta property="og:image" content="i.jpg">{extra}</head>'
            f'<body><h1>{h1}</h1><p>{body}</p>{anchors}<img src="a.jpg"></body></html>')


class FakeSite:
    """Minimal site: routes URL -> (status, headers, body)."""
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, allow_redirects=True, timeout=None, verify=True):
        self.calls.append(url)
        status, headers, body = self.routes.get(url, (404, {"Content-Type": "text/html"}, "not found"))
        return status, headers, body.replace("{url}", url)


HTML = {"Content-Type": "text/html; charset=utf-8"}
SCHEMA = '<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Organization"},{"@type":"WebSite"}]}</script>'


def site():
    return FakeSite({
        f"{BASE}/robots.txt": (200, {}, "User-agent: *\nDisallow: /private\nSitemap: https://shop.vn/sitemap_index.xml\n"),
        f"{BASE}/sitemap_index.xml": (200, {}, "<?xml version='1.0'?><sitemapindex></sitemapindex>"),
        "http://shop.vn/": (301, {"Location": f"{BASE}/"}, ""),
        f"{BASE}/a": (200, HTML, page("Sản phẩm nổi bật của cửa hàng Shop VN", ["/b", "/old", "/missing", "/private", "/file.pdf", "/a?ref=fb"])),
        f"{BASE}/b": (200, HTML, page("Sản phẩm nổi bật của cửa hàng Shop VN", words=50)),   # duplicate title + thin
        # Parameter variant correctly canonicalized to /a: must not count as a duplicate
        f"{BASE}/a?ref=fb": (200, HTML, page("Sản phẩm nổi bật của cửa hàng Shop VN").replace("{url}", f"{BASE}/a")),
        f"{BASE}/old": (301, {"Location": f"{BASE}/a"}, ""),
        f"{BASE}/hidden": (200, HTML, page("Trang nội bộ không cần index của Shop", extra='<meta name="robots" content="noindex">')),
        f"{BASE}/private": (200, HTML, page("Không được crawl")),
    })


class TestParsePage(unittest.TestCase):
    def test_extracts_seo_facts(self):
        p = parse_page(f"{BASE}/", page("Trang chủ Shop VN bán hàng chính hãng", ["/a", "mailto:x@y", "#top"], extra=SCHEMA), HTML)
        self.assertEqual(p["schema"], ["Organization", "WebSite"])
        self.assertEqual(p["links"], [f"{BASE}/a"])
        self.assertEqual(p["lang"], "vi")
        self.assertFalse(p["noindex"])
        self.assertFalse(p["images"][0]["alt"])

    def test_noindex_from_header(self):
        p = parse_page(BASE, "<html><title>x</title></html>", {"X-Robots-Tag": "noindex, nofollow"})
        self.assertTrue(p["noindex"])


class TestSiteAudit(unittest.TestCase):
    def run_audit(self):
        home = page("Trang chủ Shop VN bán hàng chính hãng giá tốt", ["/a", "/hidden"], extra=SCHEMA).replace("{url}", f"{BASE}/")
        client = site()
        with mock.patch.dict(os.environ, {"PAGESPEED_API_KEY": ""}):
            return SEOAnalyzer.analyze(f"{BASE}/", home, HTML, client=client), client

    def test_detects_site_problems(self):
        res, client = self.run_audit()
        ids = {i["id"]: i for i in res["issues"]}

        self.assertEqual(ids["broken_links"]["count"], 1)
        self.assertIn("/missing", ids["broken_links"]["urls"][0])
        self.assertIn("/old", ids["redirect_links"]["urls"][0])
        self.assertEqual(set(ids["title_duplicate"]["urls"]), {f"{BASE}/a", f"{BASE}/b"})
        self.assertEqual(ids["thin_content"]["urls"], [f"{BASE}/b"])
        self.assertEqual(ids["pages_noindex"]["urls"], [f"{BASE}/hidden"])
        self.assertIn("img_alt_missing", ids)

    def test_does_not_report_what_is_fine(self):
        res, client = self.run_audit()
        ids = {i["id"] for i in res["issues"]}
        # Sitemap is found via robots.txt, HTTP redirects to HTTPS, schema present, homepage indexable
        self.assertNotIn(f"{BASE}/a?ref=fb", {i["id"]: i for i in res["issues"]}["title_duplicate"]["urls"])
        for ok in ("sitemap_missing", "https_redirect_missing", "schema_missing", "home_noindex", "robots_missing", "title_missing", "canonical_other"):
            self.assertNotIn(ok, ids)
        # robots.txt Disallow and non-HTML files are never fetched
        self.assertNotIn(f"{BASE}/private", client.calls)
        self.assertNotIn(f"{BASE}/file.pdf", client.calls)

    def test_keeps_legacy_shape_for_terminal_and_markdown(self):
        res, _ = self.run_audit()
        self.assertIsInstance(res["score"], int)
        self.assertTrue(all({"category", "title", "status", "impact", "description"} <= set(f) for f in res["findings"]))
        self.assertEqual(res["stats"]["pages_crawled"], 5)  # home, /a, /b, /hidden, /a?ref=fb
        self.assertIn("error", res["pagespeed"]["mobile"])     # no API key: skipped, not crashed


class TestPageSpeedKey(unittest.TestCase):
    def test_key_read_from_desktop_settings_file(self):
        import json, tempfile
        from backend.seo_analyzer import pagespeed
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({"pagespeedApiKey": "KEY123"}, fh)
        client = FakeSite({})
        with mock.patch.dict(os.environ, {"PAGESPEED_API_KEY": "", "XDSCAN_SETTINGS": fh.name}):
            res = pagespeed(f"{BASE}/", client, "mobile")
        os.unlink(fh.name)
        self.assertIn("key=KEY123", client.calls[0])
        self.assertEqual(res, {"error": "PageSpeed HTTP 404"})

    def test_no_key_skips_without_request(self):
        from backend.seo_analyzer import pagespeed
        client = FakeSite({})
        with mock.patch.dict(os.environ, {"PAGESPEED_API_KEY": "", "XDSCAN_SETTINGS": ""}):
            self.assertIn("error", pagespeed(f"{BASE}/", client, "mobile"))
        self.assertEqual(client.calls, [])


if __name__ == "__main__":
    unittest.main()
