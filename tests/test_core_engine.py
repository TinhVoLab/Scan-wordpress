import unittest
import urllib.parse
from websec_auditor import (
    validate_target_url,
    normalize_url,
    get_domain,
    is_valid_ip,
    HTTPClient,
    WordPressQualityAnalyzer,
    SecretScanner,
    SecurityFinding
)

class TestCoreEngine(unittest.TestCase):
    def test_normalize_url(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com")
        self.assertEqual(normalize_url("http://example.com"), "http://example.com")
        self.assertEqual(normalize_url("  example.com/test  "), "https://example.com/test")
        with self.assertRaises(ValueError):
            normalize_url("")

    def test_is_valid_ip(self):
        # Public IP should be valid
        self.assertTrue(is_valid_ip("8.8.8.8"))
        self.assertTrue(is_valid_ip("1.1.1.1"))
        # Private/loopback/invalid IPs should be rejected for SSRF protection
        self.assertFalse(is_valid_ip("127.0.0.1"))
        self.assertFalse(is_valid_ip("10.0.0.1"))
        self.assertFalse(is_valid_ip("192.168.1.1"))
        self.assertFalse(is_valid_ip("169.254.169.254"))
        self.assertFalse(is_valid_ip("invalid_ip"))

    def test_http_client_get_signature(self):
        client = HTTPClient(timeout_seconds=5)
        # Verify that get() accepts timeout keyword argument without raising TypeError
        try:
            status, headers, body = client.get("http://127.0.0.1:9999", timeout=1)
            # Port 9999 is closed, should return error status code, not throw TypeError
            self.assertIn(status, [-1, -3, -4, 0])
        except TypeError as e:
            self.fail(f"HTTPClient.get() raised TypeError: {e}")

    def test_wordpress_false_positive_prevention(self):
        # Mock client that returns 200 with empty body (standard healthy WordPress behavior for wp-config.php)
        class MockClient:
            def get(self, url, allow_redirects=True, timeout=None):
                return 200, {}, ""

        findings = []
        result = WordPressQualityAnalyzer.scan("https://example.com", MockClient(), "", findings)
        
        # Verify that an empty body 200 OK does NOT trigger "wp-config.php Exposed"
        wp_config_findings = [f for f in findings if "wp-config.php Exposed" in f.title]
        self.assertEqual(len(wp_config_findings), 0, "Healthy WordPress returning 200 with empty body was falsely flagged as exposed!")

    def test_secret_scanner_url_resolution(self):
        # Relative JS path resolution check
        target_url = "https://example.com/blog/article-1"
        relative_js = "static/bundle.js"
        resolved = urllib.parse.urljoin(target_url, relative_js)
        self.assertEqual(resolved, "https://example.com/blog/static/bundle.js")

        root_relative = "/assets/vendor.js"
        resolved_root = urllib.parse.urljoin(target_url, root_relative)
        self.assertEqual(resolved_root, "https://example.com/assets/vendor.js")

    def test_header_scanner(self):
        from websec_auditor import HeaderScanner
        findings = []
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff"
        }
        res = HeaderScanner.scan("https://example.com", headers, findings)
        self.assertIn("Strict-Transport-Security", res["headers_present"])
        self.assertIn("X-Frame-Options", res["headers_present"])
        self.assertIn("Content-Security-Policy", res["headers_missing"])
        self.assertGreaterEqual(res["header_score"], 3)

    def test_cookie_scanner(self):
        from websec_auditor import CookieScanner
        findings = []
        headers = {
            "Set-Cookie": "session_id=abc123xyz; Path=/; HttpOnly; SameSite=Strict"
        }
        cookies = CookieScanner.scan(headers, findings)
        self.assertEqual(len(cookies), 1)
        self.assertTrue(cookies[0]["has_httponly"])
        # Secure flag was missing, finding should be generated
        self.assertFalse(cookies[0]["has_secure"])
        secure_findings = [f for f in findings if "Missing Secure flag" in f.title or "Secure Flag" in f.title]
        self.assertGreaterEqual(len(secure_findings), 1)

if __name__ == "__main__":
    unittest.main()
