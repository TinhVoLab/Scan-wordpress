"""A site the scanner could not test must never look clean, and a stopped scan must stop."""
import json
import os
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("SCAN_API_KEY", "k" * 32)

import websec_auditor
from backend.scan_control import ScanCancelled, is_challenge, landing_problem
from websec_auditor import HTTPClient, WebSecAuditor

HTML = {"Content-Type": "text/html"}
HOME = '<html><head><title>Shop</title></head><body><a href="/search?q=a">s</a></body></html>'
CHALLENGE = '<html><head><title>Just a moment...</title></head><body>Checking your browser</body></html>'


def scan(site, ssl_result=None):
    """Full scan against site(url) -> (status, headers, body), with no network access."""
    auditor = WebSecAuditor()
    calls = []

    def get(self, url, allow_redirects, verify, timeout):
        calls.append(url)
        return site(url) if url.startswith("https://shop.test") else (404, HTML, "")

    with mock.patch.object(websec_auditor, "validate_target_url", return_value=True), \
         mock.patch.object(HTTPClient, "_get", get), \
         mock.patch.object(HTTPClient, "options", return_value=(0, [])), \
         mock.patch.object(HTTPClient, "post", return_value=(404, {}, "")), \
         mock.patch.object(websec_auditor.requests, "request", side_effect=OSError("offline")), \
         mock.patch.object(websec_auditor, "get_ip", return_value=None), \
         mock.patch.object(websec_auditor, "safe_create_connection", side_effect=OSError("offline")), \
         mock.patch.object(websec_auditor, "DNSPYTHON_AVAILABLE", False), \
         mock.patch.object(websec_auditor.SSLScanner, "scan", return_value=ssl_result or {"assessed": True}):
        return auditor, auditor.run_scan("https://shop.test"), calls


class TestBlockDetection(unittest.TestCase):
    def test_challenge_pages(self):
        self.assertTrue(is_challenge({}, CHALLENGE))
        self.assertTrue(is_challenge({"CF-Mitigated": "challenge"}, ""))
        self.assertTrue(is_challenge({}, "<script>window._cf_chl_opt={}</script>"))

    def test_ordinary_pages_are_not_challenges(self):
        for body in [HOME, "", None,
                     "<title>Just a moment: the art of waiting</title>",
                     "<title>Blog</title><p>Attention Required! | Cloudflare explained</p>",
                     # Cloudflare injects this into normal pages too
                     '<title>Shop</title><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>']:
            self.assertFalse(is_challenge({}, body), body)

    def test_landing_problem(self):
        self.assertIsNone(landing_problem(200, HTML, HOME))
        for status in (401, 403, 404, 429, 500, 503):
            self.assertIn(str(status), landing_problem(status, HTML, ""))
        self.assertIn("chặn", landing_problem(200, HTML, CHALLENGE))


class TestCoverage(unittest.TestCase):
    def test_blocked_site_gets_no_results(self):
        for answer in [(403, HTML, CHALLENGE), (200, HTML, CHALLENGE), (429, HTML, "")]:
            auditor, results, calls = scan(lambda url: answer)
            self.assertIsNone(results)
            self.assertIn("chặn máy quét", auditor.failure)
            self.assertEqual(len(calls), 1, "no further requests to a site that refuses us")

    def test_normal_site_is_fully_covered(self):
        def site(url):
            return (200, HTML, HOME) if url.rstrip("/") == "https://shop.test" or "/search" in url else (404, HTML, "Not found")
        _, results, _ = scan(site)
        self.assertEqual(results["coverage"], {})

    def test_denied_sensitive_files_alone_are_not_a_block(self):
        # Apache answers 403 for dotfiles; that is good configuration, not a firewall
        def site(url):
            if url.rstrip("/") == "https://shop.test" or "/search" in url:
                return 200, HTML, HOME
            return (403, HTML, "<title>403 Forbidden</title>") if "/." in url else (404, HTML, "Not found")
        _, results, _ = scan(site)
        self.assertNotIn("exposure", results["coverage"])

    def test_firewall_that_lets_only_normal_pages_through(self):
        def site(url):
            normal = url.rstrip("/") == "https://shop.test" or url.endswith("/search?q=a")
            return (200, HTML, HOME) if normal else (403, HTML, "blocked")
        _, results, _ = scan(site, {"assessed": False})
        self.assertEqual(results["coverage"], {"tls": "unreachable", "injection": "blocked", "exposure": "blocked"})
        self.assertIn("chưa đánh giá được", results["report_security"])
        status = {line.split("|")[1].strip(): line for line in results["report_compliance"].splitlines() if "A.8.28" in line}
        self.assertTrue(all("PASS" not in line for line in status.values()))

    def test_site_without_parameters(self):
        page = "<html><head><title>x</title></head><body>hello</body></html>"
        _, results, _ = scan(lambda url: (200, HTML, page) if url.rstrip("/") == "https://shop.test" else (404, HTML, ""))
        self.assertEqual(results["coverage"], {"injection": "no_inputs"})


class TestCancellation(unittest.TestCase):
    def test_client_sends_nothing_after_cancel(self):
        client = HTTPClient()
        client.cancel()
        with mock.patch.object(client, "session") as session:
            for call in (lambda: client.get("https://a.test"), lambda: client.options("https://a.test"),
                         lambda: client.post("https://a.test", {})):
                with self.assertRaises(ScanCancelled):
                    call()
        for method in (session.get, session.options, session.post):
            method.assert_not_called()

    def test_cancel_stops_a_scan_from_any_phase(self):
        def site(url):
            return (200, HTML, HOME) if url.rstrip("/") == "https://shop.test" or "/search" in url else (404, HTML, "")
        total = len(scan(site)[2])
        for stop_at in (1, 2, 5, total // 2, total - 5):
            count = []

            def stopping(url):
                count.append(url)
                if len(count) == stop_at:
                    clients[-1].cancel()
                return site(url)
            clients = []
            init = HTTPClient.__init__

            def tracked(self, *a, **k):
                init(self, *a, **k)
                clients.append(self)
            with mock.patch.object(HTTPClient, "__init__", tracked), self.assertRaises(ScanCancelled):
                scan(stopping)
            # Requests already in flight on the crawler's other threads may still finish
            self.assertLessEqual(len(count), stop_at + 5)


class TestStopOverWebSocket(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from backend import main
        self.main = main
        main._rate_hits.clear()
        self.ticks, self.ended = [], threading.Event()
        test = self

        class SlowAuditor:
            failure = None

            def __init__(self, callback=None):
                self.callback, self.client = callback, HTTPClient()

            def cancel(self):
                self.client.cancel()

            def run_scan(self, url, mode):
                try:
                    for _ in range(200):
                        self.client.check_cancelled()
                        test.ticks.append(1)
                        self.callback("INFO", "tick")
                        time.sleep(0.02)
                finally:
                    test.ended.set()
        patches = [mock.patch.object(main, "WebSecAuditor", SlowAuditor), mock.patch.object(main, "audit")]
        self.audit = [p.start() for p in patches][1]
        for p in patches:
            self.addCleanup(p.stop)
        self.client = TestClient(main.app)

    def start(self, ws):
        ws.send_text(json.dumps({"url": "https://a.test", "mode": "full", "token": self.main.SCAN_API_KEY,
                                 "operator": "Nguyễn Văn A", "authorization": {"confirmed": True, "reference": "HD-01"}}))
        self.assertEqual(ws.receive_json()["type"], "log")

    def assert_stopped(self):
        self.assertTrue(self.ended.wait(2))
        self.assertLess(len(self.ticks), 100)
        deadline = time.time() + 2
        while self.audit.call_args.args[0]["event"] != "scan_end" and time.time() < deadline:
            time.sleep(0.01)
        self.assertEqual(self.audit.call_args.args[0]["outcome"], "stopped")

    def test_stop_button(self):
        with self.client.websocket_connect("/ws/scan") as ws:
            self.start(ws)
            ws.send_text('{"type": "cancel"}')
            msg = ws.receive_json()
            while msg["type"] == "log":
                msg = ws.receive_json()
            self.assertEqual(msg, {"type": "cancelled"})
        self.assert_stopped()

    def test_closing_the_window(self):
        with self.client.websocket_connect("/ws/scan") as ws:
            self.start(ws)
        self.assert_stopped()

    def test_timeout(self):
        with mock.patch.object(self.main, "SCAN_TIMEOUT_SECONDS", 0.1), self.client.websocket_connect("/ws/scan") as ws:
            self.start(ws)
            msg = ws.receive_json()
            while msg["type"] == "log":
                msg = ws.receive_json()
            self.assertIn("limit", msg["message"])
        self.assert_stopped()


if __name__ == "__main__":
    unittest.main()
