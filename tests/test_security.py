import json
import os
import socket
import unittest
from unittest import mock

os.environ.setdefault("SCAN_API_KEY", "k" * 32)
os.environ["RATE_LIMIT_PER_HOUR"] = "5"
os.environ["ALLOWED_EMAILS"] = "owner@x-dmaic.com"
os.environ["ALLOWED_EMAIL_DOMAINS"] = "team.example"

import websec_auditor
from websec_auditor import (
    HTTPClient,
    SSRFBlockedError,
    _read_capped,
    is_valid_ip,
    safe_create_connection,
    validate_target_url,
    MAX_BODY_BYTES,
)


def fake_addrinfo(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, "", (ip, 80))]


class TestSSRFGuard(unittest.TestCase):
    def test_blocks_non_global_ranges(self):
        for ip in ["100.64.0.1", "0.0.0.0", "::1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
                   "fd00::1", "224.0.0.1", "192.0.2.1"]:
            self.assertFalse(is_valid_ip(ip), ip)
        self.assertTrue(is_valid_ip("2606:4700:4700::1111"))

    def test_rejects_localhost_and_non_http_schemes(self):
        for url in ["http://localhost:8080", "http://127.0.0.1", "file:///etc/passwd", "gopher://example.com"]:
            with self.assertRaises(ValueError, msg=url):
                validate_target_url(url)

    def test_any_internal_record_blocks(self):
        # Host with one public and one internal A record must be rejected
        records = fake_addrinfo("93.184.216.34") + fake_addrinfo("10.0.0.5")
        with mock.patch("socket.getaddrinfo", return_value=records):
            with self.assertRaises(SSRFBlockedError):
                safe_create_connection(("mixed.example", 80), timeout=1)

    def test_dns_rebinding_is_blocked_at_connect_time(self):
        # Validation sees a public IP, the later connection resolves to cloud metadata
        answers = iter([fake_addrinfo("93.184.216.34"), fake_addrinfo("169.254.169.254")])
        with mock.patch("socket.getaddrinfo", side_effect=lambda *a, **k: next(answers)):
            validate_target_url("http://rebind.example")
            with self.assertRaises(SSRFBlockedError):
                safe_create_connection(("rebind.example", 80), timeout=1)

    def test_requests_go_through_guard(self):
        # Covers redirects, TRACE and crawler: all use urllib3's create_connection
        import urllib3.util.connection as conn
        self.assertIs(conn.create_connection, safe_create_connection)
        status, _, _ = HTTPClient(timeout_seconds=2).get("http://169.254.169.254/latest/meta-data/")
        self.assertLess(status, 0)


class TestBodyCap(unittest.TestCase):
    def test_read_capped_truncates(self):
        class Resp:
            encoding = "utf-8"
            closed = False
            def iter_content(self, n):
                while True:
                    yield b"a" * n
            def close(self):
                self.closed = True
        r = Resp()
        body = _read_capped(r)
        self.assertEqual(len(body), MAX_BODY_BYTES)
        self.assertTrue(r.closed)


class TestBackendAccessControl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        from backend import main
        cls.main = main
        cls.client = TestClient(main.app)

    def setUp(self):
        self.main._rate_hits.clear()

    def ws(self, payload, origin="file://"):
        from starlette.websockets import WebSocketDisconnect
        headers = {"origin": origin} if origin else {}
        try:
            with self.client.websocket_connect("/ws/scan", headers=headers) as ws:
                ws.send_text(payload if isinstance(payload, str) else json.dumps(payload))
                return ws.receive_json()
        except WebSocketDisconnect as e:
            return {"closed": e.code}

    def test_wrong_and_legacy_keys_rejected(self):
        for token in [None, "", "tinhvo_premium_2026", "k" * 31]:
            self.assertIn("Unauthorized", self.ws({"url": "example.com", "token": token})["message"])

    def test_forged_id_token_rejected(self):
        self.assertIn("Unauthorized", self.ws({"url": "example.com", "id_token": "eyJhbGciOiJub25lIn0.e30."})["message"])

    def test_foreign_origin_rejected(self):
        for origin in ["https://evil.web.app", "https://attacker.com", "http://localhost.evil.com"]:
            self.assertEqual(self.ws({"url": "x", "token": "k" * 32}, origin=origin), {"closed": 1008})

    def test_rate_limit(self):
        for _ in range(5):
            self.ws({"url": "x", "token": "bad"})
        self.assertIn("Rate limit", self.ws({"url": "x", "token": "k" * 32})["message"])

    def test_oversized_and_malformed_requests(self):
        self.assertIn("too large", self.ws({"url": "a" * 5000, "token": "k" * 32})["message"])
        msg = self.ws("not json")["message"]
        self.assertEqual(msg, "Invalid request or internal error")

    def test_busy_when_no_slots(self):
        acquired = []
        while self.main._scan_slots.acquire(blocking=False):
            acquired.append(1)
        try:
            self.assertIn("busy", self.ws({"url": "example.com", "token": "k" * 32})["message"])
        finally:
            for _ in acquired:
                self.main._scan_slots.release()

    def test_internal_target_blocked_and_slot_released(self):
        with self.client.websocket_connect("/ws/scan", headers={"origin": "file://"}) as ws:
            ws.send_text(json.dumps({"url": "http://169.254.169.254", "token": "k" * 32}))
            msg = ws.receive_json()
            while msg["type"] == "log":
                msg = ws.receive_json()
        self.assertEqual(msg["type"], "error")
        # Every slot must be free again once the scan thread has finished
        acquired = 0
        while self.main._scan_slots.acquire(blocking=False):
            acquired += 1
        for _ in range(acquired):
            self.main._scan_slots.release()
        self.assertEqual(acquired, self.main.MAX_CONCURRENT_SCANS)


class TestFirebaseAuth(unittest.TestCase):
    ISS = "https://securetoken.google.com/xd-audit"

    def verify(self, claims):
        from backend import main
        with mock.patch("google.oauth2.id_token.verify_firebase_token", return_value=claims):
            return main.verify_firebase_user("tok")

    def test_allowlisted_users_accepted(self):
        self.assertEqual(self.verify({"iss": self.ISS, "email": "Owner@x-dmaic.com", "email_verified": True}),
                         "owner@x-dmaic.com")
        self.assertEqual(self.verify({"iss": self.ISS, "email": "a@team.example", "email_verified": True}),
                         "a@team.example")

    def test_rejections(self):
        cases = [
            {"iss": self.ISS, "email": "stranger@gmail.com", "email_verified": True},       # not allowlisted
            {"iss": self.ISS, "email": "owner@x-dmaic.com", "email_verified": False},       # unverified email
            {"iss": "https://securetoken.google.com/xd-short", "email": "owner@x-dmaic.com",
             "email_verified": True},                                                       # other project
            {"iss": self.ISS, "email": "x@evilteam.example", "email_verified": True},       # suffix trick
        ]
        for claims in cases:
            self.assertIsNone(self.verify(claims), claims)

    def test_invalid_token_signature(self):
        from backend import main
        self.assertIsNone(main.verify_firebase_user("not-a-jwt"))


if __name__ == "__main__":
    unittest.main()
