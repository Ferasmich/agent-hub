"""Security hardening from the portfolio review: recovery lockout, first-passkey gate, request framing, rate limit."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

from feravyx_hub.config import HubConfig
from feravyx_hub.security import SlidingWindowLimiter
from feravyx_hub.server import create_http_server
from feravyx_hub.services import HubError, HubService


class RecoveryLockoutTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.svc = HubService(HubConfig(data_dir=Path(self.tmp.name), login_max_attempts=3))
        self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")

    def _recover(self, password: str, code: str = "FVX-WRONG") -> HubError:
        with self.assertRaises(HubError) as ctx:
            self.svc.begin_recovery_passkey_enrollment(username="feras", password=password, recovery_code=code)
        return ctx.exception

    def test_same_answer_for_wrong_password_and_wrong_code(self) -> None:
        wrong_password = self._recover("not-the-password")
        right_password_wrong_code = self._recover("StrongPass123!")
        self.assertEqual(
            (wrong_password.status_code, wrong_password.code, wrong_password.message),
            (right_password_wrong_code.status_code, right_password_wrong_code.code, right_password_wrong_code.message),
        )

    def test_failures_lock_recovery_and_password_login(self) -> None:
        for _ in range(2):
            self.assertEqual(self._recover("guess").status_code, 401)
        self.assertEqual(self._recover("guess").status_code, 429)  # third failure locks
        # While locked even the right password is refused, by recovery and by normal login.
        self.assertEqual(self._recover("StrongPass123!").status_code, 429)
        with self.assertRaises(HubError) as ctx:
            self.svc.login_owner("feras", "StrongPass123!")
        self.assertEqual(ctx.exception.status_code, 429)


class _ServerCase(unittest.TestCase):
    public = False

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        extra: dict[str, Any] = {}
        if self.public:
            extra = {"allow_non_loopback": True, "public_origin": "https://hub.example", "webauthn_rp_id": "hub.example"}
        self.cfg = HubConfig(host="127.0.0.1", port=0, data_dir=Path(self.tmp.name), **extra)
        self.server, self.app = create_http_server(self.cfg)
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.app.service.bootstrap_owner("feras", "StrongPass123!", "Feras")

    def post(self, path: str, body: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", **(headers or {})},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, json.loads(exc.read())


class FirstPasskeyGateTests(_ServerCase):
    public = True

    def _password_session(self) -> dict[str, str]:
        res = self.app.service.login_owner("feras", "StrongPass123!")
        return {"Cookie": f"__session={res['session_token']}", "X-CSRF-Token": res["csrf_token"]}

    def test_public_hub_refuses_first_passkey_without_configured_token(self) -> None:
        with mock.patch.dict(os.environ, {"FERAVYX_BOOTSTRAP_ENROLLMENT_TOKEN": ""}):
            status, body = self.post("/api/v1/auth/passkey/register/begin", {}, self._password_session())
        self.assertEqual((status, body["error"]), (403, "enrollment_token_required"))

    def test_public_hub_accepts_first_passkey_with_the_token(self) -> None:
        with mock.patch.dict(os.environ, {"FERAVYX_BOOTSTRAP_ENROLLMENT_TOKEN": "tok-123"}):
            wrong, _ = self.post("/api/v1/auth/passkey/register/begin", {"enrollment_token": "nope"}, self._password_session())
            right, body = self.post("/api/v1/auth/passkey/register/begin", {"enrollment_token": "tok-123"}, self._password_session())
        self.assertEqual(wrong, 403)
        self.assertEqual(right, 200)
        self.assertIn("options", body)


class NonLoopbackFirstPasskeyTests(_ServerCase):
    def setUp(self) -> None:
        super().setUp()
        self.app.config = self.app.config.__class__(**{**vars(self.app.config), "allow_non_loopback": True})

    def test_first_passkey_needs_token_whenever_the_hub_is_not_loopback_only(self) -> None:
        res = self.app.service.login_owner("feras", "StrongPass123!")
        headers = {"Cookie": f"feravyx_session={res['session_token']}", "X-CSRF-Token": res["csrf_token"]}
        with mock.patch.dict(os.environ, {"FERAVYX_BOOTSTRAP_ENROLLMENT_TOKEN": ""}):
            status, body = self.post("/api/v1/auth/passkey/register/begin", {}, headers)
        self.assertEqual((status, body["error"]), (403, "enrollment_token_required"))


class RequestFramingTests(_ServerCase):
    def _raw(self, payload: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(payload)
            chunks = []
            while True:
                try:
                    data = sock.recv(65536)
                except TimeoutError:
                    break
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks)

    def test_unread_body_is_never_parsed_as_a_second_request(self) -> None:
        smuggled = b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        payload = (
            b"POST /api/v1/no-such-route HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\n\r\n" % (self.port, len(smuggled))
        ) + smuggled
        out = self._raw(payload)
        self.assertEqual(out.count(b"HTTP/1.1 "), 1, out[:400])

    def test_chunked_bodies_are_refused_and_the_connection_closed(self) -> None:
        payload = (
            b"POST /api/v1/auth/login HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"2\r\n{}\r\n0\r\n\r\nGET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" % self.port
        )
        out = self._raw(payload)
        self.assertTrue(out.startswith(b"HTTP/1.1 400"), out[:200])
        self.assertEqual(out.count(b"HTTP/1.1 "), 1)


class SessionAndHeaderTests(_ServerCase):
    def test_sign_out_everywhere_ends_every_session(self) -> None:
        first = self.app.service.login_owner("feras", "StrongPass123!")
        self.app.service.login_owner("feras", "StrongPass123!")
        headers = {"Cookie": f"feravyx_session={first['session_token']}", "X-CSRF-Token": first["csrf_token"]}
        status, body = self.post("/api/v1/auth/logout-everywhere", {}, headers)
        self.assertEqual((status, body["sessions_ended"]), (200, 2))
        with self.app.service.db.read() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
        again, _ = self.post("/api/v1/auth/logout-everywhere", {}, headers)
        self.assertEqual(again, 401)

    def test_pages_send_hardened_headers(self) -> None:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=10) as resp:
            csp = resp.headers["Content-Security-Policy"]
            for rule in ("object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"):
                self.assertIn(rule, csp)
            self.assertIn("camera=()", resp.headers["Permissions-Policy"])
            self.assertIsNone(resp.headers.get("Strict-Transport-Security"))  # plain-HTTP local hub


class PasskeySignInTests(_ServerCase):
    def test_sign_in_needs_no_username_and_reveals_no_accounts(self) -> None:
        no_name = self.post("/api/v1/auth/passkey/login/begin", {})
        unknown = self.post("/api/v1/auth/passkey/login/begin", {"username": "nobody"})
        known = self.post("/api/v1/auth/passkey/login/begin", {"username": "feras"})
        self.assertEqual(no_name, unknown)  # same answer whether or not the account exists
        self.assertEqual(no_name, known)
        self.assertEqual(no_name[1]["error"], "no_passkey_enrolled")


class NoCloudUploadForAnonymousTrafficTests(_ServerCase):
    def test_junk_tokens_and_sign_in_starts_never_upload_the_database(self) -> None:
        uploads: list[Any] = []
        self.app.service.db.on_commit = uploads.append
        for i in range(5):
            self.post("/oauth/token", {"grant_type": "refresh_token", "refresh_token": f"fhr_junk{i}", "client_id": "x"})
            self.post("/api/v1/auth/passkey/login/begin", {})
        self.assertEqual(uploads, [])


class NoUploadWithoutChangeTests(unittest.TestCase):
    def test_write_without_changes_does_not_upload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = HubService(HubConfig(data_dir=Path(tmp)))
            uploads: list[Any] = []
            svc.db.on_commit = uploads.append
            with svc.db.write_tx() as conn:
                conn.execute("UPDATE agents SET status = 'offline' WHERE id = 'no-such-agent'")
            svc._reap_stale_agents()  # what every status check runs; nothing is stale here
            self.assertEqual(uploads, [])
            self.assertFalse(any(Path(tmp).rglob("*.precommit")))
            svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
            self.assertGreaterEqual(len(uploads), 1)  # a real change still uploads


class PublicAuthRateLimitTests(_ServerCase):
    def test_sign_in_attempts_are_capped_per_minute(self) -> None:
        self.app.public_auth_limits["password"] = SlidingWindowLimiter(limit=3, window_seconds=60)
        codes = [self.post("/api/v1/auth/login", {"username": "x", "password": "y"})[0] for _ in range(4)]
        self.assertEqual(codes, [401, 401, 401, 429])
        # Flooding the password form never blocks passkey sign-in, which has its own budget.
        self.assertNotEqual(self.post("/api/v1/auth/passkey/login/begin", {})[0], 429)

    def test_doubled_content_length_is_refused(self) -> None:
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(
                b"POST /api/v1/auth/login HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 0\r\n"
                b"Content-Length: 44\r\n\r\nGET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n" % self.port
            )
            out = sock.recv(65536)
        self.assertTrue(out.startswith(b"HTTP/1.1 400"), out[:120])
        self.assertEqual(out.count(b"HTTP/1.1 "), 1)

    def test_limiter_window_slides(self) -> None:
        lim = SlidingWindowLimiter(limit=2, window_seconds=10)
        self.assertEqual([lim.allow("k", t) for t in (0, 1, 2)], [True, True, False])
        self.assertTrue(lim.allow("k", 10.5))
        self.assertTrue(lim.allow("other", 2))


if __name__ == "__main__":
    unittest.main()
