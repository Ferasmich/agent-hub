"""Security & integration tests for mandatory WebAuthn passkey auth, IntraTrack OAuth 2.1 MCP,
multi-client/multi-project isolation, /agenthub base_path routing, and GCS durable persistence.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import struct
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from feravyx_hub.cloud_storage import ConcurrentWriterError, GCSStateStore
from feravyx_hub.config import HubConfig
from feravyx_hub.server import create_http_server
from feravyx_hub.services import Actor, HubError, HubService
from feravyx_hub.webauthn import b64url_encode, cbor_encode


def _make_fake_authenticator(rp_id: str, origin: str) -> dict[str, Any]:
    """Generate a real P-256 ECDSA software authenticator for offline cryptographic WebAuthn testing."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_nums = priv.public_key().public_numbers()
    x_bytes = pub_nums.x.to_bytes(32, "big")
    y_bytes = pub_nums.y.to_bytes(32, "big")
    cred_id = secrets.token_bytes(16)
    cose_key = {1: 2, 3: -7, -1: 1, -2: x_bytes, -3: y_bytes}
    rp_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()

    def build_registration(challenge: str) -> tuple[str, str]:
        cd_json = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}).encode("utf-8")
        flags = 0x01 | 0x04 | 0x40  # UP + UV + AT
        aaguid = b"\x00" * 16
        auth_data = rp_hash + bytes([flags]) + struct.pack(">I", 1) + aaguid + struct.pack(">H", len(cred_id)) + cred_id + cbor_encode(cose_key)
        att_obj = cbor_encode({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return b64url_encode(cd_json), b64url_encode(att_obj)

    def build_assertion(challenge: str, sign_count: int) -> tuple[str, str, str, str]:
        cd_json = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}).encode("utf-8")
        flags = 0x01 | 0x04  # UP + UV
        auth_data = rp_hash + bytes([flags]) + struct.pack(">I", sign_count)
        sig = priv.sign(auth_data + hashlib.sha256(cd_json).digest(), ec.ECDSA(hashes.SHA256()))
        return b64url_encode(cred_id), b64url_encode(cd_json), b64url_encode(auth_data), b64url_encode(sig)

    return {"cred_id": b64url_encode(cred_id), "register": build_registration, "assert": build_assertion}


def verified_owner_session(service: HubService, owner: Actor) -> Actor:
    """Enroll a fixture credential and sign in through the real WebAuthn service."""
    cfg = service.config
    origin = cfg.public_origin or f"http://{cfg.webauthn_rp_id}:{cfg.port}"
    device = _make_fake_authenticator(cfg.webauthn_rp_id, origin)
    registration = service.begin_passkey_registration(owner)
    client_data, attestation = device["register"](registration["options"]["challenge"])
    service.complete_passkey_registration(
        owner,
        challenge_id=registration["challenge_id"],
        client_data_json_b64=client_data,
        attestation_object_b64=attestation,
    )
    login = service.begin_passkey_authentication(username="feras")
    credential, client_data, auth_data, signature = device["assert"](login["options"]["challenge"], sign_count=2)
    result = service.complete_passkey_authentication(
        challenge_id=login["challenge_id"],
        credential_id=credential,
        client_data_json_b64=client_data,
        authenticator_data_b64=auth_data,
        signature_b64=signature,
    )
    actor = service.authenticate_session(result["session_token"])
    assert actor is not None
    return actor


class CloudPasskeyAndOAuthMCPTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        env = mock.patch.dict(os.environ, {"FERAVYX_BOOTSTRAP_ENROLLMENT_TOKEN": "test-enrol-token"})
        env.start()
        self.addCleanup(env.stop)
        self.cfg = HubConfig(
            host="127.0.0.1",
            port=0,
            allow_non_loopback=True,
            base_path="/agenthub",
            public_origin="https://feravyx.com",
            webauthn_rp_id="feravyx.com",
            require_passkey_auth=True,
            step_up_ttl_seconds=300,
            data_dir=Path(self.tmp.name),
        )
        self.server, self.app = create_http_server(self.cfg)
        self.port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}/agenthub"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        owner_rec = self.app.service.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner_id = owner_rec["id"]
        # Seed two isolated projects + one shared worker directly via bootstrap owner
        boot_owner = Actor("owner", self.owner_id, "Feras", passkey_verified=True, step_up_verified_at=datetime.now(timezone.utc).isoformat())
        self.proj_commerce = self.app.service.create_project(boot_owner, slug="commerce-ai", name="Commerce AI", repo_path=self.tmp.name)
        self.proj_web = self.app.service.create_project(boot_owner, slug="feravyx-web", name="FERAVYX Web", repo_path=self.tmp.name)
        self.worker_ag = self.app.service.register_agent(boot_owner, name="antigravity", display_name="Antigravity", adapter_type="simulated")
        self.app.service.grant_agent_to_project(boot_owner, project_id=self.proj_commerce["id"], agent_id=self.worker_ag["id"])
        self.app.service.grant_agent_to_project(boot_owner, project_id=self.proj_web["id"], agent_id=self.worker_ag["id"])

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        url = f"{self.base_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Accept": "application/json", **(headers or {})}
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read().decode("utf-8")
                return int(resp.status), (json.loads(raw) if raw else {}), dict(resp.headers.items())
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return int(exc.code), (json.loads(raw) if raw else {}), dict(exc.headers.items())

    def test_mandatory_passkey_no_admin_bypass_step_up_and_recovery(self) -> None:
        # 1. Password login alone CANNOT access protected Hub APIs even with spoofed FERAVYX admin headers
        st, login_data, hdrs = self._req("POST", "/api/v1/auth/login", {"username": "feras", "password": "StrongPass123!"})
        self.assertEqual(st, 200)
        cookie = hdrs.get("Set-Cookie", "").split(";")[0]
        csrf = login_data["csrf_token"]

        st_blocked, body_blocked, _ = self._req(
            "GET",
            "/api/v1/projects",
            headers={
                "Cookie": cookie,
                "X-Feravyx-Admin": "true",
                "X-Forwarded-User": "feras@feravyx.com",
            },
        )
        self.assertEqual(st_blocked, 403)
        self.assertEqual(body_blocked["error"], "passkey_required")

        owner = Actor("owner", self.owner_id, "Feras")
        task = self.app.service.create_assignment(
            owner, project_id=self.proj_commerce["id"], target_agent_id=self.worker_ag["id"],
            title="Handover authentication", prompt_markdown="Read only",
        )
        path = f"/api/v1/assignments/{task['id']}"
        for endpoint, body in (("handover", {}), ("control", {"action": "handback"})):
            status, error, _ = self._req(
                "POST", f"{path}/{endpoint}", body,
                headers={"Cookie": cookie, "X-CSRF-Token": csrf, "X-Feravyx-Admin": "true"},
            )
            self.assertEqual((status, error["error"]), (403, "passkey_required"))

        # 2. Enroll real cryptographic ES256 WebAuthn passkey
        auth_dev = _make_fake_authenticator("feravyx.com", "https://feravyx.com")
        st_b, reg_begin, _ = self._req(
            "POST", "/api/v1/auth/passkey/register/begin", {"label": "Mac Touch ID", "enrollment_token": "test-enrol-token"},
            headers={"Cookie": cookie, "X-CSRF-Token": csrf},
        )
        self.assertEqual(st_b, 200)
        cd_b64, att_b64 = auth_dev["register"](reg_begin["options"]["challenge"])
        st_c, reg_done, _ = self._req(
            "POST",
            "/api/v1/auth/passkey/register/complete",
            {
                "challenge_id": reg_begin["challenge_id"],
                "client_data_json": cd_b64,
                "attestation_object": att_b64,
                "label": "Mac Touch ID",
            },
            headers={"Cookie": cookie, "X-CSRF-Token": csrf},
        )
        self.assertEqual(st_c, 201)
        self.assertEqual(len(reg_done["recovery_codes"]), 8)

        # 3. Full passkey login with real cryptographic signature + anti-replay signCount check
        st_lb, lb, _ = self._req("POST", "/api/v1/auth/passkey/login/begin", {"username": "feras"})
        self.assertEqual(st_lb, 200)
        cid, cd, ad, sig = auth_dev["assert"](lb["options"]["challenge"], sign_count=2)
        st_lc, lc, lc_hdrs = self._req(
            "POST",
            "/api/v1/auth/passkey/login/complete",
            {
                "challenge_id": lb["challenge_id"],
                "credential_id": cid,
                "client_data_json": cd,
                "authenticator_data": ad,
                "signature": sig,
            },
        )
        self.assertEqual(st_lc, 200)
        self.assertTrue(lc["passkey_verified"])
        pk_cookie = lc_hdrs.get("Set-Cookie", "").split(";")[0]
        pk_csrf = lc["csrf_token"]

        # Protected API now succeeds
        st_ok, prjs, _ = self._req("GET", "/api/v1/projects", headers={"Cookie": pk_cookie})
        self.assertEqual(st_ok, 200)
        self.assertEqual(len(prjs["projects"]), 2)

        # Replay with stale signCount=2 (must be > 2) is rejected!
        st_lb2, lb2, _ = self._req("POST", "/api/v1/auth/passkey/login/begin", {"username": "feras"})
        cid2, cd2, ad2, sig2 = auth_dev["assert"](lb2["options"]["challenge"], sign_count=2)
        st_rep, _, _ = self._req(
            "POST",
            "/api/v1/auth/passkey/login/complete",
            {
                "challenge_id": lb2["challenge_id"],
                "credential_id": cid2,
                "client_data_json": cd2,
                "authenticator_data": ad2,
                "signature": sig2,
            },
        )
        self.assertEqual(st_rep, 401)

        # 4. Expired 7-day passkey session blocks admin actions until passkey re-authentication
        old_ts = (datetime.now(timezone.utc) - timedelta(days=8)).replace(microsecond=0).isoformat()
        with self.app.service.db.write_tx() as conn:
            conn.execute("UPDATE sessions SET step_up_verified_at = ?", (old_ts,))
        st_su, su_body, _ = self._req(
            "POST",
            f"/api/v1/agents/{self.worker_ag['id']}/rotate-token",
            {},
            headers={"Cookie": pk_cookie, "X-CSRF-Token": pk_csrf},
        )
        self.assertEqual(st_su, 401)
        self.assertEqual(su_body["error"], "session_expired")
        for endpoint, body in (("handover", {}), ("control", {"action": "handback"})):
            status, error, _ = self._req(
                "POST", f"{path}/{endpoint}", body,
                headers={"Cookie": pk_cookie, "X-CSRF-Token": pk_csrf},
            )
            self.assertEqual((status, error["error"]), (401, "session_expired"))

        # 5. Recovery code NEVER issues a session directly; only enrolls a replacement passkey
        rc_code = reg_done["recovery_codes"][0]
        st_rb, rb, _ = self._req(
            "POST",
            "/api/v1/auth/recovery/begin-enrollment",
            {"username": "feras", "password": "StrongPass123!", "recovery_code": rc_code},
        )
        self.assertEqual(st_rb, 200)
        self.assertNotIn("session_token", rb)
        # Reusing the same recovery code is rejected
        st_rb_dup, _, _ = self._req(
            "POST",
            "/api/v1/auth/recovery/begin-enrollment",
            {"username": "feras", "password": "StrongPass123!", "recovery_code": rc_code},
        )
        self.assertEqual(st_rb_dup, 401)

        # 6. Completing recovery retires the earlier passkey and ends every session
        new_dev = _make_fake_authenticator("feravyx.com", "https://feravyx.com")
        rec_cd, rec_att = new_dev["register"](rb["options"]["challenge"])
        st_rc, rc_done, _ = self._req(
            "POST",
            "/api/v1/auth/recovery/complete-enrollment",
            {"challenge_id": rb["challenge_id"], "client_data_json": rec_cd, "attestation_object": rec_att, "label": "New phone"},
        )
        self.assertEqual(st_rc, 201)
        with self.app.service.db.read() as conn:
            active = [str(r["label"]) for r in conn.execute("SELECT label FROM webauthn_credentials WHERE revoked_at IS NULL")]
            sessions = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        self.assertEqual(active, ["New phone"])
        self.assertEqual(sessions, 0)

        # 7. Once a passkey exists, the public site refuses password sign-in
        st_pw, pw_body, _ = self._req("POST", "/api/v1/auth/login", {"username": "feras", "password": "StrongPass123!"})
        self.assertEqual((st_pw, pw_body["error"]), (403, "passkey_sign_in_required"))

    def test_intratrack_oauth_mcp_multi_project_client_isolation(self) -> None:
        # 1. Discovery metadata under /agenthub
        st_pr, pr_meta, _ = self._req("GET", "/.well-known/oauth-protected-resource")
        self.assertEqual(st_pr, 200)
        self.assertEqual(pr_meta["resource"], "https://feravyx.com/agenthub/api/mcp")

        st_as, as_meta, _ = self._req("GET", "/.well-known/oauth-authorization-server")
        self.assertEqual(st_as, 200)
        self.assertEqual(as_meta["authorization_endpoint"], "https://feravyx.com/agenthub/oauth/authorize")

        # 2. Unauthenticated MCP returns 401 with WWW-Authenticate resource_metadata
        st_401, _, hdrs_401 = self._req("POST", "/api/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual(st_401, 401)
        self.assertIn("resource_metadata=", hdrs_401.get("WWW-Authenticate", ""))

        # 3. Dynamic Client Registration rejects evil redirect, accepts ChatGPT redirect
        st_bad, _, _ = self._req(
            "POST", "/oauth/register",
            {"client_name": "Evil", "redirect_uris": ["https://evil.example/cb"]},
        )
        self.assertEqual(st_bad, 400)

        st_c1, c1, _ = self._req(
            "POST", "/oauth/register",
            {"client_name": "ChatGPT Commerce AI", "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"]},
        )
        self.assertEqual(st_c1, 201)
        st_c2, c2, _ = self._req(
            "POST", "/oauth/register",
            {"client_name": "ChatGPT FERAVYX Web", "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"]},
        )
        self.assertEqual(st_c2, 201)

        # Establish passkey-verified owner session with fresh step-up
        auth_dev = _make_fake_authenticator("feravyx.com", "https://feravyx.com")
        _, l1, l1h = self._req("POST", "/api/v1/auth/login", {"username": "feras", "password": "StrongPass123!"})
        c_tmp = l1h.get("Set-Cookie", "").split(";")[0]
        _, rb, _ = self._req("POST", "/api/v1/auth/passkey/register/begin", {"enrollment_token": "test-enrol-token"}, headers={"Cookie": c_tmp, "X-CSRF-Token": l1["csrf_token"]})
        cd_b64, att_b64 = auth_dev["register"](rb["options"]["challenge"])
        self._req("POST", "/api/v1/auth/passkey/register/complete", {"challenge_id": rb["challenge_id"], "client_data_json": cd_b64, "attestation_object": att_b64}, headers={"Cookie": c_tmp, "X-CSRF-Token": l1["csrf_token"]})
        _, lb, _ = self._req("POST", "/api/v1/auth/passkey/login/begin", {"username": "feras"})
        cid, cd, ad, sig = auth_dev["assert"](lb["options"]["challenge"], sign_count=2)
        _, lc, lch = self._req("POST", "/api/v1/auth/passkey/login/complete", {"challenge_id": lb["challenge_id"], "credential_id": cid, "client_data_json": cd, "authenticator_data": ad, "signature": sig})
        pk_cookie = lch.get("Set-Cookie", "").split(";")[0]
        pk_csrf = lc["csrf_token"]

        issued: dict[str, dict[str, Any]] = {}

        def authorize_and_exchange(client_id: str, project_ids: list[str], label: str) -> str:
            verifier = "v_" + secrets.token_urlsafe(40)
            challenge = b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
            st_a, authz, _ = self._req(
                "POST",
                "/oauth/authorize",
                {
                    "client_id": client_id,
                    "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "project_ids": project_ids,
                    "label": label,
                },
                headers={"Cookie": pk_cookie, "X-CSRF-Token": pk_csrf},
            )
            self.assertEqual(st_a, 200)
            st_t, tok, _ = self._req(
                "POST",
                "/oauth/token",
                {
                    "grant_type": "authorization_code",
                    "code": authz["code"],
                    "client_id": client_id,
                    "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                    "code_verifier": verifier,
                },
            )
            self.assertEqual(st_t, 200)
            issued[client_id] = tok
            return str(tok["access_token"])

        tok_commerce = authorize_and_exchange(c1["client_id"], [self.proj_commerce["id"]], "Commerce AI")
        tok_web = authorize_and_exchange(c2["client_id"], [self.proj_web["id"]], "FERAVYX Web")

        # Client 1 sees ONLY Commerce AI; Client 2 sees ONLY FERAVYX Web
        st_m1, m1, _ = self._req(
            "POST", "/api/mcp",
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "feravyx_list_projects", "arguments": {}}},
            headers={"Authorization": f"Bearer {tok_commerce}"},
        )
        self.assertEqual(st_m1, 200)
        p1_slugs = [p["slug"] for p in m1["result"]["structuredContent"]["projects"]]
        self.assertEqual(p1_slugs, ["commerce-ai"])


        st_m2, m2, _ = self._req(
            "POST", "/api/mcp",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "feravyx_list_projects", "arguments": {}}},
            headers={"Authorization": f"Bearer {tok_web}"},
        )
        self.assertEqual(st_m2, 200)
        p2_slugs = [p["slug"] for p in m2["result"]["structuredContent"]["projects"]]
        self.assertEqual(p2_slugs, ["feravyx-web"])

        # Usage & schedule MCP tool works for authorized client
        st_us, us, _ = self._req(
            "POST", "/api/mcp",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "feravyx_get_usage_and_schedule", "arguments": {"project": "commerce-ai"}}},
            headers={"Authorization": f"Bearer {tok_commerce}"},
        )
        self.assertEqual(st_us, 200)
        self.assertIn("upcoming_tasks", us["result"]["structuredContent"])

        # Revoking Client 1 immediately invalidates Client 1 while Client 2 keeps working
        st_rev, _, _ = self._req(
            "POST", "/oauth/revoke", {"client_id": c1["client_id"]},
            headers={"Cookie": pk_cookie, "X-CSRF-Token": pk_csrf},
        )
        self.assertEqual(st_rev, 200)
        st_after, _, _ = self._req(
            "POST", "/api/mcp",
            {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
            headers={"Authorization": f"Bearer {tok_commerce}"},
        )
        self.assertEqual(st_after, 401)
        st_c2_still_ok, _, _ = self._req(
            "POST", "/api/mcp",
            {"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
            headers={"Authorization": f"Bearer {tok_web}"},
        )
        self.assertEqual(st_c2_still_ok, 200)

        # Refresh tokens rotate; replaying a used one revokes that whole connection.
        def refresh(cid: str, rt: str) -> int:
            st, _, _ = self._req("POST", "/oauth/token", {"grant_type": "refresh_token", "refresh_token": rt, "client_id": cid})
            return st
        cid2 = c2["client_id"]
        first_rt = str(issued[cid2]["refresh_token"])
        st_r1, rotated, _ = self._req("POST", "/oauth/token", {"grant_type": "refresh_token", "refresh_token": first_rt, "client_id": cid2})
        self.assertEqual(st_r1, 200)
        self.assertEqual(refresh(cid2, first_rt), 400)  # replay of the used token
        self.assertEqual(refresh(cid2, str(rotated["refresh_token"])), 400)  # its successor is revoked too
        st_gone, _, _ = self._req(
            "POST", "/api/mcp", {"jsonrpc": "2.0", "id": 9, "method": "tools/list"},
            headers={"Authorization": f"Bearer {rotated['access_token']}"},
        )
        self.assertEqual(st_gone, 401)

        # Reconnecting the same app reuses its agent: no duplicate, and only the newly approved projects.
        def agent_of(token: str) -> str:
            actor = self.app.oauth_mcp.authenticate_mcp_token(token)
            assert actor is not None
            return actor.actor_id

        with self.app.service.db.read() as conn:
            web_agent = conn.execute(
                "SELECT agent_id FROM oauth_tokens WHERE client_id = ? LIMIT 1", (cid2,)
            ).fetchone()["agent_id"]
            mcp_before = conn.execute("SELECT COUNT(*) FROM agents WHERE adapter_type = 'mcp_oauth_client'").fetchone()[0]
        st_c3, c3, _ = self._req(
            "POST", "/oauth/register",
            {"client_name": "ChatGPT FERAVYX Web", "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"]},
        )
        self.assertEqual(st_c3, 201)
        tok_again = authorize_and_exchange(c3["client_id"], [self.proj_commerce["id"]], "FERAVYX Web")
        self.assertEqual(agent_of(tok_again), web_agent)
        with self.app.service.db.read() as conn:
            mcp_after = conn.execute("SELECT COUNT(*) FROM agents WHERE adapter_type = 'mcp_oauth_client'").fetchone()[0]
            projects = {r[0] for r in conn.execute("SELECT project_id FROM project_agents WHERE agent_id = ?", (web_agent,))}
        self.assertEqual(mcp_after, mcp_before)
        self.assertEqual(projects, {self.proj_commerce["id"]})

        # Removing the agent needs a recent passkey check, and its connection stops working at once.
        stale = Actor("owner", self.owner_id, "Owner", passkey_verified=True)  # signed in, but no recent check
        with self.assertRaises(HubError):
            self.app.service.revoke_agent_token(stale, web_agent)
        st_rm, _, _ = self._req(
            "POST", f"/api/v1/agents/{web_agent}/revoke", {"reason": "test"},
            headers={"Cookie": pk_cookie, "X-CSRF-Token": pk_csrf},
        )
        self.assertEqual(st_rm, 200)
        st_after, _, _ = self._req(
            "POST", "/api/mcp", {"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
            headers={"Authorization": f"Bearer {tok_again}"},
        )
        self.assertEqual(st_after, 401)

    def test_gcs_durable_storage_generation_fencing_and_backups(self) -> None:
        fake_gcs: dict[str, tuple[int, bytes]] = {}

        def fake_http(method: str, url: str, body: bytes | None, _headers: dict[str, str]) -> tuple[int, bytes]:
            if method == "GET" and "alt=media" not in url:
                obj = fake_gcs.get("main")
                if not obj:
                    return 404, b"{}"
                return 200, json.dumps({"generation": str(obj[0])}).encode("utf-8")
            if method == "GET" and "alt=media" in url:
                return 200, fake_gcs["main"][1]
            if method == "POST" and ("backups/" in url or "backups%2F" in url):
                fake_gcs["backup"] = (1, body or b"")
                return 200, json.dumps({"generation": "1"}).encode("utf-8")
            if method == "POST":
                expected_gen = int(url.split("ifGenerationMatch=")[1])
                cur_gen = fake_gcs["main"][0] if "main" in fake_gcs else 0
                if expected_gen != cur_gen:
                    return 412, b"Precondition Failed"
                new_gen = cur_gen + 1
                fake_gcs["main"] = (new_gen, body or b"")
                return 200, json.dumps({"generation": str(new_gen)}).encode("utf-8")
            return 400, b""

        store = GCSStateStore(bucket="test-bucket", token_provider=lambda: "tok", http_request_fn=fake_http)
        self.assertFalse(store.restore_to(self.cfg.db_path))
        s1 = store.sync_from(self.cfg.db_path)
        self.assertEqual(s1.generation, 1)

        # Simulate concurrent writer bumping generation to 2 -> store fails closed with ConcurrentWriterError!
        fake_gcs["main"] = (2, fake_gcs["main"][1])
        with self.assertRaises(ConcurrentWriterError):
            store.sync_from(self.cfg.db_path)

        # Dated backup succeeds
        bk = store.create_backup(self.cfg.db_path)
        self.assertIn("backups/hub-", bk.object_path)

    def test_apple_synced_passkey_zero_signcount_and_firebase_session_cookie(self) -> None:
        # Apple / iCloud Keychain synced passkeys always report signCount=0 on every assertion
        auth_dev = _make_fake_authenticator("feravyx.com", "https://feravyx.com")
        st_l, l_body, l_hdrs = self._req("POST", "/api/v1/auth/login", {"username": "feras", "password": "StrongPass123!"})
        self.assertEqual(st_l, 200)
        set_cookie = l_hdrs.get("Set-Cookie", "")
        # Cloud mode MUST use Firebase Hosting's `__session` cookie scoped to Path=/agenthub!
        self.assertTrue(set_cookie.startswith("__session="), set_cookie)
        self.assertIn("Path=/agenthub", set_cookie)
        self.assertIn("Secure", set_cookie)
        cookie = set_cookie.split(";")[0]

        # Register passkey with sign_count=0
        _, rb, _ = self._req("POST", "/api/v1/auth/passkey/register/begin", {"enrollment_token": "test-enrol-token"}, headers={"Cookie": cookie, "X-CSRF-Token": l_body["csrf_token"]})
        cd_b64, att_b64 = auth_dev["register"](rb["options"]["challenge"])
        self._req(
            "POST", "/api/v1/auth/passkey/register/complete",
            {"challenge_id": rb["challenge_id"], "client_data_json": cd_b64, "attestation_object": att_b64, "label": "Apple iCloud Passkey"},
            headers={"Cookie": cookie, "X-CSRF-Token": l_body["csrf_token"]},
        )
        with self.app.service.db.write_tx() as conn:
            conn.execute("UPDATE webauthn_credentials SET sign_count = 0")

        # Two consecutive assertions with sign_count=0 MUST both succeed for synced passkeys
        for _ in range(2):
            _, lb, _ = self._req("POST", "/api/v1/auth/passkey/login/begin", {"username": "feras"})
            cid, cd, ad, sig = auth_dev["assert"](lb["options"]["challenge"], sign_count=0)
            st_ok, lc, lc_hdrs = self._req(
                "POST", "/api/v1/auth/passkey/login/complete",
                {"challenge_id": lb["challenge_id"], "credential_id": cid, "client_data_json": cd, "authenticator_data": ad, "signature": sig},
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(lc["passkey_verified"])
            self.assertTrue(lc_hdrs.get("Set-Cookie", "").startswith("__session="))


if __name__ == "__main__":
    unittest.main()
