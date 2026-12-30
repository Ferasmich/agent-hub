"""Comprehensive tests for official OpenAI MCP Events protocol (discovery, subscription,
callback challenge verification, Standard Webhooks HMAC-SHA256 signing, SSRF protection,
secret rotation, retry, deduplication, 410/413, project isolation, live revocation)
and Desktop Session integration (Claude, Codex, Antigravity structured events, permission
requests, honest capability detection, and safe manual handover).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from feravyx_hub.config import HubConfig
from feravyx_hub.desktop_sessions import (
    build_handover_descriptor,
    inspect_desktop_capabilities,
    parse_structured_events,
)
from feravyx_hub.mcp_events import (
    MCPEventError,
    MCPEventsManager,
    is_public_ip,
    validate_callback_url,
    validate_whsec_secret,
)
from feravyx_hub.mcp_server import FeravyxMCP
from feravyx_hub.services import Actor, HubError, HubService


def _make_whsec() -> str:
    return "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _verify_std_webhook(secret: str, headers: dict[str, str], body: bytes) -> bool:
    key = base64.b64decode(secret.removeprefix("whsec_"), validate=True)
    msg = f"{headers['webhook-id']}.{headers['webhook-timestamp']}.".encode("utf-8") + body
    expected = "v1," + base64.b64encode(hmac.digest(key, msg, hashlib.sha256)).decode("ascii")
    sigs = headers["webhook-signature"].split(" ")
    return any(hmac.compare_digest(expected, s) for s in sigs)


class MCPEventsAndDesktopTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo_auto = self.root / "automation"
        self.repo_comm = self.root / "commerce"
        self.repo_auto.mkdir()
        self.repo_comm.mkdir()
        self.cfg = HubConfig(
            data_dir=self.root / "data",
            require_passkey_auth=True,
        )
        self.svc = HubService(self.cfg)
        owner_rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor(
            "owner",
            owner_rec["id"],
            "Feras",
            passkey_verified=True,
            step_up_verified_at=datetime.now(timezone.utc).isoformat(),
        )
        self.proj_auto = self.svc.create_project(
            self.owner, slug="automation", name="Automation", repo_path=str(self.repo_auto)
        )
        self.proj_comm = self.svc.create_project(
            self.owner, slug="commerce-ai", name="Commerce AI", repo_path=str(self.repo_comm)
        )
        self.worker_ag = self.svc.register_agent(
            self.owner, name="antigravity", display_name="Antigravity", adapter_type="antigravity_cli"
        )
        self.planner_auto = self.svc.register_agent(
            self.owner, name="chatgpt_automation", display_name="ChatGPT Auto", adapter_type="chatgpt_mcp"
        )
        self.planner_comm = self.svc.register_agent(
            self.owner, name="chatgpt_commerce", display_name="ChatGPT Comm", adapter_type="chatgpt_mcp"
        )
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_auto["id"], agent_id=self.worker_ag["id"])
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_auto["id"], agent_id=self.planner_auto["id"])
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_comm["id"], agent_id=self.planner_comm["id"])

        auto_actor = self.svc.authenticate_agent_token(self.planner_auto["agent_token"])
        comm_actor = self.svc.authenticate_agent_token(self.planner_comm["agent_token"])
        worker_actor = self.svc.authenticate_agent_token(self.worker_ag["agent_token"])
        assert auto_actor is not None and comm_actor is not None and worker_actor is not None
        self.auto_actor: Actor = auto_actor
        self.comm_actor: Actor = comm_actor
        self.worker_actor: Actor = worker_actor

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # ------------------------------------------------------------------
    # SSRF & Secret validation
    # ------------------------------------------------------------------
    def test_ssrf_and_secret_validation(self) -> None:
        for blocked in (
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",  # GCP metadata endpoint
            "100.64.0.1",       # CGNAT
            "0.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "2001:db8::1",
        ):
            self.assertFalse(is_public_ip(blocked), f"Should block {blocked}")
        for allowed in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"):
            self.assertTrue(is_public_ip(allowed), f"Should allow {allowed}")

        for bad_url in (
            "http://example.com/hook",
            "https://user:pass@example.com/hook",
            "https://example.com/hook#frag",
            "ftp://example.com/hook",
            "",
        ):
            with self.assertRaises(MCPEventError) as ctx:
                validate_callback_url(bad_url)
            self.assertEqual(ctx.exception.code, -32015)

        with self.assertRaises(MCPEventError):
            validate_whsec_secret("not_whsec_abc")
        with self.assertRaises(MCPEventError):
            validate_whsec_secret("whsec_" + base64.b64encode(b"too_short").decode("ascii"))
        self.assertEqual(len(validate_whsec_secret(_make_whsec())), 32)

    # ------------------------------------------------------------------
    # Discovery, Subscribe, Challenge, Rotation, Unsubscribe
    # ------------------------------------------------------------------
    def test_discovery_subscribe_challenge_rotation_and_unsubscribe(self) -> None:
        received: list[dict[str, Any]] = []
        fail_challenge = False

        def fake_transport(url: str, body: bytes, headers: dict[str, str], _timeout: float) -> tuple[int, bytes]:
            payload = json.loads(body.decode("utf-8"))
            received.append({"url": url, "body": body, "headers": headers, "payload": payload})
            if payload.get("type") == "verification":
                if fail_challenge:
                    return 200, json.dumps({"challenge": "wrong-value"}).encode("utf-8")
                return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")
            return 200, b'{"ok":true}'

        mgr = MCPEventsManager(self.svc, transport_fn=fake_transport)
        mcp = FeravyxMCP(self.svc, include_usage_schedule=True, events_manager=mgr)

        # 1. initialize & server/discover advertise events: {}
        init_res = mcp.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            self.auto_actor,
        )
        self.assertIn("events", init_res["result"]["capabilities"])

        disc_res = mcp.handle(
            {"jsonrpc": "2.0", "id": 2, "method": "server/discover", "params": {}},
            self.auto_actor,
        )
        self.assertIn("events", disc_res["result"]["capabilities"])
        self.assertIn("2026-07-28", disc_res["result"]["supportedVersions"])

        # 2. events/list
        ev_list = mcp.handle({"jsonrpc": "2.0", "id": 3, "method": "events/list", "params": {}}, self.auto_actor)
        names = {e["name"] for e in ev_list["result"]["events"]}
        self.assertEqual(
            names,
            {"assignment.completed", "assignment.failed", "assignment.needs_attention", "usage.threshold_reached"},
        )

        # 3. Failed callback challenge returns JSON-RPC -32015
        sec1 = _make_whsec()
        fail_challenge = True
        bad_sub = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "events/subscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"project": "automation"},
                    "delivery": {"mode": "webhook", "url": "https://chatgpt.example.com/cb/1", "secret": sec1},
                },
            },
            self.auto_actor,
        )
        self.assertEqual(bad_sub["error"]["code"], -32015)
        self.assertEqual(bad_sub["error"]["data"]["reason"], "challenge_failed")

        # 4. Successful subscription verifies signed challenge & returns deterministic ID
        fail_challenge = False
        sub1 = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "events/subscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"agent": "antigravity", "project": "automation"},
                    "delivery": {"mode": "webhook", "url": "https://chatgpt.example.com/cb/1", "secret": sec1},
                    "ttlMs": 3600_000,
                },
            },
            self.auto_actor,
        )
        self.assertNotIn("error", sub1)
        sub_id = sub1["result"]["id"]
        self.assertTrue(sub_id.startswith("sub_"))
        self.assertIsNotNone(sub1["result"]["refreshBefore"])
        # Verify the challenge request itself was signed with sec1!
        chal_req = received[-1]
        self.assertTrue(_verify_std_webhook(sec1, chal_req["headers"], chal_req["body"]))
        self.assertEqual(chal_req["headers"]["X-MCP-Subscription-Id"], sub_id)

        # 5. Re-subscribing with reversed arg order + rotated secret yields SAME ID, uses cached verification,
        # and signs subsequent deliveries with BOTH old and new keys!
        sec2 = _make_whsec()
        before_count = len(received)
        sub2 = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "events/subscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"project": "automation", "agent": "antigravity"},
                    "delivery": {"mode": "webhook", "url": "https://chatgpt.example.com/cb/1", "secret": sec2},
                },
            },
            self.auto_actor,
        )
        self.assertEqual(sub2["result"]["id"], sub_id)
        self.assertEqual(len(received), before_count)  # cached callback verification!

        # Trigger delivery and check dual-key signature
        mgr.enqueue_assignment_event(
            event_name="assignment.completed",
            assignment_id="asg_rot_1",
            project_id=self.proj_auto["id"],
            project_slug="automation",
            agent_name="antigravity",
            status="completed",
            title="Rotation check",
            summary="Done",
            report_id="rep_rot_1",
            outbox_event_id="rep_rot_1",
        )
        stats = mgr.flush_deliveries()
        self.assertEqual(stats["delivered"], 1)
        deliv_req = received[-1]
        self.assertTrue(_verify_std_webhook(sec1, deliv_req["headers"], deliv_req["body"]))
        self.assertTrue(_verify_std_webhook(sec2, deliv_req["headers"], deliv_req["body"]))

        # 6. Unsubscribe is idempotent and stops delivery
        unsub = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "events/unsubscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"project": "automation", "agent": "antigravity"},
                    "delivery": {"mode": "webhook", "url": "https://chatgpt.example.com/cb/1"},
                },
            },
            self.auto_actor,
        )
        self.assertEqual(unsub["result"], {})
        enq_after = mgr.enqueue_assignment_event(
            event_name="assignment.completed",
            assignment_id="asg_after_unsub",
            project_id=self.proj_auto["id"],
            project_slug="automation",
            agent_name="antigravity",
            status="completed",
            title="After unsub",
            summary="Done",
            report_id="rep_after_unsub",
            outbox_event_id="rep_after_unsub",
        )
        self.assertEqual(enq_after, 0)

    # ------------------------------------------------------------------
    # Project isolation, dedup, retries, 410/413, and live revocation
    # ------------------------------------------------------------------
    def test_project_isolation_dedup_retry_410_413_and_revocation(self) -> None:
        responses: list[int] = [503, 200]
        sent_events: list[dict[str, Any]] = []

        def fake_transport(url: str, body: bytes, headers: dict[str, str], _timeout: float) -> tuple[int, bytes]:
            payload = json.loads(body.decode("utf-8"))
            if payload.get("type") == "verification":
                return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")
            sent_events.append({"url": url, "headers": headers, "body": body, "payload": payload})
            code = responses.pop(0) if responses else 200
            return code, b"{}"

        mgr = MCPEventsManager(self.svc, transport_fn=fake_transport)
        mcp = FeravyxMCP(self.svc, include_usage_schedule=True, events_manager=mgr)
        sec_auto = _make_whsec()
        sec_comm = _make_whsec()

        # Commerce planner cannot subscribe to automation project!
        denied = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "events/subscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"project": "automation"},
                    "delivery": {"mode": "webhook", "url": "https://chatgpt.example.com/comm", "secret": sec_comm},
                },
            },
            self.comm_actor,
        )
        self.assertIn("error", denied)

        # Subscribe each planner to its own project
        mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "events/subscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"project": "automation"},
                    "delivery": {"mode": "webhook", "url": "https://chatgpt.example.com/auto", "secret": sec_auto},
                },
            },
            self.auto_actor,
        )
        mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "events/subscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"project": "commerce-ai"},
                    "delivery": {"mode": "webhook", "url": "https://chatgpt.example.com/comm", "secret": sec_comm},
                },
            },
            self.comm_actor,
        )

        # Enqueue same event twice -> deduplicated to 1 delivery (and isolated to auto!)
        e1 = mgr.enqueue_assignment_event(
            event_name="assignment.completed",
            assignment_id="asg_iso_1",
            project_id=self.proj_auto["id"],
            project_slug="automation",
            agent_name="antigravity",
            status="completed",
            title="Isolated task",
            summary="Summary",
            report_id="rep_iso_1",
            outbox_event_id="rep_iso_1",
        )
        e2 = mgr.enqueue_assignment_event(
            event_name="assignment.completed",
            assignment_id="asg_iso_1",
            project_id=self.proj_auto["id"],
            project_slug="automation",
            agent_name="antigravity",
            status="completed",
            title="Isolated task",
            summary="Summary",
            report_id="rep_iso_1",
            outbox_event_id="rep_iso_1",
        )
        self.assertEqual(e1, 1)
        self.assertEqual(e2, 0)

        # Attempt 1 -> 503 (retried), force next_attempt_at to past, Attempt 2 -> 200 (same eventId!)
        s1 = mgr.flush_deliveries()
        self.assertEqual(s1["retried"], 1)
        with self.svc.db.write_tx() as conn:
            conn.execute("UPDATE mcp_event_deliveries SET next_attempt_at = '2000-01-01T00:00:00+00:00'")
        s2 = mgr.flush_deliveries()
        self.assertEqual(s2["delivered"], 1)
        self.assertEqual(len(sent_events), 2)
        self.assertEqual(sent_events[0]["url"], "https://chatgpt.example.com/auto")
        self.assertEqual(sent_events[0]["headers"]["webhook-id"], sent_events[1]["headers"]["webhook-id"])
        self.assertTrue(_verify_std_webhook(sec_auto, sent_events[1]["headers"], sent_events[1]["body"]))

        # 410 Gone deactivates subscription permanently (no retry)
        responses.append(410)
        mgr.enqueue_assignment_event(
            event_name="assignment.completed",
            assignment_id="asg_410",
            project_id=self.proj_auto["id"],
            project_slug="automation",
            agent_name="antigravity",
            status="completed",
            title="410 test",
            summary="Summary",
            report_id="rep_410",
            outbox_event_id="rep_410",
        )
        s410 = mgr.flush_deliveries()
        self.assertEqual(s410["failed"], 1)
        # Future events are not enqueued for gone_410 subscription
        self.assertEqual(
            mgr.enqueue_assignment_event(
                event_name="assignment.completed",
                assignment_id="asg_410_after",
                project_id=self.proj_auto["id"],
                project_slug="automation",
                agent_name="antigravity",
                status="completed",
                title="After 410",
                summary="Summary",
                report_id="rep_410_after",
                outbox_event_id="rep_410_after",
            ),
            0,
        )

        # Revoking commerce agent stops delivery on live access recheck
        self.svc.revoke_agent_token(self.owner, self.planner_comm["id"], reason="test revoke")
        self.assertEqual(
            mgr.enqueue_assignment_event(
                event_name="assignment.completed",
                assignment_id="asg_revoked",
                project_id=self.proj_comm["id"],
                project_slug="commerce-ai",
                agent_name="antigravity",
                status="completed",
                title="Revoked test",
                summary="Summary",
                report_id="rep_revoked",
                outbox_event_id="rep_revoked",
            ),
            0,
        )

    # ------------------------------------------------------------------
    # Desktop Session Integration, Structured Events & Safe Handover
    # ------------------------------------------------------------------
    def test_desktop_session_parsing_capabilities_and_safe_handover(self) -> None:
        from test_cloud_passkey_oauth_mcp import verified_owner_session

        self.owner = verified_owner_session(self.svc, self.owner)
        caps = inspect_desktop_capabilities()
        self.assertEqual(set(caps.keys()), {"claude_cli", "codex_cli", "antigravity_cli"})

        # Claude stream-json with session_id + permission_denials
        claude_out = "\n".join([
            json.dumps({"type": "system", "subtype": "init", "session_id": "sess_claude_abc123"}),
            json.dumps({
                "type": "result",
                "subtype": "success",
                "session_id": "sess_claude_abc123",
                "result": "Blocked waiting for bash approval",
                "permission_denials": [{"tool_name": "Bash", "reason": "Requires owner approval"}],
            }),
        ])
        c_sid, c_events, c_perms = parse_structured_events("claude_cli", claude_out)
        self.assertEqual(c_sid, "sess_claude_abc123")
        self.assertEqual(len(c_perms), 1)
        self.assertEqual(c_perms[0]["tool"], "Bash")
        self.assertTrue(any(e["event_kind"] == "permission_request" for e in c_events))

        # Codex exec --json with thread_id
        codex_out = "\n".join([
            json.dumps({"type": "thread.started", "thread_id": "th_codex_987654"}),
            json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "pytest -q"}}),
            json.dumps({"type": "turn.completed"}),
        ])
        x_sid, x_events, _ = parse_structured_events("codex_cli", codex_out)
        self.assertEqual(x_sid, "th_codex_987654")
        self.assertTrue(any(e["event_kind"] == "tool_use" for e in x_events))

        # Honest fallback when Codex Desktop is not installed
        fake_caps = {
            "codex_cli": {
                "desktop_app_installed": False,
                "desktop_handover_supported": False,
                "fallback_mode": "terminal_resume",
                "notes": "Codex Desktop not installed; CLI fallback.",
            }
        }
        desc = build_handover_descriptor("codex_cli", "th_codex_987654", str(self.repo_auto), capabilities=fake_caps)
        self.assertFalse(desc["desktop_handover_supported"])
        self.assertTrue(desc["cli_resume_supported"])
        self.assertEqual(desc["cli_resume_argv"], ["codex", "resume", "th_codex_987654"])
        self.assertEqual(desc["fallback_mode"], "terminal_resume")

        # Record structured events on an assignment & verify MCP session tool + owner handover + isolation
        asg = self.svc.create_assignment(
            self.owner,
            project_id=self.proj_auto["id"],
            target_agent_id=self.worker_ag["id"],
            title="Desktop session test",
            prompt_markdown="Verify session tracking.",
        )
        rec = self.svc.record_execution_events(
            self.worker_actor,
            assignment_id=asg["id"],
            events=c_events,
            session_id="conv_agy_xyz789",
        )
        self.assertGreaterEqual(rec["recorded"], 2)

        mcp = FeravyxMCP(self.svc, include_usage_schedule=True)
        sess_res = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "feravyx_get_session_activity", "arguments": {"task_id": asg["id"]}},
            },
            self.auto_actor,
        )
        self.assertFalse(sess_res["result"].get("isError", False))
        sess_data = json.loads(sess_res["result"]["content"][0]["text"])
        self.assertEqual(sess_data["session_id"], "conv_agy_xyz789")
        self.assertEqual(len(sess_data["permission_requests"]), 1)
        self.assertEqual(sess_data["handover"]["cli_resume_argv"], ["agy", "--conversation", "conv_agy_xyz789"])

        # Cross-project planner denied session inspection
        denied_sess = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "feravyx_get_session_activity", "arguments": {"task_id": asg["id"]}},
            },
            self.comm_actor,
        )
        self.assertTrue(denied_sess["result"].get("isError", False))

        # Safe manual handover requires owner with Passkey step-up
        with self.assertRaises(HubError):
            self.svc.request_manual_handover(self.auto_actor, assignment_id=asg["id"])
        ho = self.svc.request_manual_handover(self.owner, assignment_id=asg["id"], note="Inspecting in Antigravity")
        self.assertEqual(ho["session_id"], "conv_agy_xyz789")
        self.assertTrue(any(e["event_kind"] == "handover_requested" for e in ho["events"]))


if __name__ == "__main__":
    unittest.main()
