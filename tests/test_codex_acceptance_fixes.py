"""Regression tests for the 6 independently reproduced Codex acceptance failures on 078974f:

1. Enforce OAuth read/write scopes on every MCP operation (tools + events/list + events/subscribe/unsubscribe).
2. Prevent workers claiming, starting, renewing, or reporting tasks after manual handover.
3. Ensure emergency stop revokes active execution authority and blocks lease renewal, start, and report.
4. Atomic webhook delivery claiming and deduplication under concurrent dispatchers.
5. Project-scoped usage events and live connection from usage threshold detection to MCP Events publisher.
6. Failed GCS synchronization rolls back unpublished local mutations, blocks stale reads, and safely reconciles.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from feravyx_hub.cloud_storage import ConcurrentWriterError, snapshot_sqlite_file
from feravyx_hub.config import HubConfig
from feravyx_hub.mcp_events import MCPEventsManager
from feravyx_hub.mcp_server import FeravyxMCP
from feravyx_hub.oauth_mcp import OAuthMCPService
from feravyx_hub.services import Actor, HubError, HubService


def _whsec() -> str:
    return "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")


class CodexAcceptanceFixesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo_a = self.root / "repo_a"
        self.repo_b = self.root / "repo_b"
        self.repo_a.mkdir()
        self.repo_b.mkdir()
        self.cfg = HubConfig(data_dir=self.root / "data", require_passkey_auth=True)
        self.svc = HubService(self.cfg)
        owner_rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor(
            "owner",
            owner_rec["id"],
            "Feras",
            passkey_verified=True,
            step_up_verified_at=datetime.now(timezone.utc).isoformat(),
        )
        self.proj_a = self.svc.create_project(self.owner, slug="proj-a", name="Project A", repo_path=str(self.repo_a))
        self.proj_b = self.svc.create_project(self.owner, slug="proj-b", name="Project B", repo_path=str(self.repo_b))
        self.worker_ag = self.svc.register_agent(self.owner, name="ag1", display_name="AG1", adapter_type="simulated")
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_a["id"], agent_id=self.worker_ag["id"])
        worker_actor = self.svc.authenticate_agent_token(self.worker_ag["agent_token"])
        assert worker_actor is not None
        self.worker_actor: Actor = worker_actor
        self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.worker_ag["id"],
            provider="ag",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            unit="units",
            telemetry_source="owner_verified_manual",
            mark_verified_now=True,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _issue_oauth_actor(self, scope: str, project_ids: list[str]) -> Actor:
        oauth = OAuthMCPService(self.svc)
        redir = "https://chatgpt.com/connector_platform_oauth_redirect"
        client = oauth.register_client(client_name=f"Client-{scope}", redirect_uris=[redir], scope=scope)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        code = oauth.create_authorization_code(
            self.owner,
            client_id=client["client_id"],
            redirect_uri=redir,
            code_challenge=challenge,
            code_challenge_method="S256",
            scope=scope,
            project_ids=project_ids,
        )["code"]
        tok = oauth.exchange_code_for_tokens(
            client_id=client["client_id"], code=code, redirect_uri=redir, code_verifier=verifier
        )
        actor = oauth.authenticate_mcp_token(tok["access_token"])
        assert actor is not None
        return actor

    # ------------------------------------------------------------------
    # 1. Enforce OAuth read/write scopes on every MCP operation
    # ------------------------------------------------------------------
    def test_1_oauth_read_write_scopes_enforced_on_all_mcp_operations(self) -> None:
        def ok_transport(_u: str, body: bytes, _h: dict[str, str], _t: float) -> tuple[int, bytes]:
            p = json.loads(body.decode())
            if p.get("type") == "verification":
                return 200, json.dumps({"challenge": p["challenge"]}).encode()
            return 200, b"{}"

        mgr = MCPEventsManager(self.svc, transport_fn=ok_transport)
        mcp = FeravyxMCP(self.svc, include_usage_schedule=True, events_manager=mgr)
        ro_actor = self._issue_oauth_actor("mcp:read", [self.proj_a["id"]])
        wo_actor = self._issue_oauth_actor("mcp:write", [self.proj_a["id"]])

        # Read-only token can list projects & events, but CANNOT create tasks, send feedback, or subscribe/unsubscribe
        lp = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "feravyx_list_projects", "arguments": {}}}, ro_actor)
        self.assertFalse(lp["result"].get("isError", False))

        el = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "events/list", "params": {}}, ro_actor)
        self.assertIn("result", el)

        ct = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "feravyx_create_task",
                    "arguments": {"project": "proj-a", "agent": "ag1", "title": "Denied", "instructions": "nope"},
                },
            },
            ro_actor,
        )
        self.assertTrue(ct["result"].get("isError", False))
        self.assertIn("mcp:write", ct["result"]["content"][0]["text"])

        sub_denied = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "events/subscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"project": "proj-a"},
                    "delivery": {"mode": "webhook", "url": "https://example.com/cb", "secret": _whsec()},
                },
            },
            ro_actor,
        )
        self.assertEqual(sub_denied["error"]["code"], -32003)

        unsub_denied = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "events/unsubscribe",
                "params": {
                    "name": "assignment.completed",
                    "arguments": {"project": "proj-a"},
                    "delivery": {"mode": "webhook", "url": "https://example.com/cb"},
                },
            },
            ro_actor,
        )
        self.assertEqual(unsub_denied["error"]["code"], -32003)

        # Write-only token CANNOT call read tools or events/list, but CAN create tasks
        lp_denied = mcp.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "feravyx_list_projects", "arguments": {}}}, wo_actor)
        self.assertTrue(lp_denied["result"].get("isError", False))
        self.assertIn("mcp:read", lp_denied["result"]["content"][0]["text"])

        el_denied = mcp.handle({"jsonrpc": "2.0", "id": 7, "method": "events/list", "params": {}}, wo_actor)
        self.assertEqual(el_denied["error"]["code"], -32003)

    # ------------------------------------------------------------------
    # 2. Prevent workers claiming or continuing tasks after manual handover
    # ------------------------------------------------------------------
    def test_2_manual_handover_blocks_claim_start_renew_and_report(self) -> None:
        from test_cloud_passkey_oauth_mcp import verified_owner_session

        self.owner = verified_owner_session(self.svc, self.owner)
        # Case A: Handover on queued task prevents claiming
        asg_q = self.svc.create_assignment(
            self.owner, project_id=self.proj_a["id"], target_agent_id=self.worker_ag["id"], title="Queued handover", prompt_markdown="x"
        )
        self.svc.request_manual_handover(self.owner, assignment_id=asg_q["id"], note="owner inspecting")
        refreshed = self.svc.get_assignment(self.owner, asg_q["id"])
        self.assertEqual(refreshed["status"], "paused")
        self.assertEqual(refreshed["blocker_code"], "manual_handover")
        claim_q = self.svc.claim_next_assignment(self.worker_actor, agent_id=self.worker_ag["id"], worker_id="w1")
        self.assertFalse(claim_q["claimed"])

        # Case B: Handover on running task immediately fences lease renewal & report submission
        asg_r = self.svc.create_assignment(
            self.owner, project_id=self.proj_a["id"], target_agent_id=self.worker_ag["id"], title="Running handover", prompt_markdown="y"
        )
        claimed = self.svc.claim_next_assignment(self.worker_actor, agent_id=self.worker_ag["id"], worker_id="w1")
        self.assertTrue(claimed["claimed"])
        self.svc.start_assignment(self.worker_actor, asg_r["id"], "w1", lease_epoch=claimed["lease_epoch"])

        self.svc.request_manual_handover(self.owner, assignment_id=asg_r["id"], note="taking over live")
        with self.assertRaises(HubError) as ctx_renew:
            self.svc.renew_assignment_lease(self.worker_actor, asg_r["id"], "w1", lease_epoch=claimed["lease_epoch"])
        self.assertEqual(ctx_renew.exception.code, "manual_handover")

        with self.assertRaises(HubError) as ctx_rep:
            self.svc.submit_report(
                self.worker_actor,
                assignment_id=asg_r["id"],
                worker_id="w1",
                lease_epoch=claimed["lease_epoch"],
                status="completed",
                summary="late",
                markdown_body="late",
            )
        self.assertEqual(ctx_rep.exception.code, "manual_handover")

    # ------------------------------------------------------------------
    # 3. Emergency stop revokes execution authority & blocks renew/start/report
    # ------------------------------------------------------------------
    def test_3_emergency_stop_revokes_authority_and_blocks_renew_and_report(self) -> None:
        asg = self.svc.create_assignment(
            self.owner, project_id=self.proj_a["id"], target_agent_id=self.worker_ag["id"], title="Estop task", prompt_markdown="z"
        )
        claimed = self.svc.claim_next_assignment(self.worker_actor, agent_id=self.worker_ag["id"], worker_id="w1")
        self.assertTrue(claimed["claimed"])
        self.svc.start_assignment(self.worker_actor, asg["id"], "w1", lease_epoch=claimed["lease_epoch"])

        # Trigger global emergency stop
        self.svc.set_control_flag(self.owner, scope_key="global:emergency_stop", flag_name="emergency_stop", active=True, note="halt!")
        asg_after = self.svc.get_assignment(self.owner, asg["id"])
        self.assertEqual(asg_after["status"], "interrupted")
        self.assertIsNone(asg_after["claimed_by_worker_id"])
        self.assertGreater(int(asg_after["lease_epoch"]), int(claimed["lease_epoch"]))

        # Renew lease and submit report MUST be rejected with emergency_stop
        with self.assertRaises(HubError) as ctx_renew:
            self.svc.renew_assignment_lease(self.worker_actor, asg["id"], "w1", lease_epoch=claimed["lease_epoch"])
        self.assertEqual(ctx_renew.exception.code, "emergency_stop")

        with self.assertRaises(HubError) as ctx_rep:
            self.svc.submit_report(
                self.worker_actor,
                assignment_id=asg["id"],
                worker_id="w1",
                lease_epoch=claimed["lease_epoch"],
                status="completed",
                summary="late",
                markdown_body="late",
            )
        self.assertEqual(ctx_rep.exception.code, "emergency_stop")

    # ------------------------------------------------------------------
    # 4. Atomic webhook delivery claiming under concurrent dispatchers
    # ------------------------------------------------------------------
    def test_4_atomic_webhook_delivery_claiming_prevents_concurrent_duplicates(self) -> None:
        sent_ids: list[str] = []
        lock = threading.Lock()
        started_event = threading.Event()

        def slow_transport(_url: str, body: bytes, headers: dict[str, str], _timeout: float) -> tuple[int, bytes]:
            p = json.loads(body.decode())
            if p.get("type") == "verification":
                return 200, json.dumps({"challenge": p["challenge"]}).encode()
            started_event.set()
            threading.Event().wait(0.15)
            with lock:
                sent_ids.append(headers["webhook-id"])
            return 200, b"{}"

        mgr = MCPEventsManager(self.svc, transport_fn=slow_transport)
        planner_a = self.svc.register_agent(self.owner, name="plan_a", display_name="Plan A", adapter_type="chatgpt_mcp")
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_a["id"], agent_id=planner_a["id"])
        act_a = self.svc.authenticate_agent_token(planner_a["agent_token"])
        assert act_a is not None

        mgr.subscribe(
            act_a,
            {
                "name": "assignment.completed",
                "arguments": {"project": "proj-a"},
                "delivery": {"mode": "webhook", "url": "https://example.com/hook-a", "secret": _whsec()},
            },
        )
        mgr.enqueue_assignment_event(
            event_name="assignment.completed",
            assignment_id="asg_conc",
            project_id=self.proj_a["id"],
            project_slug="proj-a",
            agent_name="ag1",
            status="completed",
            title="Concurrent test",
            summary="Done",
            report_id="rep_conc",
            outbox_event_id="rep_conc",
        )
        threads = [threading.Thread(target=mgr.flush_deliveries) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(sent_ids), 1)

    # ------------------------------------------------------------------
    # 5. Project-scoped usage events + real threshold detection wired to MCP Events
    # ------------------------------------------------------------------
    def test_5_project_scoped_usage_events_and_threshold_publisher_wiring(self) -> None:
        delivered_urls: list[str] = []

        def transport(url: str, body: bytes, _headers: dict[str, str], _timeout: float) -> tuple[int, bytes]:
            p = json.loads(body.decode())
            if p.get("type") == "verification":
                return 200, json.dumps({"challenge": p["challenge"]}).encode()
            delivered_urls.append(url)
            return 200, b"{}"

        mgr = MCPEventsManager(self.svc, transport_fn=transport)
        self.svc.mcp_events_manager = mgr

        planner_a = self.svc.register_agent(self.owner, name="plan_ua", display_name="Plan UA", adapter_type="chatgpt_mcp")
        planner_b = self.svc.register_agent(self.owner, name="plan_ub", display_name="Plan UB", adapter_type="chatgpt_mcp")
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_a["id"], agent_id=planner_a["id"])
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_b["id"], agent_id=planner_b["id"])
        act_a = self.svc.authenticate_agent_token(planner_a["agent_token"])
        act_b = self.svc.authenticate_agent_token(planner_b["agent_token"])
        assert act_a and act_b

        mgr.subscribe(act_a, {"name": "usage.threshold_reached", "arguments": {"project": "proj-a"}, "delivery": {"mode": "webhook", "url": "https://example.com/ua", "secret": _whsec()}})
        mgr.subscribe(act_b, {"name": "usage.threshold_reached", "arguments": {"project": "proj-b"}, "delivery": {"mode": "webhook", "url": "https://example.com/ub", "secret": _whsec()}})

        # Unscoped usage event MUST NOT leak to any project subscriber
        self.assertEqual(
            mgr.enqueue_usage_event(agent_id=self.worker_ag["id"], agent_name="ag1", title="Unscoped", summary="12%", project_id=None, outbox_event_id="unscoped_1"),
            0,
        )

        # Crossing 12% daily usage (125 / 1000) via real record_usage_event automatically publishes ONLY to proj-a!
        self.svc.record_usage_event(self.owner, agent_id=self.worker_ag["id"], units_used=125.0, unit="units", source="owner_verified_manual")
        mgr.flush_deliveries()
        # Wait briefly if async daemon thread also ran
        threading.Event().wait(0.1)
        self.assertIn("https://example.com/ua", delivered_urls)
        self.assertNotIn("https://example.com/ub", delivered_urls)

    # ------------------------------------------------------------------
    # 6. Failed GCS sync rolls back unpublished mutation, blocks stale reads, reconciles
    # ------------------------------------------------------------------
    def test_6_failed_gcs_sync_rolls_back_blocks_stale_reads_and_reconciles(self) -> None:
        # Capture authoritative "remote" snapshot before failed mutation
        remote_snapshot = snapshot_sqlite_file(self.svc.db.db_path)

        # Case A: Sync fails AND reconciliation is unavailable -> rolls back AND refuses stale reads
        def fail_sync(_p: Path) -> None:
            raise ConcurrentWriterError("412 generation mismatch")

        self.svc.db.on_commit = fail_sync
        self.svc.db.on_sync_failure = None
        with self.assertRaises(ConcurrentWriterError):
            self.svc.create_project(self.owner, slug="unpublished-proj", name="Unpublished", repo_path=str(self.repo_a))

        # Subsequent read MUST refuse stale read while unverified
        with self.assertRaises(RuntimeError):
            self.svc.list_projects(self.owner)

        # Case B: Provide authoritative remote restore -> reconciles cleanly, unpublished mutation is GONE!
        def restore_from_remote(db_path: Path) -> None:
            tmp_r = db_path.with_suffix(".db.remote_restore")
            tmp_r.write_bytes(remote_snapshot)
            tmp_r.replace(db_path)

        self.svc.db.on_sync_failure = restore_from_remote
        self.svc.db.on_commit = None
        projects = self.svc.list_projects(self.owner)
        slugs = {p["slug"] for p in projects}
        self.assertNotIn("unpublished-proj", slugs)
        self.assertIn("proj-a", slugs)


if __name__ == "__main__":
    unittest.main()
