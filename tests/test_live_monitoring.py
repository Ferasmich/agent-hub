"""Deterministic tests for live monitoring, safe task controls, usage-release reconciliation and project scoping."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from feravyx_hub.config import HubConfig
from feravyx_hub.server import create_http_server
from feravyx_hub.services import API_LEVEL, PLANNER_ALLOWED_ACTIONS, Actor, HubError, HubService
from feravyx_hub.supervisor import HubSupervisor


class LiveMonitoringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = HubConfig(data_dir=Path(self.tmp.name))
        self.svc = HubService(self.cfg)
        rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", rec["id"], "Feras")
        self.proj = self.svc.create_project(self.owner, slug="automation", name="Automation", repo_path=self.tmp.name)
        self.ag = self.svc.register_agent(self.owner, name="worker", display_name="Worker", adapter_type="simulated")
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj["id"], agent_id=self.ag["id"])
        self.worker = Actor("agent", self.ag["id"], "Worker")
        # Simulated local worker: explicitly unmetered (metered behaviour is tested via _metered()).
        self.svc.configure_usage_policy(self.owner, agent_id=self.ag["id"], provider="local", metering_mode="local_unmetered")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _task(self, title: str = "Task", project_id: str | None = None, actor: Actor | None = None) -> dict:
        return self.svc.create_assignment(
            actor or self.owner, project_id=project_id or self.proj["id"], target_agent_id=self.ag["id"],
            title=title, prompt_markdown="Do work",
        )

    def _metered(self, source: str = "agy_cli_json") -> None:
        self.svc.configure_usage_policy(
            self.owner, agent_id=self.ag["id"], provider="google", metering_mode="metered",
            weekly_quota_limit=500000.0, daily_allocation_pct=12.0, telemetry_source=source, mark_verified_now=True,
        )

    def _finish(self, assignment_id: str, epoch: int) -> None:
        self.svc.start_assignment(self.worker, assignment_id, "w1", lease_epoch=epoch)
        self.svc.submit_report(self.worker, assignment_id=assignment_id, worker_id="w1", lease_epoch=epoch, summary="done", markdown_body="ok")

    def _status(self, aid: str) -> str:
        return self.svc.get_assignment(self.owner, aid)["status"]

    # --- Safe task controls: no duplicate execution, no approval bypass, no silent re-run --------------
    def test_controls_refuse_running_terminal_and_approval_states(self) -> None:
        running = self._task("running")
        claim = self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")
        self.assertTrue(claim["claimed"])
        for action in ("run_now", "requeue", "resume", "pause", "schedule"):
            with self.assertRaises(HubError) as ctx:
                self.svc.control_assignment(self.owner, running["id"], action=action, not_before="2030-01-01T00:00:00+00:00")
            self.assertEqual(ctx.exception.status_code, 409, action)
        self.assertEqual(self._status(running["id"]), "claimed")

        self._finish(running["id"], claim["lease_epoch"])
        with self.assertRaises(HubError):
            self.svc.control_assignment(self.owner, running["id"], action="run_now")
        self.assertEqual(self._status(running["id"]), "completed")

        pend = self._task("needs approval")
        with self.svc.db.write_tx() as conn:
            conn.execute("UPDATE assignments SET status = 'pending_approval' WHERE id = ?", (pend["id"],))
        for action in ("run_now", "requeue", "resume"):
            with self.assertRaises(HubError):
                self.svc.control_assignment(self.owner, pend["id"], action=action)
        self.assertEqual(self._status(pend["id"]), "pending_approval")

    def test_pause_resume_schedule_validation(self) -> None:
        t = self._task()
        self.assertEqual(self.svc.control_assignment(self.owner, t["id"], action="pause")["status"], "paused")
        with self.assertRaises(HubError):
            self.svc.control_assignment(self.owner, t["id"], action="pause")
        self.assertEqual(self.svc.control_assignment(self.owner, t["id"], action="resume")["status"], "queued")
        for bad in ("tomorrow", "2030-01-01T10:00:00"):
            with self.assertRaises(HubError):
                self.svc.control_assignment(self.owner, t["id"], action="schedule", not_before=bad)
        res = self.svc.control_assignment(self.owner, t["id"], action="schedule", not_before="2030-01-01T10:00:00Z")
        self.assertEqual((res["status"], res["not_before"]), ("scheduled", "2030-01-01T10:00:00+00:00"))

    # --- Reconciliation: global pause release and usage release ------------------------------------
    def test_global_pause_is_released_but_owner_pause_is_kept(self) -> None:
        a, b = self._task("a"), self._task("b")
        self.svc.control_assignment(self.owner, b["id"], action="pause")
        self.svc.set_control_flag(self.owner, scope_key="global:paused", flag_name="paused", active=True)
        sup = HubSupervisor(self.cfg)
        sup.reconcile_once()
        self.assertEqual(self._status(a["id"]), "paused")
        self.svc.set_control_flag(self.owner, scope_key="global:paused", flag_name="paused", active=False)
        sup.reconcile_once()
        self.assertEqual(self._status(a["id"]), "queued")
        self.assertEqual(self._status(b["id"]), "paused")

    def test_owner_can_pin_a_globally_paused_task(self) -> None:
        """Lift the global pause for one approved test without releasing unrelated paused work."""
        a, keep = self._task("a"), self._task("keep")
        self.svc.set_control_flag(self.owner, scope_key="global:paused", flag_name="paused", active=True)
        sup = HubSupervisor(self.cfg)
        sup.reconcile_once()
        self.assertEqual(self._status(keep["id"]), "paused")
        self.assertEqual(self.svc.control_assignment(self.owner, keep["id"], action="pause")["status"], "paused")
        with self.assertRaises(HubError):  # already owner-held
            self.svc.control_assignment(self.owner, keep["id"], action="pause")
        self.svc.set_control_flag(self.owner, scope_key="global:paused", flag_name="paused", active=False)
        sup.reconcile_once()
        self.assertEqual(self._status(a["id"]), "queued")
        self.assertEqual(self._status(keep["id"]), "paused")

    def test_handback_preserves_pending_approval_and_rejection(self) -> None:
        from test_cloud_passkey_oauth_mcp import verified_owner_session

        self.owner = verified_owner_session(self.svc, self.owner)
        task = self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag["id"],
            title="Approval required", prompt_markdown="Review", requires_owner_approval=True,
        )
        aid = task["id"]
        self.assertEqual(task["status"], "pending_approval")
        self.svc.request_manual_handover(self.owner, assignment_id=aid)
        restored = self.svc.control_assignment(self.owner, aid, action="handback")
        self.assertEqual((restored["status"], restored["approval_status"]), ("pending_approval", "pending"))
        self.assertTrue(restored["requires_owner_approval"])
        self.assertFalse(self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")["claimed"])
        self.svc.approve_assignment(self.owner, aid, approved=False)
        self.svc.request_manual_handover(self.owner, assignment_id=aid)
        self.assertEqual(self._status(aid), "rejected")
        with self.assertRaises(HubError):
            self.svc.control_assignment(self.owner, aid, action="handback")
        self.assertFalse(self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")["claimed"])

    def test_claim_and_start_independently_check_approval_on_legacy_rows(self) -> None:
        task = self._task("Legacy approval state")
        aid = task["id"]

        def set_approval(decision: str) -> None:
            with self.svc.db.write_tx() as conn:
                conn.execute(
                    "UPDATE assignments SET requires_owner_approval = 1, approval_status = ? WHERE id = ?",
                    (decision, aid),
                )

        for decision in ("pending", "rejected", "not_required"):
            set_approval(decision)
            self.assertFalse(self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")["claimed"])
        set_approval("approved")
        claim = self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")
        self.assertTrue(claim["claimed"])
        epoch = claim["assignment"]["lease_epoch"]
        for decision in ("pending", "rejected", "not_required"):
            set_approval(decision)
            with self.assertRaises(HubError) as denied:
                self.svc.start_assignment(self.worker, aid, "w1", lease_epoch=epoch)
            self.assertEqual(denied.exception.code, "approval_required")
            self.assertEqual(self._status(aid), "claimed")
        set_approval("approved")
        self._finish(aid, epoch)
        self.assertEqual(self._status(aid), "completed")

    def test_local_handover_and_handback_require_active_fresh_passkey(self) -> None:
        from dataclasses import replace
        from datetime import datetime, timedelta, timezone
        from test_cloud_passkey_oauth_mcp import verified_owner_session

        aid = self._task("Local passkey gate")["id"]
        password_owner = self.owner

        def denied(actor: Actor, expected: str) -> None:
            with self.assertRaises(HubError) as handover:
                self.svc.request_manual_handover(actor, assignment_id=aid)
            with self.assertRaises(HubError) as handback:
                self.svc.control_assignment(actor, aid, action="handback")
            self.assertEqual((handover.exception.code, handback.exception.code), (expected, expected))

        denied(password_owner, "passkey_required")
        self.assertEqual(self._status(aid), "queued")
        self.owner = verified_owner_session(self.svc, password_owner)
        self.svc.request_manual_handover(self.owner, assignment_id=aid)
        denied(password_owner, "passkey_required")
        denied(replace(self.owner, session_token_hash=""), "passkey_required")
        old = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
        denied(replace(self.owner, step_up_verified_at=old), "session_expired")
        with self.svc.db.write_tx() as conn:
            conn.execute("UPDATE webauthn_credentials SET revoked_at = ?", (old,))
        denied(self.owner, "passkey_required")
        self.assertEqual(self._status(aid), "paused")

    def test_manual_handover_survives_supervisor_usage_restore_and_needs_explicit_handback(self) -> None:
        """Codex re-verification of 9e920c3: the supervisor released a manual_handover hold once usage was valid."""
        from unittest.mock import patch
        from test_cloud_passkey_oauth_mcp import verified_owner_session

        self.owner = verified_owner_session(self.svc, self.owner)
        self._metered()
        t = self._task("hand over")
        self.svc.record_usage_decision(self.owner, agent_id=self.ag["id"], decision_type="safe_stop", note="hold")
        sup = HubSupervisor(self.cfg)
        with patch.object(sup, "_refresh_ccusage_if_available", return_value=False):
            sup.reconcile_once()
            self.assertEqual(self._status(t["id"]), "waiting_for_usage")
            self.svc.request_manual_handover(self.owner, assignment_id=t["id"], note="owner works in the desktop app")
            with self.svc.db.write_tx() as conn:
                conn.execute("UPDATE usage_decisions SET active = 0 WHERE agent_id = ?", (self.ag["id"],))
            self._metered()  # usage valid again
            self.svc.set_control_flag(self.owner, scope_key="global:paused", flag_name="paused", active=True)
            sup.reconcile_once()
            self.svc.set_control_flag(self.owner, scope_key="global:paused", flag_name="paused", active=False)
            for _ in range(3):  # supervisor ticks with valid usage and no global pause
                sup.reconcile_once()
                held = self.svc.get_assignment(self.owner, t["id"])
                self.assertEqual((held["status"], held["blocker_code"]), ("paused", "manual_handover"))
                claim = self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")  # worker poll
                self.assertFalse(claim["claimed"])
        for action, extra in (("resume", {}), ("run_now", {}), ("requeue", {}), ("pause", {}),
                              ("schedule", {"not_before": "2030-01-01T00:00:00Z"})):
            with self.assertRaises(HubError) as ctx:
                self.svc.control_assignment(self.owner, t["id"], action=action, **extra)
            self.assertEqual(ctx.exception.code, "manual_handover", action)
        with self.assertRaises(HubError):  # only the owner may hand back
            self.svc.control_assignment(self.worker, t["id"], action="handback")
        self.assertEqual(self._status(t["id"]), "paused")

        self.assertEqual(self.svc.control_assignment(self.owner, t["id"], action="handback")["status"], "queued")
        with self.assertRaises(HubError):  # handback applies only to a handover
            self.svc.control_assignment(self.owner, t["id"], action="handback")
        results = [self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id=f"w{i}") for i in range(2)]
        self.assertEqual([r["claimed"] for r in results], [True, False])
        with self.svc.db.read() as conn:
            actions = [r[0] for r in conn.execute(
                "SELECT action FROM audit_logs WHERE entity_id = ? ORDER BY rowid", (t["id"],))]
        self.assertIn("assignment.manual_handover", actions)
        self.assertIn("assignment.handback", actions)

    def test_waiting_for_usage_released_by_claim_without_supervisor_and_runs_once(self) -> None:
        self._metered()
        t = self._task("parked")
        self.svc.record_usage_decision(self.owner, agent_id=self.ag["id"], decision_type="safe_stop", note="owner stop")
        HubSupervisor(self.cfg).reconcile_once()
        self.assertEqual(self._status(t["id"]), "waiting_for_usage")
        blocked = self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")
        self.assertEqual((blocked["claimed"], blocked["reason"]), (False, "owner_safe_stop"))
        self.assertEqual(self._status(t["id"]), "waiting_for_usage")

        with self.svc.db.write_tx() as conn:
            conn.execute("UPDATE usage_decisions SET active = 0 WHERE agent_id = ?", (self.ag["id"],))
        results = [self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id=f"w{i}") for i in range(3)]
        self.assertEqual([r["claimed"] for r in results], [True, False, False])  # exactly one claim, no duplicate
        self.assertEqual(results[0]["assignment"]["id"], t["id"])
        with self.svc.db.read() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM executions WHERE assignment_id = ?", (t["id"],)).fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM assignments").fetchone()[0], 1)

    def test_over_cap_agent_is_not_released_and_alerts_once(self) -> None:
        self._metered()
        self.svc.record_usage_decision(self.owner, agent_id=self.ag["id"], decision_type="safe_stop", note="owner stop")
        t = self._task("over cap")
        sup = HubSupervisor(self.cfg)
        for _ in range(3):
            sup.reconcile_once()
            self.assertFalse(self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w")["claimed"])
        self.assertEqual(self._status(t["id"]), "waiting_for_usage")
        with self.svc.db.read() as conn:
            n = conn.execute(
                "SELECT COUNT(*) FROM outbox_events WHERE entity_id = ? AND event_type = 'usage.owner_safe_stop'",
                (self.ag["id"],),
            ).fetchone()[0]
        self.assertEqual(n, 1)

    def test_supervisor_refreshes_telemetry_before_evaluating_blockers(self) -> None:
        order: list[str] = []
        sup = HubSupervisor(self.cfg)
        sup._refresh_ccusage_if_available = lambda now_iso: order.append("refresh") or False  # type: ignore[method-assign]
        original = sup._emit_usage_threshold_alerts
        sup._emit_usage_threshold_alerts = lambda conn, now_iso: (order.append("evaluate"), original(conn, now_iso))  # type: ignore[method-assign]
        sup.reconcile_once()
        self.assertEqual(order, ["refresh", "evaluate"])

    # --- Live monitor ------------------------------------------------------------------------------
    def test_agent_monitor_states_and_observed_fields(self) -> None:
        mon = {m["agent_id"]: m for m in self.svc.get_supervisor_status(self.owner)["agent_monitor"]}
        self.assertEqual(mon[self.ag["id"]]["state"], "offline")  # never heartbeated: not "idle"
        t = self._task("monitored")
        claim = self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")
        self.svc.start_assignment(self.worker, t["id"], "w1", lease_epoch=claim["lease_epoch"])
        st = self.svc.get_supervisor_status(self.owner)
        m = next(x for x in st["agent_monitor"] if x["agent_id"] == self.ag["id"])
        self.assertEqual((m["connection"], m["state"]), ("online", "running"))
        self.assertEqual(m["current_assignment"]["id"], t["id"])
        self.assertEqual(m["current_project"], "Automation")
        self.assertIsNotNone(m["elapsed_seconds"])
        self.assertNotIn("percent", json.dumps(m).lower())
        self.assertEqual(st["api_level"], API_LEVEL)
        self.assertEqual(st["supervisor_health"]["supervisor"]["status"], "not_running")
        self.assertTrue(st["projects"][0]["ongoing"])
        self.assertTrue(any(i["kind"] == "lifecycle" for i in st["timeline"]))

    # --- Multi-project planner isolation and report routing -----------------------------------------
    def test_two_planner_conversations_are_isolated_and_reports_route_back(self) -> None:
        commerce = self.svc.create_project(self.owner, slug="commerce", name="FERAVYX Commerce AI", repo_path=self.tmp.name)
        self.svc.grant_agent_to_project(self.owner, project_id=commerce["id"], agent_id=self.ag["id"])
        planners = {}
        for slug, proj in (("auto", self.proj), ("commerce", commerce)):
            p = self.svc.register_agent(
                self.owner, name=f"chatgpt_{slug}", display_name=f"ChatGPT {slug}", adapter_type="planner_interface",
                allowed_actions=list(PLANNER_ALLOWED_ACTIONS),
            )
            self.svc.grant_agent_to_project(self.owner, project_id=proj["id"], agent_id=p["id"], role="planner", can_create_assignments=True)
            planners[slug] = Actor("agent", p["id"], p["display_name"], allowed_actions=PLANNER_ALLOWED_ACTIONS)
        ta = self._task("auto task", actor=planners["auto"])
        tc = self._task("commerce task", project_id=commerce["id"], actor=planners["commerce"])
        with self.assertRaises(HubError):
            self._task("cross-project", project_id=commerce["id"], actor=planners["auto"])

        own = {m["name"]: m for m in self.svc.get_supervisor_status(self.owner)["agent_monitor"]}
        self.assertEqual((own["chatgpt_auto"]["state"], own["chatgpt_auto"]["role"]), ("planner", "planner"))
        sa = self.svc.get_supervisor_status(planners["auto"])
        self.assertEqual({t["id"] for t in sa["assignments"]}, {ta["id"]})
        self.assertEqual([p["id"] for p in sa["projects"]], [self.proj["id"]])
        self.assertNotIn(tc["id"], json.dumps(sa))

        for _ in range(2):
            claim = self.svc.claim_next_assignment(self.worker, agent_id=self.ag["id"], worker_id="w1")
            self._finish(claim["assignment"]["id"], claim["lease_epoch"])
        na = self.svc.list_notifications(planners["auto"])
        nc = self.svc.list_notifications(planners["commerce"])
        self.assertEqual({n["assignment_id"] for n in na}, {ta["id"]})
        self.assertEqual({n["assignment_id"] for n in nc}, {tc["id"]})


class HealthContractTests(unittest.TestCase):
    def test_health_reports_api_level_and_fresh_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = HubConfig(data_dir=Path(tmp), port=0)
            server, _app = create_http_server(cfg)
            th = threading.Thread(target=server.serve_forever, daemon=True)
            th.start()
            try:
                port = server.server_address[1]
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=5) as r:  # nosec B310
                    body = json.loads(r.read())
                self.assertEqual(body["api_level"], API_LEVEL)
                self.assertFalse(body["code_stale"])
                self.assertIn("started_at", body)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
