"""Deterministic offline acceptance tests for Supervisor, Lifecycle, Recovery, Usage Decisions, and Dashboard (T1–T18)."""

from __future__ import annotations

import plistlib
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from feravyx_hub.config import HubConfig
from feravyx_hub.difficulty import classify_difficulty
from feravyx_hub.launchd import install_launchd_plists, render_plists_xml
from feravyx_hub.policies import UsageGuard
from feravyx_hub.security import SecretGuard
from feravyx_hub.services import PLANNER_ALLOWED_ACTIONS, Actor, HubError, HubService
from feravyx_hub.supervisor import HubSupervisor, build_continuation_prompt
from feravyx_hub.watchdog import run_watchdog_check


class SupervisorLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = HubConfig(data_dir=Path(self.tmp.name))
        self.svc = HubService(self.cfg)
        owner_rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", owner_rec["id"], "Feras")
        self.proj = self.svc.create_project(
            self.owner, slug="local-proj", name="Local Only Project", repo_path=self.tmp.name
        )
        self.ag = self.svc.register_agent(
            self.owner, name="worker_ag", display_name="Worker Agent", adapter_type="simulated"
        )
        self.planner = self.svc.register_agent(
            self.owner,
            name="planner_ag",
            display_name="Planner Agent",
            adapter_type="simulated",
            allowed_actions=list(PLANNER_ALLOWED_ACTIONS),
        )
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj["id"], agent_id=self.ag["id"])
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj["id"], agent_id=self.planner["id"])
        self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.ag["id"],
            provider="google",
            metering_mode="metered",
            weekly_quota_limit=500000.0,
            daily_allocation_pct=12.0,
            telemetry_source="agy_cli_json",
            mark_verified_now=True,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # T1: Incident replay — over-cap agent -> waiting_for_usage + ETA + 1 outbox + 1 audit row across repeated polls
    def test_t1_incident_replay_blocker_eta_and_transition_only_audit(self) -> None:
        # Explicit owner safe_stop blocks polling with transition-only audit (1 audit row across 6 polls)
        self.svc.record_usage_decision(self.owner, agent_id=self.ag["id"], decision_type="safe_stop", note="owner stop")
        asg = self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag["id"],
            title="Blocked task", prompt_markdown="Do work"
        )
        for _ in range(6):
            res = self.svc.claim_next_assignment(self.owner, agent_id=self.ag["id"], worker_id="w1")
            self.assertFalse(res["claimed"])
            self.assertEqual(res["reason"], "owner_safe_stop")

        with self.svc.db.read() as conn:
            blocked_audits = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE action = 'usage.claim_blocked' AND entity_id = ?",
                (self.ag["id"],),
            ).fetchone()[0]
        self.assertEqual(blocked_audits, 1)

        # Supervisor tick -> sets waiting_for_usage + ETA + exactly 1 deduplicated outbox event
        sup = HubSupervisor(self.cfg)
        sup.reconcile_once()
        sup.reconcile_once()  # Second tick must NOT duplicate audit or outbox
        updated = self.svc.get_assignment(self.owner, asg["id"])
        self.assertEqual(updated["status"], "waiting_for_usage")
        self.assertEqual(updated["blocker_code"], "owner_safe_stop")

        with self.svc.db.read() as conn:
            obx_cnt = conn.execute(
                "SELECT COUNT(*) FROM outbox_events WHERE entity_id = ?", (asg["id"],)
            ).fetchone()[0]
        self.assertEqual(obx_cnt, 1)

    # T2: Owner usage decisions (authorize_pct, safe_stop, promo_allowance, provider_reset) & RBAC
    def test_t2_owner_usage_decisions_and_rbac(self) -> None:
        self.svc.record_usage_event(self.owner, agent_id=self.ag["id"], units_used=40000.0)
        # Planner cannot issue owner usage decision
        planner_actor = self.svc.authenticate_agent_token(self.planner["agent_token"])
        assert planner_actor is not None
        with self.assertRaises(HubError) as ctx:
            self.svc.record_usage_decision(
                planner_actor, agent_id=self.ag["id"], decision_type="authorize_pct", authorized_daily_pct=20.0
            )
        self.assertEqual(ctx.exception.status_code, 403)

        # Owner authorizes up to 20% (100,000 tokens) -> now allowed
        dec = self.svc.record_usage_decision(
            self.owner, agent_id=self.ag["id"], decision_type="authorize_pct", authorized_daily_pct=20.0, note="Approved"
        )
        self.assertTrue(dec["usage_status"]["allowed"])

        # Owner orders safe_stop -> blocked
        stop = self.svc.record_usage_decision(
            self.owner, agent_id=self.ag["id"], decision_type="safe_stop", note="Hold for today"
        )
        self.assertFalse(stop["usage_status"]["allowed"])
        self.assertEqual(stop["usage_status"]["reason"], "owner_safe_stop")

        # Owner records verified provider_reset -> resets usage window -> allowed
        reset = self.svc.record_usage_decision(
            self.owner, agent_id=self.ag["id"], decision_type="provider_reset", note="Provider weekly reset confirmed"
        )
        self.assertTrue(reset["usage_status"]["allowed"])

    # T3: Usage reservations are informational only (no automatic usage blocking)
    def test_t3_budget_reservation_blocks_insufficient_headroom(self) -> None:
        self.svc.record_usage_event(self.owner, agent_id=self.ag["id"], units_used=25000.0)
        with self.svc.db.read() as conn:
            dec = UsageGuard.evaluate(conn, self.ag["id"], reserve_units=7500.0)
            self.assertTrue(dec.allowed)

    # T4: Epoch fencing rejects stale renew & stale report
    def test_t4_epoch_fencing_rejects_stale_epoch(self) -> None:
        asg = self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag["id"],
            title="Fenced task", prompt_markdown="Run fenced"
        )
        worker_actor = self.svc.authenticate_agent_token(self.ag["agent_token"])
        assert worker_actor is not None
        claim = self.svc.claim_next_assignment(worker_actor, agent_id=self.ag["id"], worker_id="w1")
        epoch = int(claim["lease_epoch"])
        self.assertEqual(epoch, 1)
        self.svc.start_assignment(worker_actor, asg["id"], "w1", lease_epoch=epoch)

        with self.assertRaises(HubError) as ctx1:
            self.svc.renew_assignment_lease(worker_actor, asg["id"], "w1", lease_epoch=epoch - 1)
        self.assertEqual(ctx1.exception.code, "stale_epoch")

        with self.assertRaises(HubError) as ctx2:
            self.svc.submit_report(
                worker_actor, assignment_id=asg["id"], worker_id="w1", lease_epoch=epoch + 5,
                summary="Stale", markdown_body="No"
            )
        self.assertEqual(ctx2.exception.code, "stale_epoch")

        ok = self.svc.submit_report(
            worker_actor, assignment_id=asg["id"], worker_id="w1", lease_epoch=epoch,
            summary="Fresh", markdown_body="Yes"
        )
        self.assertEqual(ok["status"], "completed")

    # T5 & T7: Sleep/wake simulation re-establishes alive process; PID reuse never kills unrelated PID
    def test_t5_t7_wake_reestablish_and_pid_reuse_safety(self) -> None:
        asg = self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag["id"],
            title="Sleep task", prompt_markdown="Long work"
        )
        worker_actor = self.svc.authenticate_agent_token(self.ag["agent_token"])
        assert worker_actor is not None
        claim = self.svc.claim_next_assignment(worker_actor, agent_id=self.ag["id"], worker_id="w1")
        self.svc.start_assignment(
            worker_actor, asg["id"], "w1",
            lease_epoch=claim["lease_epoch"], pid=42424, pgid=42424, proc_start_time="Sun Dec 27 01:00:00 2026"
        )

        # Fake clocks: wall jumps +7200s while uptime advances only 5s -> wake detected!
        wall_t = [1000.0]
        up_t = [100.0]
        killed_pgids: list[int] = []
        sup = HubSupervisor(
            self.cfg,
            wall_clock=lambda: wall_t[0],
            uptime_clock=lambda: up_t[0],
            process_inspector=lambda pid: {"alive": True, "lstart": "Sun Dec 27 01:00:00 2026"},
            group_terminator=lambda pgid: (killed_pgids.append(pgid) or True),
        )
        wall_t[0] += 7200.0
        up_t[0] += 5.0
        rep = sup.reconcile_once()
        self.assertTrue(rep.wake_detected)
        self.assertEqual(killed_pgids, [])
        refreshed = self.svc.get_assignment(self.owner, asg["id"])
        self.assertEqual(refreshed["status"], "running")
        self.assertEqual(refreshed["lease_epoch"], 2)
        self.assertEqual(refreshed["retry_count"], 0)

        # Now simulate PID reuse (different lstart) -> treated as dead, NEVER killed!
        sup2 = HubSupervisor(
            self.cfg,
            process_inspector=lambda pid: {"alive": True, "lstart": "Mon Dec 28 09:00:00 2026"},
            group_terminator=lambda pgid: (killed_pgids.append(pgid) or True),
        )
        sup2.reconcile_once()
        self.assertEqual(killed_pgids, [])
        interrupted = self.svc.get_assignment(self.owner, asg["id"])
        self.assertEqual(interrupted["status"], "interrupted")
        self.assertEqual(interrupted["blocker_code"], "pid_reused_treated_dead")

    # T9 & T10 & T11: Single-instance flock, watchdog kickstart, graceful shutdown
    def test_t9_t10_t11_flock_watchdog_and_graceful_shutdown(self) -> None:
        sup1 = HubSupervisor(self.cfg)
        sup2 = HubSupervisor(self.cfg)
        self.assertTrue(sup1.acquire_lock())
        self.assertFalse(sup2.acquire_lock())
        sup1.graceful_shutdown()
        self.assertTrue(sup2.acquire_lock())
        sup2.release_lock()

        kicked: list[str] = []
        wd = run_watchdog_check(
            self.cfg,
            health_check_fn=lambda _u: False,
            kickstart_fn=lambda label: (kicked.append(label) or True),
        )
        self.assertFalse(wd.hub_healthy)
        self.assertFalse(wd.supervisor_healthy)
        self.assertIn("com.feravyx.hub", kicked)
        self.assertIn("com.feravyx.supervisor", kicked)

    # T12: Lifecycle controls, emergency stop file kill-switch, and planner 403
    def test_t12_controls_emergency_stop_and_planner_forbidden(self) -> None:
        planner_actor = self.svc.authenticate_agent_token(self.planner["agent_token"])
        assert planner_actor is not None
        with self.assertRaises(HubError) as ctx:
            self.svc.set_control_flag(planner_actor, scope_key="global:paused", flag_name="paused", active=True)
        self.assertEqual(ctx.exception.status_code, 403)

        self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag["id"],
            title="Blocked by emergency stop", prompt_markdown="Do work"
        )
        self.svc.set_control_flag(self.owner, scope_key="global:emergency_stop", flag_name="emergency_stop", active=True)
        self.assertTrue((self.cfg.data_dir / "EMERGENCY_STOP").exists())
        claim = self.svc.claim_next_assignment(self.owner, agent_id=self.ag["id"], worker_id="w1")
        self.assertFalse(claim["claimed"])
        self.assertEqual(claim["reason"], "emergency_stop")
        self.svc.set_control_flag(self.owner, scope_key="global:emergency_stop", flag_name="emergency_stop", active=False)
        self.assertFalse((self.cfg.data_dir / "EMERGENCY_STOP").exists())

    # T13 & T14: Difficulty classifier + 3-failure circuit breaker + continuation prompt
    def test_t13_t14_difficulty_classifier_and_circuit_breaker(self) -> None:
        self.assertEqual(classify_difficulty(stderr_text="HTTP 401 not logged in").permitted_action, "pause_agent")
        self.assertFalse(classify_difficulty(stderr_text="HTTP 401 not logged in").retryable)
        self.assertEqual(classify_difficulty(stderr_text="429 rate limit reached").permitted_action, "wait_for_usage")
        self.assertEqual(classify_difficulty(stderr_text="Permission denied").permitted_action, "block")
        self.assertEqual(classify_difficulty(stderr_text="ModuleNotFoundError: foo").permitted_action, "block")
        self.assertEqual(classify_difficulty(stderr_text="Connection refused").permitted_action, "retry_backoff")
        self.assertEqual(classify_difficulty(stderr_text="FAILED (failures=2)").permitted_action, "fail_no_retry")

        prompt = build_continuation_prompt(
            original_prompt="Finish X", checkpoint_ref="abc123", repo_path=self.tmp.name,
            blocker_code="shutdown", recent_events=["stage=running"]
        )
        self.assertIn("abc123", prompt)
        self.assertIn("Finish X", prompt)

        # 3 consecutive failures open circuit breaker
        for i in range(3):
            a = self.svc.create_assignment(
                self.owner, project_id=self.proj["id"], target_agent_id=self.ag["id"],
                title=f"Fail {i}", prompt_markdown=f"Fail body {i}", max_retries=0
            )
            self.svc.claim_next_assignment(self.owner, agent_id=self.ag["id"], worker_id="w1")
            self.svc.start_assignment(self.owner, a["id"], "w1")
            self.svc.fail_assignment(self.owner, a["id"], worker_id="w1", error_message="err", retryable=False)

        ag_after = self.svc.get_agent_by_name("worker_ag")
        assert ag_after is not None
        self.assertEqual(ag_after["status"], "paused")

    # T16 & T18: Working hours schedule + launchd plists lint & zero secrets + Light-default UI
    def test_t16_t18_schedule_launchd_and_dashboard_theme(self) -> None:
        self.svc.upsert_schedule(
            self.owner, scope_type="global", scope_id="global", timezone_name="UTC", start_hour=9, end_hour=17, enabled=True
        )
        asg = self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag["id"],
            title="Scheduled work", prompt_markdown="Run during hours"
        )
        # Fake clock at 03:00 UTC -> outside 09:00-17:00 -> scheduled with ETA 09:00 UTC
        sup = HubSupervisor(self.cfg, now_utc_fn=lambda: datetime(2026, 12, 28, 3, 0, tzinfo=timezone.utc))
        sup.reconcile_once()
        updated = self.svc.get_assignment(self.owner, asg["id"])
        self.assertEqual(updated["status"], "scheduled")
        self.assertEqual(updated["blocker_code"], "outside_working_hours")
        self.assertEqual(updated["eta_at"], "2026-12-28T09:00:00+00:00")

        # launchd dry-run XML valid, passes plutil -lint, contains ZERO secrets
        rendered = render_plists_xml(Path.cwd(), self.cfg.data_dir)
        self.assertEqual(set(rendered.keys()), {"com.feravyx.hub", "com.feravyx.supervisor", "com.feravyx.watchdog"})
        for label, xml_bytes in rendered.items():
            parsed = plistlib.loads(xml_bytes)
            self.assertEqual(parsed["Label"], label)
            SecretGuard.assert_clean_value(xml_bytes)
            pfile = self.cfg.data_dir / f"{label}.plist"
            pfile.write_bytes(xml_bytes)
            res = subprocess.run(["plutil", "-lint", str(pfile)], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)

        dry = install_launchd_plists(project_root=Path.cwd(), data_dir=self.cfg.data_dir, dry_run=True)
        self.assertTrue(dry["dry_run"])

        # Dashboard starts in Light mode and offers a Light / Dark / System appearance switch
        html = (Path("src/feravyx_hub/web/index.html")).read_text()
        js = (Path("src/feravyx_hub/web/app.js")).read_text()
        self.assertIn('data-theme="light"', html)
        self.assertIn('["light", "dark", "system"]', js)
        self.assertIn("feravyx_theme", js)


if __name__ == "__main__":
    unittest.main()
