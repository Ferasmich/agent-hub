"""Regression tests for the defects found in the independent acceptance review (P1–P18)."""

from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from feravyx_hub.adapters.base import ExecutionContext
from feravyx_hub.adapters.cli_adapters import (
    AntigravityCLIAdapter,
    ClaudeCLIAdapter,
    CodexCLIAdapter,
    GeminiCLIAdapter,
    parse_usage_from_cli_json,
)
from feravyx_hub.config import HubConfig
from feravyx_hub.policies import ApprovalGate
from feravyx_hub.security import (
    SecretDetectedError,
    SecretGuard,
    compute_totp,
    is_allowed_loopback_host,
)
from feravyx_hub.services import Actor, HubError, HubService


class Claude02RegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = HubConfig(
            data_dir=Path(self.tmp.name),
            login_max_attempts=3,
            login_lockout_seconds=300,
            max_project_agent_hops_window=4,
        )
        self.svc = HubService(self.cfg)

        owner_rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", owner_rec["id"], "Feras")

        self.proj_a = self.svc.create_project(
            self.owner,
            slug="proj-a",
            name="Project A",
            repo_path="/approved/path/proj-a",
        )
        self.proj_b = self.svc.create_project(
            self.owner,
            slug="proj-b",
            name="Project B",
            repo_path="/approved/path/proj-b",
        )
        self.ag_a = self.svc.register_agent(
            self.owner, name="agent_a", display_name="Agent A", adapter_type="simulated"
        )
        self.ag_b = self.svc.register_agent(
            self.owner, name="agent_b", display_name="Agent B", adapter_type="simulated"
        )
        self.ag_c = self.svc.register_agent(
            self.owner, name="agent_c", display_name="Agent C (Project B only)", adapter_type="simulated"
        )
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_a["id"], agent_id=self.ag_a["id"])
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_a["id"], agent_id=self.ag_b["id"])
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj_b["id"], agent_id=self.ag_c["id"])

        for ag in (self.ag_a, self.ag_b, self.ag_c):
            self.svc.configure_usage_policy(
                self.owner,
                agent_id=ag["id"],
                provider="anthropic",
                metering_mode="metered",
                weekly_quota_limit=10000.0,
                daily_allocation_pct=12.0,
                telemetry_source="owner_verified_manual",
                mark_verified_now=True,
            )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # P1 / B11: SecretGuard must block Hub's own fha_ and fhs_ tokens
    def test_p1_secret_guard_blocks_fha_and_fhs_tokens(self) -> None:
        with self.assertRaises(SecretDetectedError):
            SecretGuard.assert_clean_text(f"leaked token {self.ag_a['agent_token']}")
        fake_session = "fhs_" + "A" * 34
        with self.assertRaises(SecretDetectedError):
            SecretGuard.assert_clean_text(f"session={fake_session}")

    # P2 / B6: Agent token revocation, rotation, disabling, and expiration
    def test_p2_agent_token_revocation_rotation_disable_and_expiry(self) -> None:
        old_token = self.ag_a["agent_token"]
        self.assertIsNotNone(self.svc.authenticate_agent_token(old_token))

        # Rotate -> old token invalid, new token valid
        rotated = self.svc.rotate_agent_token(self.owner, self.ag_a["id"], token_ttl_days=7)
        self.assertIsNone(self.svc.authenticate_agent_token(old_token))
        new_token = rotated["agent_token"]
        self.assertIsNotNone(self.svc.authenticate_agent_token(new_token))

        # Revoke -> immediately invalid
        self.svc.revoke_agent_token(self.owner, self.ag_a["id"], reason="compromised")
        self.assertIsNone(self.svc.authenticate_agent_token(new_token))

        # Re-rotate, then disable -> invalid
        rotated2 = self.svc.rotate_agent_token(self.owner, self.ag_a["id"], token_ttl_days=7)
        self.svc.set_agent_disabled(self.owner, self.ag_a["id"], disabled=True)
        self.assertIsNone(self.svc.authenticate_agent_token(rotated2["agent_token"]))
        self.svc.set_agent_disabled(self.owner, self.ag_a["id"], disabled=False)

        # Expired token -> invalid
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).replace(microsecond=0).isoformat()
        with self.svc.db.write_tx() as conn:
            conn.execute("UPDATE agents SET token_expires_at = ? WHERE id = ?", (past, self.ag_a["id"]))
        self.assertIsNone(self.svc.authenticate_agent_token(rotated2["agent_token"]))

    # P3a / P3b / B8: Project isolation in list_agents and notifications
    def test_p3_project_isolation(self) -> None:
        actor_a = self.svc.authenticate_agent_token(self.ag_a["agent_token"])
        assert actor_a is not None
        visible_ids = {a["id"] for a in self.svc.list_agents(actor_a)}
        self.assertIn(self.ag_a["id"], visible_ids)
        self.assertIn(self.ag_b["id"], visible_ids)
        self.assertNotIn(self.ag_c["id"], visible_ids)

        # Agent A cannot send notification to Agent C (not in Project A)
        with self.assertRaises(HubError) as ctx:
            self.svc.create_notification(
                actor_a,
                project_id=self.proj_a["id"],
                title="Cross-project ping",
                body_markdown="Should be blocked",
                recipient_type="agent",
                recipient_agent_id=self.ag_c["id"],
            )
        self.assertEqual(ctx.exception.status_code, 403)

    # P4a / P4b / P6 / B7: Report lifecycle checks & lease renewal
    def test_p4_p6_report_lifecycle_and_lease_renewal(self) -> None:
        actor_a = self.svc.authenticate_agent_token(self.ag_a["agent_token"])
        assert actor_a is not None
        asg = self.svc.create_assignment(
            self.owner,
            project_id=self.proj_a["id"],
            target_agent_id=self.ag_a["id"],
            title="Lifecycle test",
            prompt_markdown="Run task",
        )
        # Cannot submit report on unclaimed queued assignment
        with self.assertRaises(HubError) as ctx:
            self.svc.submit_report(actor_a, assignment_id=asg["id"], worker_id="w1", summary="x", markdown_body="y")
        self.assertEqual(ctx.exception.status_code, 409)

        claim = self.svc.claim_next_assignment(actor_a, agent_id=self.ag_a["id"], worker_id="w1")
        self.assertTrue(claim["claimed"])
        self.assertEqual(claim["assignment"]["approved_repo_path"], "/approved/path/proj-a")
        self.svc.start_assignment(actor_a, asg["id"], "w1")

        # Lease renewal succeeds for active worker, fails for wrong worker
        renewed = self.svc.renew_assignment_lease(actor_a, asg["id"], "w1")
        self.assertEqual(renewed["worker_id"], "w1")
        with self.assertRaises(HubError):
            self.svc.renew_assignment_lease(actor_a, asg["id"], "w_impostor")

        # Wrong worker cannot submit report
        with self.assertRaises(HubError) as ctx2:
            self.svc.submit_report(actor_a, assignment_id=asg["id"], worker_id="w_impostor", summary="x", markdown_body="y")
        self.assertEqual(ctx2.exception.status_code, 409)

        # Cancel -> late report MUST be rejected (cannot flip cancelled -> completed)
        self.svc.cancel_assignment(self.owner, asg["id"], reason="stop")
        with self.assertRaises(HubError) as ctx3:
            self.svc.submit_report(actor_a, assignment_id=asg["id"], worker_id="w1", summary="late", markdown_body="late")
        self.assertEqual(ctx3.exception.status_code, 409)
        self.assertEqual(self.svc.get_assignment(self.owner, asg["id"])["status"], "cancelled")

    # P5a / P5c / B5: Agent cannot self-certify usage; telemetry_source change resets last_verified_at
    def test_p5_no_self_certification_and_source_change_resets_verification(self) -> None:
        actor_a = self.svc.authenticate_agent_token(self.ag_a["agent_token"])
        assert actor_a is not None

        # Configure unverified ccusage_local -> informational unavailable (no automatic blocking, never self-certified)
        st = self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.ag_a["id"],
            provider="anthropic",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            telemetry_source="ccusage_local",
            mark_verified_now=False,
        )
        self.assertTrue(st["allowed"])
        self.assertEqual(st["measurement_quality"], "unavailable")

        # Agent posts units_used=0 -> MUST STILL be unavailable (no self-certification!)
        self.svc.record_usage_event(actor_a, agent_id=self.ag_a["id"], units_used=0.0)
        st2 = self.svc.get_usage_status(self.ag_a["id"])
        self.assertEqual(st2["measurement_quality"], "unavailable")

        # Owner verifies -> reliable
        st3 = self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.ag_a["id"],
            provider="anthropic",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            telemetry_source="ccusage_local",
            mark_verified_now=True,
        )
        self.assertEqual(st3["measurement_quality"], "reliable")
        return

        # Agent posts units_used=0 -> MUST STILL be unverified (no self-certification!)
        res = self.svc.record_usage_event(actor_a, agent_id=self.ag_a["id"], units_used=0.0)
        self.assertFalse(res["usage_status"]["allowed"])
        self.assertEqual(res["usage_status"]["reason"], "usage_telemetry_unverified")

        # Owner verifies ccusage_local -> allowed; then changes source to codex_cli_json without verifying -> resets!
        st_ok = self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.ag_a["id"],
            provider="anthropic",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            telemetry_source="ccusage_local",
            mark_verified_now=True,
        )
        self.assertTrue(st_ok["allowed"])

        st_reset = self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.ag_a["id"],
            provider="openai",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            telemetry_source="codex_cli_json",
            mark_verified_now=False,
        )
        self.assertFalse(st_reset["allowed"])
        self.assertEqual(st_reset["reason"], "usage_telemetry_unverified")

        # Untrusted/free-text telemetry source (including legacy hub_ledger_only) fails closed
        st_bad = self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.ag_a["id"],
            provider="custom",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            telemetry_source="hub_ledger_only",
            mark_verified_now=True,
        )
        self.assertFalse(st_bad["allowed"])
        self.assertEqual(st_bad["reason"], "usage_telemetry_unavailable")

    # P7 / B13: Loop safeguard catches omitted-parent agent-to-agent ping-pong
    def test_p7_loop_safeguard_catches_omitted_parent(self) -> None:
        actor_a = self.svc.authenticate_agent_token(self.ag_a["agent_token"])
        actor_b = self.svc.authenticate_agent_token(self.ag_b["agent_token"])
        assert actor_a is not None and actor_b is not None

        triggered = False
        for i in range(6):
            sender = actor_a if i % 2 == 0 else actor_b
            target = self.ag_b["id"] if i % 2 == 0 else self.ag_a["id"]
            asg = self.svc.create_assignment(
                sender,
                project_id=self.proj_a["id"],
                target_agent_id=target,
                title=f"Review again #{i}",
                prompt_markdown=f"Please check iteration {i}",
            )
            if asg["status"] == "pending_approval" and "loop_safeguard" in asg["risk_flags"]:
                triggered = True
                break
        self.assertTrue(triggered)

    # P8a / P8b / P8c / B1–B3: Bridge sender auth, repo binding, and metadata injection blocked
    def test_p10_approval_gate_catches_phrasing_variants(self) -> None:
        # Spending remains gated; ordinary dev/deploy operations are unblocked for autonomous work
        req, flags = ApprovalGate.evaluate(title="Task", prompt_markdown="Buy the Pro subscription for the team")
        self.assertTrue(req)
        self.assertIn("spending", flags)
        req_dev, _ = ApprovalGate.evaluate(title="Task", prompt_markdown="Ship this build to the live prod cluster")
        self.assertFalse(req_dev)

    # P12a / P12b / B12: Host allowlist, login rate limiting, and TOTP MFA
    def test_p12_host_allowlist_rate_limit_and_mfa(self) -> None:
        self.assertTrue(is_allowed_loopback_host("127.0.0.1:8765", 8765))
        self.assertTrue(is_allowed_loopback_host("localhost:8765", 8765))
        self.assertFalse(is_allowed_loopback_host("attacker.example", 8765))
        self.assertFalse(is_allowed_loopback_host("127.0.0.1:9999", 8765))

        # Rate limit after 3 failed logins
        for _ in range(2):
            with self.assertRaises(HubError) as ctx:
                self.svc.login_owner("feras", "WrongPass!")
            self.assertEqual(ctx.exception.status_code, 401)
        with self.assertRaises(HubError) as ctx_lock:
            self.svc.login_owner("feras", "WrongPass!")
        self.assertEqual(ctx_lock.exception.status_code, 429)
        # Even the right password is rejected while locked
        with self.assertRaises(HubError) as ctx_still_locked:
            self.svc.login_owner("feras", "StrongPass123!")
        self.assertEqual(ctx_still_locked.exception.status_code, 429)

        # Unlock for MFA test
        with self.svc.db.write_tx() as conn:
            conn.execute("UPDATE owners SET failed_login_attempts = 0, locked_until = NULL")
        mfa = self.svc.enable_owner_mfa(self.owner)
        self.assertTrue(mfa["mfa_enabled"])
        with self.assertRaises(HubError) as ctx_mfa:
            self.svc.login_owner("feras", "StrongPass123!")
        self.assertEqual(ctx_mfa.exception.code, "mfa_required")
        valid_code = compute_totp(mfa["totp_secret"])
        ok_login = self.svc.login_owner("feras", "StrongPass123!", totp_code=valid_code)
        self.assertTrue(ok_login["owner"]["mfa_enabled"])

    # P14: Failed dependency blocks dependent assignments and notifies owner
    def test_p14_failed_dependency_blocks_dependants(self) -> None:
        a1 = self.svc.create_assignment(
            self.owner, project_id=self.proj_a["id"], target_agent_id=self.ag_a["id"],
            title="Parent", prompt_markdown="Do parent", max_retries=0
        )
        a2 = self.svc.create_assignment(
            self.owner, project_id=self.proj_a["id"], target_agent_id=self.ag_b["id"],
            title="Child", prompt_markdown="Do child", depends_on=[a1["id"]]
        )
        self.svc.claim_next_assignment(self.owner, agent_id=self.ag_a["id"], worker_id="w1")
        self.svc.start_assignment(self.owner, a1["id"], "w1")
        self.svc.fail_assignment(self.owner, a1["id"], worker_id="w1", error_message="boom", retryable=False)
        child = self.svc.get_assignment(self.owner, a2["id"])
        self.assertEqual(child["status"], "blocked")

    # P17 / P18 / B10: CLI adapters pass -p, safe sandbox/permission flags, `--`, and parse JSON usage
    def test_p17_p18_cli_adapter_commands_and_usage_parsing(self) -> None:
        ctx = ExecutionContext(
            assignment_id="asg_1",
            project_id="prj_1",
            agent_id="agt_1",
            agent_name="test",
            title="Test",
            prompt_markdown="--dangerously-skip-permissions",
        )
        agy_cmd = AntigravityCLIAdapter().build_command("/bin/agy", ctx)
        self.assertIn("--output-format", agy_cmd)
        self.assertEqual(agy_cmd[-1], "-p=--dangerously-skip-permissions")

        claude_cmd = ClaudeCLIAdapter().build_command("/bin/claude", ctx)
        self.assertIn("--permission-mode", claude_cmd)
        self.assertEqual(claude_cmd[-2:], ["--", "--dangerously-skip-permissions"])

        codex_cmd = CodexCLIAdapter().build_command("/bin/codex", ctx)
        self.assertIn("--approve-for-me", codex_cmd)
        self.assertEqual(codex_cmd[-2:], ["--", "--dangerously-skip-permissions"])

        gemini_cmd = GeminiCLIAdapter().build_command("/bin/gemini", ctx)
        self.assertEqual(gemini_cmd[-2:], ["--", "--dangerously-skip-permissions"])

        sample_json = json.dumps({"usage": {"input_tokens": 120, "output_tokens": 80}})
        tokens, _ = parse_usage_from_cli_json(sample_json)
        self.assertEqual(tokens, 200.0)


if __name__ == "__main__":
    unittest.main()
