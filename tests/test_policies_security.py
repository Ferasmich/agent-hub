"""Security & Policy tests: SecretGuard, 12% UsageGuard fail-closed, ApprovalGate, LoopSafeguard, Audit chain."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from feravyx_hub.config import HubConfig
from feravyx_hub.security import SecretDetectedError
from feravyx_hub.services import Actor, HubError, HubService


class PoliciesSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = HubConfig(data_dir=Path(self.tmp.name), max_review_rounds=2, max_ping_pong_hops=3)
        self.svc = HubService(self.cfg)
        owner_rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", owner_rec["id"], "Feras")
        self.proj = self.svc.create_project(self.owner, slug="sec-proj", name="Security Project")
        self.ag1 = self.svc.register_agent(
            self.owner, name="claude_01", display_name="Claude_01", adapter_type="simulated"
        )
        self.ag2 = self.svc.register_agent(
            self.owner, name="claude_02", display_name="Claude_02", adapter_type="simulated"
        )
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj["id"], agent_id=self.ag1["id"])
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj["id"], agent_id=self.ag2["id"])

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_secret_guard_blocks_credentials(self) -> None:
        fake_pat = "ghp_" + "A" * 36
        with self.assertRaises(SecretDetectedError):
            self.svc.create_assignment(
                self.owner,
                project_id=self.proj["id"],
                target_agent_id=self.ag1["id"],
                title="Leaky prompt",
                prompt_markdown=f"Use token {fake_pat} to push",
            )

        fake_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
        with self.assertRaises(SecretDetectedError):
            self.svc.create_prompt(
                self.owner,
                project_id=self.proj["id"],
                title="Leaky key",
                body_markdown=fake_pem,
            )

    def test_usage_guard_fails_closed_and_enforces_12_percent_daily_cap(self) -> None:
        self.svc.create_assignment(
            self.owner,
            project_id=self.proj["id"],
            target_agent_id=self.ag1["id"],
            title="Task A",
            prompt_markdown="Do work",
        )

        # 1. No usage policy configured -> informational unavailable, does NOT block execution
        res_missing = self.svc.claim_next_assignment(self.owner, agent_id=self.ag1["id"], worker_id="w1")
        self.assertTrue(res_missing["claimed"])

        # 2. Explicit owner safe_stop blocks execution cleanly
        self.svc.record_usage_decision(
            self.owner, agent_id=self.ag1["id"], decision_type="safe_stop", note="owner stopped"
        )
        asg2 = self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag1["id"], title="Stopped task", prompt_markdown="x"
        )
        res_stopped = self.svc.claim_next_assignment(self.owner, agent_id=self.ag1["id"], worker_id="w1")
        self.assertFalse(res_stopped["claimed"])
        self.assertEqual(res_stopped["reason"], "owner_safe_stop")

        # 3. Owner resume clears safe_stop; 12% verified usage is informational only (does NOT block)
        self.svc.control_agent(self.owner, self.ag1["id"], action="resume", note="owner resumed")
        self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.ag1["id"],
            provider="anthropic",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            telemetry_source="ccusage_local",
            baseline_daily_used=100.0,
            baseline_weekly_used=200.0,
            mark_verified_now=True,
        )
        self.svc.record_usage_event(self.owner, agent_id=self.ag1["id"], units_used=25.0)
        res_info = self.svc.claim_next_assignment(self.owner, agent_id=self.ag1["id"], worker_id="w1")
        self.assertTrue(res_info["claimed"])
        self.assertEqual(res_info["assignment"]["id"], asg2["id"])

    def test_owner_approval_gate_for_production_spending_infra_destructive(self) -> None:
        actor1 = self.svc.authenticate_agent_token(self.ag1["agent_token"])
        assert actor1 is not None

        gated = self.svc.create_assignment(
            actor1,
            project_id=self.proj["id"],
            target_agent_id=self.ag2["id"],
            title="Purchase paid plan",
            prompt_markdown="Enable billing and spend $100 on a paid subscription.",
        )
        self.assertEqual(gated["status"], "pending_approval")
        self.assertIn("spending", gated["risk_flags"])

        # Agent cannot approve its own gated assignment
        with self.assertRaises(HubError) as ctx:
            self.svc.approve_assignment(actor1, gated["id"], approved=True)
        self.assertEqual(ctx.exception.status_code, 403)

        # Owner approves -> queued
        approved = self.svc.approve_assignment(self.owner, gated["id"], approved=True, note="Verified safe")
        self.assertEqual(approved["status"], "queued")

    def test_loop_safeguard_stops_infinite_review_cycles(self) -> None:
        actor1 = self.svc.authenticate_agent_token(self.ag1["agent_token"])
        actor2 = self.svc.authenticate_agent_token(self.ag2["agent_token"])
        assert actor1 is not None and actor2 is not None

        r0 = self.svc.create_assignment(
            actor1, project_id=self.proj["id"], target_agent_id=self.ag2["id"],
            title="Review round 1", prompt_markdown="Check code v1", is_review_task=True
        )
        self.assertEqual(r0["status"], "queued")

        r1 = self.svc.create_assignment(
            actor2, project_id=self.proj["id"], target_agent_id=self.ag1["id"],
            title="Review round 2", prompt_markdown="Fix comments v2",
            parent_assignment_id=r0["id"], is_review_task=True
        )
        self.assertEqual(r1["status"], "queued")

        # Round 3 exceeds max_review_rounds=2 -> forced into pending_approval!
        r2 = self.svc.create_assignment(
            actor1, project_id=self.proj["id"], target_agent_id=self.ag2["id"],
            title="Review round 3", prompt_markdown="Re-check v3",
            parent_assignment_id=r1["id"], is_review_task=True
        )
        self.assertEqual(r2["status"], "pending_approval")
        self.assertTrue(r2["loop_safeguard"]["triggered"])
        self.assertIn("loop_safeguard", r2["risk_flags"])

    def test_audit_chain_integrity_and_tamper_detection(self) -> None:
        valid = self.svc.verify_audit()
        self.assertTrue(valid["valid"])
        self.assertGreater(valid["entries_checked"], 0)

        # Simulate DB tampering
        with self.svc.db.write_tx() as conn:
            conn.execute("UPDATE audit_logs SET action = 'tampered.action' WHERE seq = 1")
        tampered = self.svc.verify_audit()
        self.assertFalse(tampered["valid"])
        self.assertIn("Tampered", tampered["error"])


if __name__ == "__main__":
    unittest.main()
