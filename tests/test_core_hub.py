"""Core Hub tests: auth, agent-to-agent assignments, dependencies, atomic claiming, dedup, retries, cancel, notifications, reports."""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from feravyx_hub.config import HubConfig
from feravyx_hub.services import Actor, HubError, HubService


class CoreHubTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = HubConfig(data_dir=Path(self.tmp.name))
        self.svc = HubService(self.cfg)
        owner_rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", owner_rec["id"], "Feras")

        self.proj = self.svc.create_project(
            self.owner,
            slug="automation",
            name="FERAVYX Automation",
        )
        self.ag_a = self.svc.register_agent(
            self.owner,
            name="antigravity",
            display_name="Antigravity",
            adapter_type="simulated",
            execution_mode="simulated",
        )
        self.ag_b = self.svc.register_agent(
            self.owner,
            name="claude_02",
            display_name="Claude_02",
            adapter_type="simulated",
            execution_mode="simulated",
        )
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj["id"], agent_id=self.ag_a["id"])
        self.svc.grant_agent_to_project(self.owner, project_id=self.proj["id"], agent_id=self.ag_b["id"])

        for ag in (self.ag_a, self.ag_b):
            self.svc.configure_usage_policy(
                self.owner,
                agent_id=ag["id"],
                provider="test",
                metering_mode="metered",
                weekly_quota_limit=10000.0,
                daily_allocation_pct=12.0,
                telemetry_source="owner_verified_manual",
                mark_verified_now=True,
            )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_authorized_agent_creates_assignment_for_other_agent(self) -> None:
        actor_a = self.svc.authenticate_agent_token(self.ag_a["agent_token"])
        self.assertIsNotNone(actor_a)
        assert actor_a is not None

        asg = self.svc.create_assignment(
            actor_a,
            project_id=self.proj["id"],
            target_agent_id=self.ag_b["id"],
            title="Verify module X",
            prompt_markdown="Please run independent verification on module X.",
            is_review_task=True,
        )
        self.assertEqual(asg["status"], "queued")
        self.assertEqual(asg["created_by_id"], self.ag_a["id"])
        self.assertEqual(asg["target_agent_id"], self.ag_b["id"])

    def test_dependencies_and_atomic_concurrent_claim(self) -> None:
        a1 = self.svc.create_assignment(
            self.owner,
            project_id=self.proj["id"],
            target_agent_id=self.ag_a["id"],
            title="Task 1",
            prompt_markdown="Step 1",
        )
        a2 = self.svc.create_assignment(
            self.owner,
            project_id=self.proj["id"],
            target_agent_id=self.ag_b["id"],
            title="Task 2 (depends on Task 1)",
            prompt_markdown="Step 2",
            depends_on=[a1["id"]],
        )

        # Task 2 cannot be claimed before Task 1 completes
        claim_b_early = self.svc.claim_next_assignment(self.owner, agent_id=self.ag_b["id"], worker_id="w_b")
        self.assertFalse(claim_b_early["claimed"])

        # 8 threads race to claim Task 1 -> exactly 1 wins
        wins: list[str] = []
        lock = threading.Lock()

        def racer(idx: int) -> None:
            res = self.svc.claim_next_assignment(self.owner, agent_id=self.ag_a["id"], worker_id=f"w_{idx}")
            if res["claimed"]:
                with lock:
                    wins.append(f"w_{idx}")

        threads = [threading.Thread(target=racer, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(wins), 1)

        # Complete Task 1 via report -> Task 2 becomes claimable
        self.svc.start_assignment(self.owner, a1["id"], wins[0])
        rep = self.svc.submit_report(
            self.owner,
            assignment_id=a1["id"],
            status="completed",
            summary="Done",
            markdown_body="All good",
            git_ref={"branch": "main", "commit_sha": "abc1234"},
            structured_result={"ok": True},
        )
        up = self.svc.upload_report_file(
            self.owner,
            report_id=rep["id"],
            filename="../../evil/../result.log",
            content=b"test output ok",
            content_type="text/plain",
        )
        self.assertEqual(up["original_filename"], "result.log")

        claim_b = self.svc.claim_next_assignment(self.owner, agent_id=self.ag_b["id"], worker_id="w_b")
        self.assertTrue(claim_b["claimed"])
        self.assertEqual(claim_b["assignment"]["id"], a2["id"])

    def test_duplicate_prevention_retries_cancel_and_availability(self) -> None:
        first = self.svc.create_assignment(
            self.owner,
            project_id=self.proj["id"],
            target_agent_id=self.ag_a["id"],
            title="Idempotent task",
            prompt_markdown="Do once",
            idempotency_key="idem-001",
            max_retries=1,
        )
        second = self.svc.create_assignment(
            self.owner,
            project_id=self.proj["id"],
            target_agent_id=self.ag_a["id"],
            title="Idempotent task",
            prompt_markdown="Do once",
            idempotency_key="idem-001",
        )
        self.assertEqual(first["id"], second["id"])
        self.assertTrue(second["deduplicated"])

        # Pause agent -> cannot claim
        self.svc.heartbeat_agent(self.owner, self.ag_a["id"], status="paused")
        blocked = self.svc.claim_next_assignment(self.owner, agent_id=self.ag_a["id"], worker_id="w1")
        self.assertFalse(blocked["claimed"])
        self.assertEqual(blocked["reason"], "agent_paused")

        # Online -> claim -> fail -> retry scheduled -> cancel
        self.svc.heartbeat_agent(self.owner, self.ag_a["id"], status="online")
        claimed = self.svc.claim_next_assignment(self.owner, agent_id=self.ag_a["id"], worker_id="w1")
        self.assertTrue(claimed["claimed"])
        retried = self.svc.fail_assignment(
            self.owner, first["id"], worker_id="w1", error_message="transient error", retryable=True
        )
        self.assertEqual(retried["status"], "queued")
        self.assertEqual(retried["retry_count"], 1)

        cancelled = self.svc.cancel_assignment(self.owner, first["id"], reason="No longer needed")
        self.assertEqual(cancelled["status"], "cancelled")

    def test_notification_recipients_owner_agent_and_project_all(self) -> None:
        n_owner = self.svc.create_notification(
            self.owner, project_id=self.proj["id"], title="Owner only", body_markdown="Hi Feras", recipient_type="owner"
        )
        self.assertEqual([d["recipient_key"] for d in n_owner["deliveries"]], ["owner"])

        n_agent = self.svc.create_notification(
            self.owner,
            project_id=self.proj["id"],
            title="Agent only",
            body_markdown="Hi Claude_02",
            recipient_type="agent",
            recipient_agent_id=self.ag_b["id"],
        )
        self.assertEqual([d["recipient_key"] for d in n_agent["deliveries"]], [f"agent:{self.ag_b['id']}"])

        n_all = self.svc.create_notification(
            self.owner, project_id=self.proj["id"], title="Everyone", body_markdown="Broadcast", recipient_type="project_all"
        )
        keys = {d["recipient_key"] for d in n_all["deliveries"]}
        self.assertEqual(keys, {"owner", f"agent:{self.ag_a['id']}", f"agent:{self.ag_b['id']}"})


if __name__ == "__main__":
    unittest.main()
