"""Full acceptance cycle over a real local HTTP server, SQLite database and LocalWorker.

Owner assigns work -> Antigravity's worker claims, runs and reports -> the owner and the project team are
notified inside the Hub -> the owner chains an independent review -> Claude_02 reports -> the audit chain
is intact. Uses the simulated adapter, so it runs offline without spending any AI usage.
"""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from feravyx_hub.config import HubConfig
from feravyx_hub.server import create_http_server
from feravyx_hub.services import Actor
from feravyx_hub.worker import HTTPHubClient, LocalWorker

_local_copies = tempfile.TemporaryDirectory()
_env = mock.patch.dict(os.environ, {"FERAVYX_LOCAL_DIR": _local_copies.name})


def setUpModule() -> None:  # workers must never write test copies into the real ~/FERAVYX
    _env.start()


def tearDownModule() -> None:
    _env.stop()
    _local_copies.cleanup()


class AcceptanceCycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = HubConfig(
            host="127.0.0.1",
            port=0,  # Ephemeral free port
            data_dir=Path(self.tmp.name),
        )
        self.server, self.app = create_http_server(self.cfg)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        owner_rec = self.app.service.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", owner_rec["id"], "Feras")
        self.project = self.app.service.create_project(
            self.owner,
            slug="feravyx-hub",
            name="FERAVYX Agent Hub",
            repo_path=self.tmp.name,
        )
        self.antigravity = self.app.service.register_agent(
            self.owner,
            name="antigravity",
            display_name="Antigravity",
            adapter_type="simulated",
            execution_mode="simulated",
            verified_live=False,
        )
        self.claude_02 = self.app.service.register_agent(
            self.owner,
            name="claude_02",
            display_name="Claude_02",
            adapter_type="simulated",
            execution_mode="simulated",
            verified_live=False,
        )
        for ag in (self.antigravity, self.claude_02):
            self.app.service.grant_agent_to_project(
                self.owner, project_id=self.project["id"], agent_id=ag["id"]
            )
            self.app.service.configure_usage_policy(
                self.owner,
                agent_id=ag["id"],
                provider="test_metered",
                metering_mode="metered",
                weekly_quota_limit=50000.0,
                daily_allocation_pct=12.0,
                telemetry_source="owner_verified_manual",
                mark_verified_now=True,
            )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_full_acceptance_cycle(self) -> None:
        svc = self.app.service
        # 1. The owner assigns work to Antigravity and asks for the whole team to be told when it is done.
        asg1 = svc.create_assignment(
            self.owner,
            project_id=self.project["id"],
            target_agent_id=self.antigravity["id"],
            title="Implement core hub workflow",
            prompt_markdown="Implement the core workflow and upload structured verification results.",
            notify_on_complete={"recipient_type": "project_all"},
        )
        asg1_id = str(asg1["id"])

        # 2. Antigravity's worker claims, runs and reports, then attaches a file to its report.
        agy_client = HTTPHubClient(self.base_url, self.antigravity["agent_token"])
        agy_worker = LocalWorker(
            client=agy_client,
            agent_id=self.antigravity["id"],
            agent_name="antigravity",
            adapter_type="simulated",
            repo_path=self.tmp.name,
        )
        run1 = agy_worker.run_once()
        self.assertTrue(run1["executed"])
        self.assertEqual(run1["status"], "completed")
        report1 = run1["report"]
        self.assertEqual(report1["structured_result"]["execution_mode"], "simulated")
        uploaded = agy_client.upload_report_file(report1["id"], "execution_summary.txt", b"All local unit checks passed.")
        self.assertEqual(uploaded["original_filename"], "execution_summary.txt")

        # 3. The completion notice reaches the owner and every team member inside the Hub, once each.
        notif = report1["notification"]
        self.assertIsNotNone(notif)
        recipients = sorted(d["recipient_key"] for d in notif["deliveries"])
        self.assertEqual(
            recipients,
            sorted(["owner", f"agent:{self.antigravity['id']}", f"agent:{self.claude_02['id']}"]),
        )
        self.assertTrue(all(d["channel"] == "hub_inbox" and d["status"] == "delivered" for d in notif["deliveries"]))

        # 4. The owner chains an independent review by Claude_02.
        asg2 = svc.create_assignment(
            self.owner,
            project_id=self.project["id"],
            target_agent_id=self.claude_02["id"],
            title="Independent verification of Antigravity report",
            prompt_markdown=f"Independently verify Antigravity report `{report1['id']}` and test results.",
            parent_assignment_id=asg1_id,
            is_review_task=True,
        )
        asg2_full = svc.get_assignment(self.owner, str(asg2["id"]))
        self.assertEqual(asg2_full["parent_assignment_id"], asg1_id)
        self.assertEqual(asg2_full["review_round"], 1)
        self.assertEqual(asg2_full["chain_depth"], 1)

        # 5. Claude_02's worker runs the review and reports.
        c2_worker = LocalWorker(
            client=HTTPHubClient(self.base_url, self.claude_02["agent_token"]),
            agent_id=self.claude_02["id"],
            agent_name="claude_02",
            adapter_type="simulated",
        )
        run2 = c2_worker.run_once()
        self.assertTrue(run2["executed"])
        self.assertEqual(run2["status"], "completed")

        # 6. Every step is in the tamper-evident audit chain.
        audit_check = svc.verify_audit()
        self.assertTrue(audit_check["valid"])
        self.assertGreaterEqual(audit_check["entries_checked"], 10)


if __name__ == "__main__":
    unittest.main()
