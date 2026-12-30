"""Integration & regression tests for cloud-mode LaunchAgents, remote-hub watchdog,
multi-worker runner, and end-to-end ChatGPT MCP -> LocalWorker -> Report -> Events -> Feedback cycle
with multi-project isolation and 12% usage gate enforcement.
"""

from __future__ import annotations

import argparse
import os
import json
import plistlib
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from feravyx_hub.cli import cmd_workers_run
from feravyx_hub.config import HubConfig
from feravyx_hub.launchd import install_launchd_plists
from feravyx_hub.mcp_server import FeravyxMCP
from feravyx_hub.server import create_http_server
from feravyx_hub.services import Actor
from feravyx_hub.watchdog import run_watchdog_check
from feravyx_hub.worker import HTTPHubClient, LocalWorker



_local_copies = tempfile.TemporaryDirectory()
_env = mock.patch.dict(os.environ, {"FERAVYX_LOCAL_DIR": _local_copies.name})


def setUpModule() -> None:  # workers must never write test copies into the real ~/FERAVYX
    _env.start()


def tearDownModule() -> None:
    _env.stop()
    _local_copies.cleanup()


class CloudWorkersAndCycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.project_auto = self.root / "repo_automation"
        self.project_comm = self.root / "repo_commerce"
        self.project_auto.mkdir()
        self.project_comm.mkdir()
        self.cfg = HubConfig(
            host="127.0.0.1",
            port=0,
            allow_non_loopback=True,
            base_path="/agenthub",
            data_dir=self.root / "data",
            public_origin="https://feravyx.com",
            webauthn_rp_id="feravyx.com",
            require_passkey_auth=True,
        )
        self.server, self.app = create_http_server(self.cfg)
        self.service = self.app.service
        self.port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}/agenthub"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        owner_rec = self.service.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor(
            "owner",
            owner_rec["id"],
            "Feras",
            passkey_verified=True,
            step_up_verified_at=datetime.now(timezone.utc).isoformat(),
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_cloud_launchd_plists_valid_and_secret_free(self) -> None:
        target = self.root / "LaunchAgents"
        tok_file = self.root / "worker_tokens.json"
        tok_file.write_text('{"antigravity": {"token": "fvx_secret_must_not_appear_in_plist"}}', encoding="utf-8")
        res = install_launchd_plists(
            project_root=Path.cwd(),
            data_dir=self.cfg.data_dir,
            target_dir=target,
            dry_run=False,
            mode="cloud",
            hub_url="https://feravyx.com/agenthub",
            tokens_file=tok_file,
        )
        self.assertEqual(res["mode"], "cloud")
        self.assertEqual(
            set(res["files"].keys()),
            {"com.feravyx.workers", "com.feravyx.supervisor", "com.feravyx.watchdog"},
        )
        for label, path_str in res["files"].items():
            p = Path(path_str)
            self.assertTrue(p.exists(), label)
            raw = p.read_text(encoding="utf-8")
            self.assertNotIn("fvx_", raw)
            self.assertNotIn("Bearer", raw)
            parsed = plistlib.loads(p.read_bytes())
            self.assertEqual(parsed["Label"], label)
            self.assertTrue(parsed["RunAtLoad"])
            self.assertEqual(parsed["EnvironmentVariables"].get("PYTHONUNBUFFERED"), "1")

    def test_watchdog_remote_hub_does_not_kickstart_local_hub(self) -> None:
        alive = self.cfg.data_dir / "supervisor.alive"
        alive.write_text("ok", encoding="utf-8")
        kickstarted: list[str] = []
        report = run_watchdog_check(
            self.cfg,
            hub_url="https://feravyx.com/agenthub",
            health_check_fn=lambda _url: False,
            kickstart_fn=lambda lbl: (kickstarted.append(lbl) or True),
        )
        self.assertFalse(report.hub_healthy)
        self.assertTrue(report.supervisor_healthy)
        self.assertNotIn("com.feravyx.hub", kickstarted)
        self.assertIn("remote_hub_unreachable", report.actions_taken)

    def test_workers_run_once_against_live_http_hub(self) -> None:
        proj = self.service.create_project(
            self.owner,
            slug="automation",
            name="Automation",
            repo_path=str(self.project_auto),
        )
        agent = self.service.register_agent(
            self.owner,
            name="antigravity",
            display_name="Antigravity",
            adapter_type="simulated",
            capabilities=["code"],
        )
        self.service.grant_agent_to_project(self.owner, project_id=proj["id"], agent_id=agent["id"])
        tok_file = self.root / "worker_tokens.json"
        tok_file.write_text(
            json.dumps({
                "antigravity": {
                    "agent_id": agent["id"],
                    "adapter": "simulated",
                    "token": agent["agent_token"],
                }
            }),
            encoding="utf-8",
        )
        self.service.set_control_flag(self.owner, scope_key="global", flag_name="paused", active=True, note="migration pause")
        rc = cmd_workers_run(
            argparse.Namespace(
                hub_url=self.base_url,
                tokens_file=str(tok_file),
                poll_interval=30.0,
                repo_path=str(self.project_auto),
                once=True,
            )
        )
        self.assertEqual(rc, 0)
        agents = self.service.list_agents(self.owner)
        rec = next(a for a in agents if a["id"] == agent["id"])
        self.assertIsNotNone(rec["last_heartbeat_at"])

    def test_complete_mcp_assignment_worker_report_events_feedback_isolation_and_usage(self) -> None:
        proj_auto = self.service.create_project(
            self.owner,
            slug="automation",
            name="Automation",
            repo_path=str(self.project_auto),
        )
        proj_comm = self.service.create_project(
            self.owner,
            slug="commerce-ai",
            name="Commerce AI",
            repo_path=str(self.project_comm),
        )
        worker_ag = self.service.register_agent(
            self.owner,
            name="antigravity",
            display_name="Antigravity",
            adapter_type="simulated",
            capabilities=["code"],
        )
        verifier_c2 = self.service.register_agent(
            self.owner,
            name="claude_02",
            display_name="Claude 02",
            adapter_type="simulated",
            capabilities=["verify"],
        )
        planner_auto = self.service.register_agent(
            self.owner,
            name="chatgpt_automation",
            display_name="ChatGPT Automation",
            adapter_type="chatgpt_mcp",
            capabilities=["plan"],
        )
        planner_comm = self.service.register_agent(
            self.owner,
            name="chatgpt_commerce",
            display_name="ChatGPT Commerce",
            adapter_type="chatgpt_mcp",
            capabilities=["plan"],
        )
        for ag_id in (worker_ag["id"], verifier_c2["id"], planner_auto["id"]):
            self.service.grant_agent_to_project(self.owner, project_id=proj_auto["id"], agent_id=ag_id)
        self.service.grant_agent_to_project(self.owner, project_id=proj_comm["id"], agent_id=planner_comm["id"])

        # Configure metered usage policy: 1000 weekly units, 12% daily cap = 120 units/day
        self.service.configure_usage_policy(
            self.owner,
            agent_id=worker_ag["id"],
            provider="antigravity",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            unit="units",
            telemetry_source="owner_verified_manual",
            mark_verified_now=True,
        )
        self.service.record_usage_event(
            self.owner,
            agent_id=worker_ag["id"],
            units_used=50.0,
            unit="units",
            source="hub_measured",
        )

        mcp = FeravyxMCP(self.service, include_usage_schedule=True)
        auto_actor = self.service.authenticate_agent_token(planner_auto["agent_token"])
        comm_actor = self.service.authenticate_agent_token(planner_comm["agent_token"])
        assert auto_actor is not None and comm_actor is not None

        # 1. ChatGPT (automation) creates assignment via MCP
        created = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "feravyx_create_task",
                    "arguments": {
                        "project": "automation",
                        "agent": "antigravity",
                        "title": "Live cycle verification task",
                        "instructions": "Run verification and return structured report.",
                    },
                },
            },
            auto_actor,
        )
        self.assertFalse(created["result"].get("isError", False), created)
        task_payload = json.loads(created["result"]["content"][0]["text"])
        asg_id = task_payload["task"].get("task_id") or task_payload["task"]["id"]

        # 2. LocalWorker claims, executes, and submits report over real HTTP
        worker = LocalWorker(
            client=HTTPHubClient(self.base_url, worker_ag["agent_token"]),
            agent_id=worker_ag["id"],
            agent_name="antigravity",
            adapter_type="simulated",
            worker_id="antigravity-test-1",
            repo_path=str(self.project_auto),
            poll_interval=1.0,
        )
        claimed = worker.run_once()
        self.assertTrue(claimed["executed"], claimed)

        # 3. ChatGPT reads durable events + report + sends feedback to claude_02
        ev_resp = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "feravyx_get_events", "arguments": {"after_cursor": 0, "limit": 50}},
            },
            auto_actor,
        )
        self.assertFalse(ev_resp["result"].get("isError", False))
        events_data = json.loads(ev_resp["result"]["content"][0]["text"])
        event_types = {e["event_type"] for e in events_data["events"]}
        self.assertIn(
            "assignment.report_completed",
            event_types,
            f"events={events_data} asg={self.service.get_assignment(self.owner, asg_id)}",
        )

        rep_resp = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "feravyx_get_report", "arguments": {"task_id": asg_id}},
            },
            auto_actor,
        )
        self.assertFalse(rep_resp["result"].get("isError", False))
        rep_data = json.loads(rep_resp["result"]["content"][0]["text"])
        self.assertEqual(rep_data["task_status"], "completed")
        self.assertTrue(rep_data["reports"])

        fb_resp = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "feravyx_send_feedback",
                    "arguments": {
                        "task_id": asg_id,
                        "kind": "verification",
                        "agent": "claude_02",
                        "message": "Please independently verify the live cycle report.",
                    },
                },
            },
            auto_actor,
        )
        self.assertFalse(fb_resp["result"].get("isError", False), fb_resp)

        # 4. Multi-project isolation: commerce-ai client cannot see automation task or report
        comm_tasks = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "feravyx_list_tasks", "arguments": {}},
            },
            comm_actor,
        )
        comm_list = json.loads(comm_tasks["result"]["content"][0]["text"])
        self.assertEqual(comm_list["tasks"], [])

        comm_rep = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "feravyx_get_report", "arguments": {"task_id": asg_id}},
            },
            comm_actor,
        )
        self.assertTrue(comm_rep["result"].get("isError", False))

        # 5. Informational 12% usage notice: exceeding 12% does NOT automatically block execution
        #    (agents continue working unless owner explicitly stops them)
        self.service.record_usage_event(
            self.owner,
            agent_id=worker_ag["id"],
            units_used=75.0,
            unit="units",
            source="hub_measured",
        )
        second = mcp.handle(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "feravyx_create_task",
                    "arguments": {
                        "project": "automation",
                        "agent": "antigravity",
                        "title": "Continues after 12% informational notice",
                        "instructions": "Verify agents continue unless owner stops them.",
                    },
                },
            },
            auto_actor,
        )
        self.assertFalse(second["result"].get("isError", False))
        # Worker continues executing unless owner explicitly stops it
        cont_claim = worker.run_once()
        self.assertTrue(cont_claim["executed"], cont_claim)

    def test_supervisor_does_not_forward_bearer_on_cross_origin_redirect(self) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from feravyx_hub.supervisor import HubSupervisor

        requests: list[tuple[str, str | None]] = []

        class RedirectTarget(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                requests.append(("target", self.headers.get("Authorization")))
                self.send_response(200)
                self.end_headers()

        with ThreadingHTTPServer(("127.0.0.1", 0), RedirectTarget) as target:
            class Origin(BaseHTTPRequestHandler):
                def do_POST(self) -> None:
                    requests.append(("origin", self.headers.get("Authorization")))
                    self.rfile.read(int(self.headers["Content-Length"]))
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{target.server_port}/redirect")
                    self.end_headers()

            with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
                servers = (origin, target)
                threads = [threading.Thread(target=server.serve_forever, args=(0.01,)) for server in servers]
                for thread in threads:
                    thread.start()
                try:
                    supervisor = HubSupervisor(
                        HubConfig(data_dir=self.root / "redirect_fixture"),
                        remote_hub_url=f"http://127.0.0.1:{origin.server_port}",
                        remote_token="fixture-token",
                    )
                    supervisor.reconcile_once()
                finally:
                    for server in servers:
                        server.shutdown()
                    for thread in threads:
                        thread.join()
        self.assertEqual(requests, [("origin", "Bearer fixture-token")])

    def test_remote_supervisor_heartbeat_and_watchdog_stale_detection(self) -> None:
        import urllib.request
        from feravyx_hub.supervisor import HubSupervisor

        # Initially cloud Hub has no supervisor heartbeat -> /api/v1/health reports supervisor_stale=True
        with urllib.request.urlopen(f"{self.base_url}/api/v1/health", timeout=5) as resp:
            h1 = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(h1["supervisor_stale"])
        self.assertIsNone(h1["supervisor_heartbeat_age_seconds"])

        # Register a worker token and push remote supervisor heartbeat from local HubSupervisor
        worker_ag = self.service.register_agent(
            self.owner,
            name="antigravity_sup",
            display_name="Antigravity Sup",
            adapter_type="simulated",
        )
        local_cfg = HubConfig(data_dir=self.root / "local_sup_data")
        sup = HubSupervisor(
            local_cfg,
            remote_hub_url=self.base_url,
            remote_token=worker_ag["agent_token"],
        )
        sup.reconcile_once()

        # Now cloud Hub /api/v1/health reports supervisor_stale=False and fresh age <= 5s!
        with urllib.request.urlopen(f"{self.base_url}/api/v1/health", timeout=5) as resp:
            h2 = json.loads(resp.read().decode("utf-8"))
        self.assertFalse(h2["supervisor_stale"])
        self.assertIsNotNone(h2["supervisor_heartbeat_age_seconds"])
        self.assertLessEqual(h2["supervisor_heartbeat_age_seconds"], 5)

        # Verify remote watchdog catches stale cloud supervisor even if local supervisor.alive is fresh!
        with self.service.db.write_tx() as conn:
            conn.execute(
                "UPDATE supervisor_heartbeats SET last_heartbeat_at = '2020-01-01T00:00:00+00:00' WHERE component = 'supervisor'"
            )
        kickstarted: list[str] = []
        # Use a fake remote URL check via patching _fetch_hub_health
        import feravyx_hub.watchdog as wd_mod

        orig_fetch = wd_mod._fetch_hub_health
        try:
            wd_mod._fetch_hub_health = lambda _url: (True, {"status": "ok", "supervisor_stale": True})
            rep = run_watchdog_check(
                local_cfg,
                hub_url="https://feravyx.com/agenthub",
                kickstart_fn=lambda lbl: (kickstarted.append(lbl) or True),
            )
        finally:
            wd_mod._fetch_hub_health = orig_fetch
        self.assertTrue(rep.hub_healthy)
        self.assertFalse(rep.supervisor_healthy)
        self.assertIn("remote_supervisor_stale", rep.actions_taken)
        self.assertIn("com.feravyx.supervisor", kickstarted)


if __name__ == "__main__":
    unittest.main()
