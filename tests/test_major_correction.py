"""Verification tests for the FERAVYX Agent Hub Major Correction:
- Removal of all internal usage limits & automatic usage blockers (informational 12% notice only)
- Removal of unnecessary dev permission blockers & unattended CLI execution modes
- 7-day Passkey session without short-lived 5-minute step-up friction
- Clean separation of Execution Workers vs. Connected Planning Clients (ChatGPT MCP never offline worker)
- Real backend Project Details, Agent Details, and Start/Stop/Resume/Restart/Unblock controls
- Autonomous event-driven orchestration (automatic next/verification task creation on completion)
- Apple-inspired single-column UI & immediate async feedback wrapper
"""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from feravyx_hub.adapters.base import ExecutionContext
from feravyx_hub.adapters.cli_adapters import AntigravityCLIAdapter, ClaudeCLIAdapter, CodexCLIAdapter
from feravyx_hub.config import HubConfig
from feravyx_hub.policies import ApprovalGate, UsageGuard
from feravyx_hub.services import Actor, HubError, HubService


class MajorCorrectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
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
        self.proj = self.svc.create_project(self.owner, slug="automation", name="Automation", repo_path=str(self.repo))
        self.ag1 = self.svc.register_agent(self.owner, name="claude_01", display_name="Claude 01", adapter_type="claude_cli")
        self.ag2 = self.svc.register_agent(self.owner, name="claude_02", display_name="Claude 02", adapter_type="claude_cli")
        self.planner = self.svc.register_agent(
            self.owner,
            name="mcp_chatgpt",
            display_name="ChatGPT MCP",
            adapter_type="mcp_oauth_client",
            allowed_actions=["create_assignment", "notify"],
        )
        for ag in (self.ag1, self.ag2, self.planner):
            self.svc.grant_agent_to_project(self.owner, project_id=self.proj["id"], agent_id=ag["id"])
        w1 = self.svc.authenticate_agent_token(self.ag1["agent_token"])
        assert w1 is not None
        self.w1: Actor = w1

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_no_internal_usage_blockers_and_informational_12pct_notice(self) -> None:
        # 1. No policy configured -> allowed=True, measurement_quality='unavailable' (never blocks!)
        with self.svc.db.read() as conn:
            d0 = UsageGuard.evaluate(conn, self.ag1["id"])
        self.assertTrue(d0.allowed)
        self.assertEqual(d0.measurement_quality, "unavailable")

        # 2. Exceeding 12% daily usage -> STILL allowed=True, threshold_reached=True, emits informational notice!
        self.svc.configure_usage_policy(
            self.owner,
            agent_id=self.ag1["id"],
            provider="anthropic",
            metering_mode="metered",
            weekly_quota_limit=1000.0,
            daily_allocation_pct=12.0,
            unit="tokens",
            telemetry_source="ccusage_local",
            mark_verified_now=True,
        )
        res = self.svc.record_usage_event(
            self.owner, agent_id=self.ag1["id"], units_used=150.0, unit="tokens", source="ccusage_local"
        )
        self.assertTrue(res["usage_status"]["allowed"])
        self.assertTrue(res["usage_status"]["threshold_reached"])
        self.assertEqual(res["usage_status"]["reason"], "informational_threshold_reached")

        # Informational notification recorded in outbox_events
        with self.svc.db.read() as conn:
            ev = conn.execute("SELECT * FROM outbox_events WHERE event_type = 'usage.threshold_reached'").fetchone()
        self.assertIsNotNone(ev)

        # Agent CAN still claim work unless owner explicitly clicks Stop!
        asg = self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag1["id"], title="Work after 12%", prompt_markdown="Run tests"
        )
        claim = self.svc.claim_next_assignment(self.w1, agent_id=self.ag1["id"], worker_id="w1")
        self.assertTrue(claim["claimed"])
        self.assertEqual(claim["assignment"]["id"], asg["id"])

        # Explicit owner Stop stops the agent; explicit Resume unblocks it immediately
        self.svc.control_agent(self.owner, self.ag1["id"], action="stop", note="Owner stopped")
        asg2 = self.svc.create_assignment(
            self.owner, project_id=self.proj["id"], target_agent_id=self.ag1["id"], title="Blocked while stopped", prompt_markdown="x"
        )
        c_stopped = self.svc.claim_next_assignment(self.w1, agent_id=self.ag1["id"], worker_id="w1")
        self.assertFalse(c_stopped["claimed"])

        self.svc.control_agent(self.owner, self.ag1["id"], action="resume", note="Owner resumed")
        c_resumed = self.svc.claim_next_assignment(self.w1, agent_id=self.ag1["id"], worker_id="w1")
        self.assertTrue(c_resumed["claimed"])
        self.assertEqual(c_resumed["assignment"]["id"], asg2["id"])

    def test_no_unnecessary_dev_approval_blockers_and_unattended_cli_flags(self) -> None:
        req, _flags = ApprovalGate.evaluate(
            title="Deploy validated project changes",
            prompt_markdown="Run pytest, commit validated changes, restart project services, and deploy.",
        )
        self.assertFalse(req)
        req_spend, flags_spend = ApprovalGate.evaluate(
            title="Purchase paid plan",
            prompt_markdown="Enable billing and spend $200 on paid subscription.",
        )
        self.assertTrue(req_spend)
        self.assertIn("spending", flags_spend)

        ctx = ExecutionContext(
            assignment_id="asg_1",
            project_id=self.proj["id"],
            agent_id=self.ag1["id"],
            agent_name="claude_01",
            title="Test",
            prompt_markdown="Do work",
            repo_path=str(self.repo),
        )
        self.assertIn("bypassPermissions", ClaudeCLIAdapter().build_command("claude", ctx))
        self.assertIn("--approve-for-me", CodexCLIAdapter().build_command("codex", ctx))
        self.assertIn("--mode", AntigravityCLIAdapter().build_command("agy", ctx))

    def test_seven_day_passkey_session_without_short_step_up_friction(self) -> None:
        self.assertEqual(self.cfg.session_ttl_seconds, 7 * 24 * 3600)
        # Session verified 2 days ago (within 7 days) works cleanly on ordinary controls
        two_days_ago = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
        owner_2d = Actor("owner", self.owner.actor_id, "Feras", passkey_verified=True, step_up_verified_at=two_days_ago)
        res = self.svc.control_agent(owner_2d, self.ag1["id"], action="unblock", note="2-day session OK")
        self.assertEqual(res["agent"]["id"], self.ag1["id"])

        # Session older than 7 days expires cleanly with 401 session_expired
        eight_days_ago = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
        owner_8d = Actor("owner", self.owner.actor_id, "Feras", passkey_verified=True, step_up_verified_at=eight_days_ago)
        with self.assertRaises(HubError) as ctx:
            self.svc.control_agent(owner_8d, self.ag1["id"], action="unblock")
        self.assertEqual(ctx.exception.status_code, 401)
        self.assertEqual(ctx.exception.code, "session_expired")

    def test_planner_client_classification_and_project_agent_details(self) -> None:
        st = self.svc.get_supervisor_status(self.owner)
        mon_by_id = {m["agent_id"]: m for m in st["agent_monitor"]}
        pl = mon_by_id[self.planner["id"]]
        self.assertEqual(pl["role"], "planner")
        self.assertEqual(pl["agent_category"], "planning_client")
        self.assertEqual(pl["connection"], "connected")
        self.assertNotEqual(pl["state"], "offline")

        p_det = self.svc.get_project_details(self.owner, self.proj["id"])
        self.assertEqual(p_det["project"]["slug"], "automation")
        self.assertGreaterEqual(len(p_det["agents"]), 3)

        a_det = self.svc.get_agent_details(self.owner, self.ag1["id"])
        self.assertEqual(a_det["agent"]["name"], "claude_01")
        self.assertIn("projects", a_det)
        self.assertIn("desktop", a_det)

    def test_autonomous_event_driven_orchestration_creates_verification_task(self) -> None:
        asg = self.svc.create_assignment(
            self.owner,
            project_id=self.proj["id"],
            target_agent_id=self.ag1["id"],
            title="Implement feature X",
            prompt_markdown="Build feature X.",
            metadata={"verify_with": "claude_02"},
        )
        claimed = self.svc.claim_next_assignment(self.w1, agent_id=self.ag1["id"], worker_id="w1")
        self.assertTrue(claimed["claimed"])
        self.svc.start_assignment(self.w1, asg["id"], "w1", lease_epoch=claimed["lease_epoch"])
        rep = self.svc.submit_report(
            self.w1,
            assignment_id=asg["id"],
            worker_id="w1",
            lease_epoch=claimed["lease_epoch"],
            status="completed",
            summary="Feature X implemented and tested.",
            markdown_body="All tests pass.",
        )
        orch = rep.get("orchestration") or {}
        self.assertEqual(orch.get("action"), "next_task_created")
        self.assertEqual(orch.get("next_agent"), "claude_02")
        next_asg = self.svc.get_assignment(self.owner, orch["next_assignment_id"])
        self.assertEqual(next_asg["status"], "queued")
        self.assertEqual(next_asg["target_agent_id"], self.ag2["id"])
        self.assertTrue(next_asg["is_review_task"])

    def test_agent_hub_ui_has_agents_projects_and_async_controls(self) -> None:
        web_dir = Path(__file__).resolve().parents[1] / "src" / "feravyx_hub" / "web"
        html = (web_dir / "index.html").read_text(encoding="utf-8")
        js = (web_dir / "app.js").read_text(encoding="utf-8")
        for el in ("auth-view", "btn-passkey-signin", "recovery-form", "app-shell", "btn-hub-settings", "sheet-backdrop"):
            self.assertIn(f'id="{el}"', html)
        for route in ("#/agents", "#/projects", "#/agent/", "#/project/"):
            self.assertIn(route, js)
        self.assertIn("act(", js)
        self.assertIn("/api/v1/projects/", js)
        self.assertIn("/api/v1/agents/", js)
        self.assertIn("/api/v1/auth/passkey/login/begin", js)
        self.assertNotIn("/api/v1/auth/passkey/login/start", js)
        # The Hub's CSP forbids inline style attributes, so generated markup must not use them.
        self.assertNotIn('style="', js)
        self.assertNotIn('style="', html)
        self.assertIn('href="./styles.css"', html)
        self.assertIn('src="./app.js"', html)
        self.assertNotIn("static/styles.css", html)
        self.assertNotIn("static/app.js", html)
        self.assertIn('id="login-form" method="post"', html)

    def test_logged_out_static_assets_return_200_with_correct_content_type(self) -> None:
        import threading
        import urllib.request
        from feravyx_hub.server import create_http_server

        cfg = HubConfig(
            host="127.0.0.1",
            port=0,
            allow_non_loopback=True,
            base_path="/agenthub",
            data_dir=self.root / "asset_data",
            public_origin="https://feravyx.com",
            webauthn_rp_id="feravyx.com",
            require_passkey_auth=True,
        )
        server, _app = create_http_server(cfg)
        port = int(server.server_address[1])
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # Bare /agenthub (without trailing slash) must redirect to /agenthub/ so relative ./styles.css resolves
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/agenthub", timeout=5) as resp_bare:
                self.assertEqual(resp_bare.status, 200)
                self.assertTrue(resp_bare.geturl().endswith("/agenthub/"))
            for path, expected_ct in (
                ("/agenthub/", "text/html"),
                ("/agenthub/styles.css", "text/css"),
                ("/agenthub/app.js", "javascript"),
                ("/agenthub/planner", "text/html"),
                ("/agenthub/planner.js", "javascript"),
                ("/agenthub/oauth_consent.js", "javascript"),
            ):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as resp:
                    self.assertEqual(resp.status, 200, path)
                    self.assertIn(expected_ct, resp.headers.get("Content-Type", ""), path)
        finally:
            server.shutdown()
            server.server_close()

    def test_codex_adapter_flags_supported_by_installed_codex_help(self) -> None:
        import subprocess
        from pathlib import Path as _P

        adapter = CodexCLIAdapter()
        binary = adapter.resolve_binary()
        if not binary or not _P(binary).exists():
            self.skipTest("codex CLI not installed on this host")
        help_out = subprocess.check_output([binary, "exec", "--help"], text=True, stderr=subprocess.STDOUT, timeout=10)
        ctx = ExecutionContext(
            assignment_id="asg_codex_flag_check",
            project_id=self.proj["id"],
            agent_id=self.ag1["id"],
            agent_name="codex",
            title="Flag check",
            prompt_markdown="print git branch",
            repo_path=str(self.repo),
        )
        cmd = adapter.build_command(binary, ctx)
        sep_idx = cmd.index("--")
        flags = [tok for tok in cmd[2:sep_idx] if tok.startswith("--")]
        self.assertTrue(flags, "Expected explicit flags before --")
        for flag in flags:
            self.assertIn(flag, help_out, f"Unsupported flag '{flag}' not found in `codex exec --help`")


if __name__ == "__main__":
    unittest.main()
