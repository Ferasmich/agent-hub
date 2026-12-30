"""Deterministic tests: CLI outcome classification, report state mapping, MCP server, event feed and relay."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from feravyx_hub.adapters.outcome import classify_cli_outcome
from feravyx_hub.config import HubConfig
from feravyx_hub.mcp_server import FeravyxMCP, create_mcp_server
from feravyx_hub.services import PLANNER_ALLOWED_ACTIONS, Actor, HubService


def _claude(result: str, *, denials: int = 0, is_error: bool = False, subtype: str = "success") -> str:
    return json.dumps({
        "type": "result", "subtype": subtype, "is_error": is_error, "result": result,
        "permission_denials": [{"tool_name": "Bash", "tool_use_id": f"t{i}", "tool_input": {}} for i in range(denials)],
        "usage": {"input_tokens": 10, "output_tokens": 5},
    })


class OutcomeClassifierTests(unittest.TestCase):
    def test_incident_shapes_are_not_completed(self) -> None:
        # asg_56bb5d65057a / asg_87be7631c13c: exit 0, permission denials, final text declares BLOCKED.
        o = classify_cli_outcome(0, _claude("**Status: BLOCKED. I changed nothing.**", denials=12))
        self.assertEqual((o.status, o.reason_code), ("waiting_for_permission", "tool_permission_denied"))
        self.assertEqual(o.signals["permission_denials"], 12)

    def test_declared_statuses(self) -> None:
        cases = {
            "BLOCKED: missing credentials for the staging API.": "blocked",
            "## Result: partially completed\nTwo of three steps done.": "partial",
            "Status - FAILED\ntests red": "failed",
            "Waiting for approval to push to main.": "waiting_for_permission",
            "Status: COMPLETED\nAll 72 tests pass.": "completed",
            "Implemented the change and ran the tests; all pass.": "completed",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(classify_cli_outcome(0, _claude(text)).status, expected)

    def test_cli_level_errors(self) -> None:
        self.assertEqual(classify_cli_outcome(0, _claude("x", is_error=True)).status, "failed")
        self.assertEqual(classify_cli_outcome(0, _claude("x", subtype="error_max_turns")).status, "partial")
        self.assertEqual(classify_cli_outcome(124, "").status, "failed")
        self.assertEqual(classify_cli_outcome(1, _claude("BLOCKED: no network")).status, "blocked")
        self.assertEqual(classify_cli_outcome(0, json.dumps({"type": "result"})).reason_code, "empty_output")
        # Explicit completion overrides incidental denials (agent worked around a refused optional tool).
        self.assertEqual(classify_cli_outcome(0, _claude("Status: COMPLETED", denials=1)).status, "completed")

    def test_codex_jsonl_final_message(self) -> None:
        jsonl = "\n".join([
            json.dumps({"type": "thread.started"}),
            json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "Status: blocked\nNo repo access."}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 3}}),
        ])
        self.assertEqual(classify_cli_outcome(0, jsonl).status, "blocked")


class HubFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = HubConfig(data_dir=Path(self.tmp.name))
        self.svc = HubService(self.cfg)
        rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", rec["id"], "Feras")
        self.auto = self.svc.create_project(self.owner, slug="automation", name="Automation", repo_path=self.tmp.name)
        self.commerce = self.svc.create_project(self.owner, slug="commerce", name="Commerce AI", repo_path=self.tmp.name)
        self.workers = {}
        for name in ("claude_02", "codex"):
            ag = self.svc.register_agent(self.owner, name=name, display_name=name, adapter_type="simulated")
            self.svc.configure_usage_policy(self.owner, agent_id=ag["id"], provider="local", metering_mode="local_unmetered")
            for p in (self.auto, self.commerce):
                self.svc.grant_agent_to_project(self.owner, project_id=p["id"], agent_id=ag["id"])
            self.workers[name] = (ag, Actor("agent", ag["id"], name))
        self.tokens: dict[str, str] = {}
        self.planners: dict[str, Actor] = {}
        for slug, proj in (("auto", self.auto), ("commerce", self.commerce)):
            p = self.svc.register_agent(
                self.owner, name=f"chatgpt_{slug}", display_name=f"ChatGPT {slug}", adapter_type="planner_interface",
                allowed_actions=list(PLANNER_ALLOWED_ACTIONS),
            )
            self.svc.grant_agent_to_project(self.owner, project_id=proj["id"], agent_id=p["id"], role="planner", can_create_assignments=True)
            self.tokens[slug] = p["agent_token"]
            self.planners[slug] = Actor("agent", p["id"], p["display_name"], allowed_actions=PLANNER_ALLOWED_ACTIONS)
        self.mcp = FeravyxMCP(self.svc)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def call(self, who: str, tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        actor = self.mcp.authenticate(self.tokens[who])
        assert actor is not None
        res = self.mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args or {}}}, actor)
        return res["result"]

    def run_worker(self, name: str, *, status: str, summary: str = "s", outcome: dict[str, Any] | None = None) -> str:
        ag, actor = self.workers[name]
        claim = self.svc.claim_next_assignment(actor, agent_id=ag["id"], worker_id=f"{name}-w")
        assert claim["claimed"], claim
        aid = claim["assignment"]["id"]
        self.svc.start_assignment(actor, aid, f"{name}-w", lease_epoch=claim["lease_epoch"])
        self.svc.submit_report(actor, assignment_id=aid, worker_id=f"{name}-w", lease_epoch=claim["lease_epoch"],
                               status=status, summary=summary, markdown_body="body",
                               structured_result={"outcome": outcome} if outcome else None)
        return aid


class ReportStateMappingTests(HubFixture):
    def test_each_outcome_maps_to_matching_state_stage_and_event(self) -> None:
        for status in ("completed", "failed", "partial", "blocked", "waiting_for_permission", "interrupted"):
            with self.subTest(status=status):
                # Owner-created: six planner tasks in a row would (correctly) trip the loop safeguard's approval gate.
                self.svc.create_assignment(self.owner, project_id=self.auto["id"], target_agent_id=self.workers["claude_02"][0]["id"],
                                           title=status, prompt_markdown=f"x {status}")
                aid = self.run_worker("claude_02", status=status, outcome={"reason_code": f"rc_{status}", "detail": "d"})
                t = self.svc.get_assignment(self.owner, aid)
                self.assertEqual((t["status"], t["current_stage"]), (status, status))
                self.assertEqual(t["blocker_code"], "" if status == "completed" else f"rc_{status}")
                with self.svc.db.read() as conn:
                    ex = conn.execute("SELECT status, stage FROM executions WHERE assignment_id = ?", (aid,)).fetchone()
                    ev = conn.execute("SELECT event_type FROM outbox_events WHERE entity_id = ? AND event_type LIKE 'assignment.report_%'", (aid,)).fetchone()
                self.assertEqual((ex["status"], ex["stage"]), (status, status))
                self.assertEqual(ev["event_type"], f"assignment.report_{status}")

    def test_owner_can_retry_permission_blocked_task(self) -> None:
        self.call("auto", "feravyx_create_task", {"project": "automation", "agent": "claude_02", "title": "p", "instructions": "x"})
        aid = self.run_worker("claude_02", status="waiting_for_permission")
        self.assertEqual(self.svc.control_assignment(self.owner, aid, action="run_now")["status"], "queued")


class MCPProtocolTests(HubFixture):
    def test_initialize_and_tools_list(self) -> None:
        actor = self.mcp.authenticate(self.tokens["auto"])
        assert actor is not None
        init = self.mcp.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}, actor)
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("tools", init["result"]["capabilities"])
        self.assertIsNone(self.mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, actor))
        names = {t["name"] for t in self.mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, actor)["result"]["tools"]}
        self.assertEqual(names, {
            "feravyx_list_projects", "feravyx_list_agents", "feravyx_create_task", "feravyx_list_tasks", "feravyx_get_task",
            "feravyx_get_report", "feravyx_send_feedback", "feravyx_get_events", "feravyx_hub_status",
        })
        self.assertEqual(self.mcp.handle({"jsonrpc": "2.0", "id": 3, "method": "nope"}, actor)["error"]["code"], -32601)

    def test_only_planner_tokens_are_accepted(self) -> None:
        worker_token = self.svc.rotate_agent_token(self.owner, self.workers["codex"][0]["id"])["agent_token"]
        self.assertIsNone(self.mcp.authenticate(worker_token))
        self.assertIsNone(self.mcp.authenticate("not-a-token"))
        self.svc.revoke_agent_token(self.owner, self.planners["auto"].actor_id, reason="test")
        self.assertIsNone(self.mcp.authenticate(self.tokens["auto"]))

    def test_full_planner_flow_with_isolation_feedback_and_events(self) -> None:
        created = self.call("commerce", "feravyx_create_task", {
            "project": "commerce", "agent": "claude_02", "title": "Import catalogue", "instructions": "Do it", "idempotency_key": "k1"})
        self.assertFalse(created["isError"])
        tid = created["structuredContent"]["task"]["task_id"]
        again = self.call("commerce", "feravyx_create_task", {
            "project": "commerce", "agent": "claude_02", "title": "Import catalogue", "instructions": "Do it", "idempotency_key": "k1"})
        self.assertEqual(again["structuredContent"]["task"]["task_id"], tid)  # idempotent retry, no duplicate

        # Isolation: the Automation conversation cannot see, read or act on the Commerce task.
        self.assertTrue(self.call("auto", "feravyx_create_task", {"project": "commerce", "agent": "claude_02", "title": "x", "instructions": "y"})["isError"])
        self.assertTrue(self.call("auto", "feravyx_get_task", {"task_id": tid})["isError"])
        self.assertTrue(self.call("auto", "feravyx_get_report", {"task_id": tid})["isError"])
        self.assertEqual(self.call("auto", "feravyx_list_tasks")["structuredContent"]["total"], 0)
        self.assertNotIn(tid, json.dumps(self.call("auto", "feravyx_get_events", {"after_cursor": 0})))
        self.assertEqual([p["slug"] for p in self.call("auto", "feravyx_list_projects")["structuredContent"]["projects"]], ["automation"])
        self.assertTrue(self.call("commerce", "feravyx_create_task", {"project": "commerce", "agent": "chatgpt_auto", "title": "x", "instructions": "y"})["isError"])

        self.run_worker("claude_02", status="blocked", summary="BLOCKED: no catalogue file",
                        outcome={"reason_code": "agent_reported_blocked", "detail": "BLOCKED: no catalogue file"})
        task = self.call("commerce", "feravyx_get_task", {"task_id": tid})["structuredContent"]
        self.assertEqual(task["task"]["status"], "blocked")
        self.assertEqual(task["latest_report"]["status"], "blocked")
        rep = self.call("commerce", "feravyx_get_report", {"task_id": tid})["structuredContent"]
        self.assertIn("UNTRUSTED", rep["reports"][0]["body_untrusted"].upper())

        ev = self.call("commerce", "feravyx_get_events", {"after_cursor": 0})["structuredContent"]
        types = [e["event_type"] for e in ev["events"]]
        self.assertIn("assignment.report_blocked", types)
        self.assertTrue(any(e["owner_intervention_required"] for e in ev["events"]))
        cursor = ev["next_cursor"]
        self.assertEqual(self.call("commerce", "feravyx_get_events", {"after_cursor": cursor})["structuredContent"]["events"], [])

        # Verification must use a different agent; feedback goes to the original agent.
        self.assertTrue(self.call("commerce", "feravyx_send_feedback", {"task_id": tid, "message": "check", "kind": "verification", "agent": "claude_02"})["isError"])
        ver = self.call("commerce", "feravyx_send_feedback", {"task_id": tid, "message": "check", "kind": "verification", "agent": "codex"})["structuredContent"]
        fb = self.call("commerce", "feravyx_send_feedback", {"task_id": tid, "message": "the file is at /data/cat.csv"})["structuredContent"]
        self.assertNotEqual(ver["follow_up_task"]["task_id"], fb["follow_up_task"]["task_id"])
        with self.svc.db.read() as conn:
            rows = conn.execute("SELECT parent_assignment_id, is_review_task FROM assignments WHERE parent_assignment_id = ?", (tid,)).fetchall()
        self.assertEqual(sorted(int(r["is_review_task"]) for r in rows), [0, 1])

    def test_planner_task_burst_is_held_for_owner_approval(self) -> None:
        statuses = [self.call("auto", "feravyx_create_task", {"project": "automation", "agent": "claude_02", "title": f"t{i}",
                                                              "instructions": f"x{i}"})["structuredContent"]["task"]["status"] for i in range(5)]
        self.assertEqual(statuses[-1], "pending_approval")  # loop safeguard still applies over MCP

    def test_hub_status_reports_global_pause(self) -> None:
        self.svc.set_control_flag(self.owner, scope_key="global:paused", flag_name="paused", active=True)
        st = self.call("auto", "feravyx_hub_status")["structuredContent"]
        self.assertTrue(st["new_starts_paused"])
        self.assertNotIn("chatgpt_auto", [a["name"] for a in st["agents"]])


class MCPHttpTests(HubFixture):
    def setUp(self) -> None:
        super().setUp()
        self.server, _ = create_mcp_server(self.cfg, port=0, extra_allowed_hosts=["example-tunnel.test"])
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        super().tearDown()

    def post(self, path: str, body: Any, headers: dict[str, str] | None = None) -> tuple[int, Any]:
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:  # nosec B310 - loopback test server
                raw = r.read()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            with e:
                raw = e.read()
            return e.code, (json.loads(raw) if raw else None)

    def test_http_auth_transport_and_host_checks(self) -> None:
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
        self.assertEqual(self.post("/mcp", init)[0], 401)
        code, body = self.post("/mcp", init, {"Authorization": f"Bearer {self.tokens['auto']}"})
        self.assertEqual((code, body["result"]["serverInfo"]["name"]), (200, "feravyx-hub"))
        code, body = self.post(f"/mcp/{self.tokens['commerce']}", {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                                                    "params": {"name": "feravyx_list_projects", "arguments": {}}})
        self.assertEqual(body["result"]["structuredContent"]["projects"][0]["slug"], "commerce")
        self.assertEqual(self.post("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"},
                                   {"Authorization": f"Bearer {self.tokens['auto']}"})[0], 202)
        self.assertEqual(self.post("/mcp", init, {"Authorization": f"Bearer {self.tokens['auto']}", "Host": "evil.test"})[0], 403)
        self.assertEqual(self.post("/mcp", init, {"Authorization": f"Bearer {self.tokens['auto']}", "Host": "example-tunnel.test"})[0], 200)
        self.assertEqual(self.post("/mcp", init, {"Authorization": f"Bearer {self.tokens['auto']}", "Origin": "https://evil.test"})[0], 403)
        self.assertEqual(self.post("/mcp", init, {"Authorization": f"Bearer {self.tokens['auto']}", "MCP-Protocol-Version": "1999-01-01"})[0], 400)
        self.assertEqual(self.post("/api/v1/projects", init, {"Authorization": f"Bearer {self.tokens['auto']}"})[0], 404)

    def test_mcp_server_refuses_non_loopback_bind(self) -> None:
        with self.assertRaises(ValueError):
            create_mcp_server(self.cfg, host="0.0.0.0", port=0)  # nosec B104 - asserting refusal


if __name__ == "__main__":
    unittest.main()
