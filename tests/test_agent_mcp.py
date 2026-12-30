"""Agent connector for desktop apps: claim, resume, report, lease renewal, identity file rules."""

from __future__ import annotations

import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from feravyx_hub.agent_mcp import AgentConnector, load_identity, serve


class _Client:
    def __init__(self, queue: list[dict[str, Any]]) -> None:
        self.queue = queue
        self.started: list[str] = []
        self.renewed = 0
        self.reports: list[tuple[str, dict[str, Any]]] = []
        self.heartbeats: list[str] = []

    def heartbeat(self, agent_id: str, status: str = "online") -> dict[str, Any]:
        self.heartbeats.append(status)
        return {}

    def claim_next(self, agent_id: str, worker_id: str) -> dict[str, Any]:
        if not self.queue:
            return {"claimed": False}
        return {"claimed": True, "assignment": self.queue.pop(0)}

    def start_assignment(self, assignment_id: str, worker_id: str) -> dict[str, Any]:
        self.started.append(worker_id)
        return {}

    def renew_lease(self, assignment_id: str, worker_id: str) -> dict[str, Any]:
        self.renewed += 1
        return {}

    def submit_report(self, assignment_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.reports.append((assignment_id, payload))
        return {"id": "rep_1"}


def _asg() -> dict[str, Any]:
    return {"id": "asg_1", "title": "Check", "project_id": "prj", "prompt_markdown": "Do X.", "project_preamble": "Rules\n---\n", "approved_repo_path": "/tmp/w"}


class AgentConnectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"FERAVYX_LOCAL_DIR": self.tmp.name})
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        self.tmp.cleanup()

    def test_claim_resume_report_and_empty(self) -> None:
        client = _Client([_asg()])
        c = AgentConnector(client, agent_id="agt", agent_name="claude_01", renew_every=0.05)
        first = c.next_instruction()
        self.assertEqual(first["instruction"], "Rules\n---\nDo X.")
        self.assertEqual(client.started, ["claude_01-desktop"])
        self.assertEqual(client.heartbeats, ["online"])  # each check shows the owner when the app last checked in
        self.assertTrue(c.next_instruction()["resumed"])
        time.sleep(0.2)
        self.assertGreaterEqual(client.renewed, 1)
        with self.assertRaises(Exception):
            c.submit_report({"assignment_id": "asg_other", "status": "completed", "summary": "s", "report_markdown": "b"})
        with self.assertRaises(Exception):
            c.submit_report({"assignment_id": "asg_1", "status": "done", "summary": "s", "report_markdown": "b"})
        res = c.submit_report({"assignment_id": "asg_1", "status": "completed", "summary": "All good", "report_markdown": "Body"})
        self.assertTrue(res["sent"])
        self.assertEqual(client.reports[0][1]["status"], "completed")
        renewed = client.renewed
        time.sleep(0.2)
        self.assertEqual(client.renewed, renewed, "renewal must stop after the report")
        self.assertIsNone(c.next_instruction()["instruction"])
        self.assertEqual(len(list((Path(self.tmp.name) / "claude_01" / "reports").glob("*.md"))), 1)

    def test_stdio_protocol(self) -> None:
        c = AgentConnector(_Client([]), agent_id="agt", agent_name="claude_01")
        lines = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "feravyx_next_instruction", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope", "arguments": {}}},
        ]
        out = io.StringIO()
        serve(c, io.StringIO("\n".join(json.dumps(x) for x in lines) + "\nnot json\n"), out, io.StringIO())
        replies = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual([r.get("id") for r in replies], [1, 2, 3, 4, None])
        self.assertEqual(len(replies[1]["result"]["tools"]), 3)
        self.assertIsNone(replies[2]["result"]["structuredContent"]["instruction"])
        self.assertTrue(replies[3]["result"]["isError"])
        self.assertEqual(replies[4]["error"]["code"], -32700)

    def test_identity_file_must_be_private_and_complete(self) -> None:
        p = Path(self.tmp.name) / "id.json"
        p.write_text(json.dumps({"hub_url": "http://127.0.0.1:1", "agent_id": "a", "agent_name": "n", "token": "t"}))
        p.chmod(0o644)
        with self.assertRaises(ValueError):
            load_identity(str(p))
        p.chmod(0o600)
        self.assertEqual(load_identity(str(p))["agent_name"], "n")
        p.write_text(json.dumps({"hub_url": "x"}))
        with self.assertRaises(ValueError):
            load_identity(str(p))


if __name__ == "__main__":
    unittest.main()
