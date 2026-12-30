"""Project settings: responsible agent, team, instructions, approvals, status gating, delete, local copies."""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast
from unittest import mock

from feravyx_hub.adapters import AdapterRegistry, AgentAdapter, ExecutionContext, ExecutionResult
from feravyx_hub.config import HubConfig
from feravyx_hub.services import Actor, HubError, HubService, build_project_preamble
from feravyx_hub.worker import LocalWorker


class ProjectSettingsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.svc = HubService(HubConfig(data_dir=Path(self.tmp.name)))
        rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", rec["id"], "Feras")
        self.lead = self.svc.register_agent(self.owner, name="claude_02", display_name="Claude_02", adapter_type="simulated")
        self.dev = self.svc.register_agent(self.owner, name="claude_01", display_name="Claude_01", adapter_type="simulated")
        self.other = self.svc.register_agent(self.owner, name="codex", display_name="Codex", adapter_type="simulated")
        for a in (self.lead, self.dev, self.other):
            self.svc.configure_usage_policy(self.owner, agent_id=a["id"], provider="local", metering_mode="local_unmetered")
        self.proj = self.svc.create_project(
            self.owner,
            slug="",
            name="Agent Hub",
            repo_path=self.tmp.name,
            settings={
                "lead_agent_id": self.lead["id"],
                "owner_instruction": "Never post to GitHub.",
                "lead_instruction": "Plan small steps.",
                "work_order": [{"label": "Verify", "agent_id": self.dev["id"]}],
                "approvals": {"github": False},
            },
            member_ids=[self.dev["id"]],
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _members(self) -> dict[str, str]:
        return {m["agent_id"]: m["role"] for m in self.svc.get_project(self.owner, self.proj["id"])["members"]}

    def test_create_stores_settings_and_adds_lead_to_team(self) -> None:
        p = self.svc.get_project(self.owner, self.proj["id"])
        self.assertEqual(p["slug"], "agent-hub")
        self.assertEqual(p["settings"]["lead_agent_id"], self.lead["id"])
        self.assertEqual(p["settings"]["approvals"], {"deploy": True, "github": False, "paid": True, "delete": True, "secrets": True})
        self.assertEqual(self._members(), {self.lead["id"]: "lead", self.dev["id"]: "contributor"})

    def test_update_team_lead_and_work_order(self) -> None:
        self.svc.update_project(
            self.owner,
            self.proj["id"],
            name="Renamed",
            status="paused",
            member_ids=[self.other["id"]],
            settings={"lead_agent_id": self.other["id"], "work_order": [{"label": "Build", "agent_id": self.dev["id"]}]},
        )
        p = self.svc.get_project(self.owner, self.proj["id"])
        self.assertEqual((p["name"], p["status"]), ("Renamed", "paused"))
        self.assertEqual(self._members(), {self.other["id"]: "lead"})
        # A step owned by someone who left the team falls back to the responsible agent.
        self.assertEqual(p["settings"]["work_order"], [{"label": "Build", "agent_id": self.other["id"]}])

    def test_invalid_updates_are_refused(self) -> None:
        with self.assertRaises(HubError):
            self.svc.update_project(self.owner, self.proj["id"], status="archived")
        with self.assertRaises(HubError):
            self.svc.update_project(self.owner, self.proj["id"], member_ids=["agt_unknown"])
        with self.assertRaises(HubError):
            self.svc.update_project(self.owner, self.proj["id"], name="  ")
        with self.assertRaises(HubError):
            self.svc.update_project(self.owner, self.proj["id"], repo_path="relative/path")
        agent_actor = Actor("agent", self.lead["id"], "Claude_02")
        with self.assertRaises(HubError) as ctx:
            self.svc.update_project(agent_actor, self.proj["id"], name="x")
        self.assertEqual(ctx.exception.status_code, 403)
        with self.assertRaises(HubError):
            self.svc.delete_project(agent_actor, self.proj["id"])

    def test_claim_includes_project_rules_and_lead_instruction_only_for_lead(self) -> None:
        for target in (self.dev, self.lead):
            self.svc.create_assignment(
                self.owner, project_id=self.proj["id"], target_agent_id=target["id"], title=f"t-{target['name']}", prompt_markdown="Do it."
            )
        dev_claim = self.svc.claim_next_assignment(Actor("agent", self.dev["id"], "d"), agent_id=self.dev["id"], worker_id="w1")
        lead_claim = self.svc.claim_next_assignment(Actor("agent", self.lead["id"], "l"), agent_id=self.lead["id"], worker_id="w2")
        dev_pre = dev_claim["assignment"]["project_preamble"]
        lead_pre = lead_claim["assignment"]["project_preamble"]
        self.assertIn("Never post to GitHub.", dev_pre)
        self.assertIn("Deploying to production", dev_pre)
        self.assertNotIn("Posting to GitHub", dev_pre)
        self.assertNotIn("Plan small steps.", dev_pre)
        self.assertIn("Plan small steps.", lead_pre)
        self.assertIn("You are the responsible agent", lead_pre)

    def test_paused_or_finished_project_is_not_claimed(self) -> None:
        self.svc.create_assignment(self.owner, project_id=self.proj["id"], target_agent_id=self.dev["id"], title="t", prompt_markdown="p")
        dev_actor = Actor("agent", self.dev["id"], "d")
        for st in ("paused", "finished"):
            self.svc.update_project(self.owner, self.proj["id"], status=st)
            self.assertFalse(self.svc.claim_next_assignment(dev_actor, agent_id=self.dev["id"], worker_id="w")["claimed"])
        self.svc.update_project(self.owner, self.proj["id"], status="active")
        self.assertTrue(self.svc.claim_next_assignment(dev_actor, agent_id=self.dev["id"], worker_id="w")["claimed"])

    def test_delete_refuses_while_working_then_removes_everything(self) -> None:
        asg = self.svc.create_assignment(self.owner, project_id=self.proj["id"], target_agent_id=self.dev["id"], title="t", prompt_markdown="p")
        dev_actor = Actor("agent", self.dev["id"], "d")
        self.svc.claim_next_assignment(dev_actor, agent_id=self.dev["id"], worker_id="w")
        with self.assertRaises(HubError) as ctx:
            self.svc.delete_project(self.owner, self.proj["id"])
        self.assertEqual(ctx.exception.code, "project_busy")
        self.svc.cancel_assignment(self.owner, asg["id"], reason="test")
        res = self.svc.delete_project(self.owner, self.proj["id"])
        self.assertEqual((res["deleted"], res["assignments"]), (True, 1))
        self.assertEqual(self.svc.list_projects(self.owner), [])
        with self.assertRaises(HubError):
            self.svc.get_assignment(self.owner, asg["id"])

    def test_agent_names_cannot_be_path_parts(self) -> None:
        for bad in ("..", ".", ".hidden", "a/b", "a b"):
            with self.assertRaises(HubError, msg=bad):
                self.svc.register_agent(self.owner, name=bad, display_name="x", adapter_type="simulated")

    def test_lead_instruction_hidden_from_other_agents(self) -> None:
        dev_view = self.svc.get_project(Actor("agent", self.dev["id"], "d"), self.proj["id"])
        lead_view = self.svc.get_project(Actor("agent", self.lead["id"], "l"), self.proj["id"])
        self.assertEqual(dev_view["settings"]["lead_instruction"], "")
        self.assertEqual(lead_view["settings"]["lead_instruction"], "Plan small steps.")
        listed = self.svc.list_projects(Actor("agent", self.dev["id"], "d"))
        self.assertEqual(listed[0]["settings"]["lead_instruction"], "")
        details = self.svc.get_project_details(Actor("agent", self.dev["id"], "d"), self.proj["id"])
        self.assertEqual(details["project"]["settings"]["lead_instruction"], "")
        owner_details = self.svc.get_project_details(self.owner, self.proj["id"])
        self.assertEqual(owner_details["project"]["settings"]["lead_instruction"], "Plan small steps.")

    def test_delete_needs_a_recent_passkey_check(self) -> None:
        now = datetime.now(timezone.utc)
        with mock.patch.object(self.svc, "is_passkey_required", return_value=True):
            for age, ok in ((timedelta(days=6), False), (timedelta(minutes=10), False), (timedelta(minutes=2), True)):
                actor = Actor("owner", self.owner.actor_id, "Feras", passkey_verified=True, step_up_verified_at=(now - age).isoformat())
                if ok:
                    self.assertTrue(self.svc.delete_project(actor, self.proj["id"])["deleted"])
                else:
                    with self.assertRaises(HubError) as ctx:
                        self.svc.delete_project(actor, self.proj["id"])
                    self.assertEqual(ctx.exception.code, "passkey_required")

    def test_preamble_empty_without_settings(self) -> None:
        self.assertEqual(build_project_preamble({"name": "x", "settings": {"approvals": {}}}, agent_id="a"), "")


class LegacyDatabaseTests(unittest.TestCase):
    """A database created before the GitHub bridge was removed still has its columns and table; it must keep working."""

    def test_old_github_columns_are_ignored(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        svc = HubService(HubConfig(data_dir=Path(tmp.name)))
        with svc.db.write_tx() as conn:
            conn.execute("ALTER TABLE projects ADD COLUMN github_repo TEXT NOT NULL DEFAULT ''")
            conn.execute("ALTER TABLE projects ADD COLUMN allowed_github_senders_json TEXT NOT NULL DEFAULT '[]'")
            conn.execute("ALTER TABLE notifications ADD COLUMN bridge_targets_json TEXT NOT NULL DEFAULT '[]'")
        owner = Actor("owner", svc.bootstrap_owner("feras", "StrongPass123!", "Feras")["id"], "Feras")
        agent = svc.register_agent(owner, name="dev", display_name="Dev", adapter_type="simulated")
        proj = svc.create_project(owner, slug="old", name="Old", settings={"lead_agent_id": agent["id"]}, member_ids=[agent["id"]])
        self.assertNotIn("github_repo", proj)
        self.assertNotIn("allowed_github_senders", svc.get_project(owner, proj["id"]))
        svc.update_project(owner, proj["id"], name="Old project")
        ntf = svc.create_notification(owner, project_id=proj["id"], title="t", body_markdown="b")
        self.assertNotIn("bridge_targets", ntf)
        self.assertNotIn("bridge_targets", svc.list_notifications(owner)[0])


class _RecordingAdapter(AgentAdapter):
    adapter_type = "recording"
    execution_mode = "simulated"

    def __init__(self) -> None:
        self.prompts: list[str] = []

    def health_check(self) -> tuple[bool, str]:
        return True, "ok"

    def execute(self, ctx: ExecutionContext, cancel_event: Any = None) -> ExecutionResult:
        self.prompts.append(ctx.prompt_markdown)
        return ExecutionResult(status="completed", summary="All checks pass.", markdown_body="Details.", adapter_type="recording", execution_mode="simulated")


class _Client:
    def __init__(self) -> None:
        self.reports: list[dict[str, Any]] = []
        self.worker_id = ""

    def claim_next(self, agent_id: str, worker_id: str) -> dict[str, Any]:
        self.worker_id = worker_id
        exp = (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()
        return {"claimed": True, "assignment": {
            "id": "asg_abcdef123456", "project_id": "prj", "title": "Verify the UI", "prompt_markdown": "Check it.",
            "metadata": {}, "approved_repo_path": "", "claim_lease_expires_at": exp, "project_preamble": "## Rules\n\n---\n\n",
        }}

    def start_assignment(self, assignment_id: str, worker_id: str) -> dict[str, Any]:
        return {"claim_lease_expires_at": (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()}

    def get_assignment(self, assignment_id: str) -> dict[str, Any]:
        return {"status": "running", "claimed_by_worker_id": self.worker_id}

    def renew_lease(self, assignment_id: str, worker_id: str) -> dict[str, Any]:
        return {"claim_lease_expires_at": (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()}

    def submit_report(self, assignment_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.reports.append(payload)
        return {"id": "rep_1"}

    def fail_assignment(self, *a: Any, **k: Any) -> dict[str, Any]:
        return {}

    def record_execution_events(self, *a: Any, **k: Any) -> dict[str, Any]:
        return {}

    def heartbeat(self, *a: Any, **k: Any) -> dict[str, Any]:
        return {}


class WorkerLocalCopyTests(unittest.TestCase):
    def test_worker_prepends_rules_and_saves_instruction_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"FERAVYX_LOCAL_DIR": tmp}):
            adapter = _RecordingAdapter()
            reg = AdapterRegistry()
            reg.register(adapter)
            client = _Client()
            worker = LocalWorker(client=cast(Any, client), agent_id="agt", agent_name="claude_01", adapter_type="recording", registry=reg, worker_id="w")
            res = worker.run_once()
            self.assertEqual(res["status"], "completed")
            self.assertEqual(adapter.prompts, ["## Rules\n\n---\n\nCheck it."])
            instr = list((Path(tmp) / "claude_01" / "instructions").glob("*.md"))
            reps = list((Path(tmp) / "claude_01" / "reports").glob("*.md"))
            self.assertEqual((len(instr), len(reps)), (1, 1))
            self.assertIn("Check it.", instr[0].read_text())
            self.assertIn("All checks pass.", reps[0].read_text())
            self.assertEqual(instr[0].stat().st_mode & 0o777, 0o600)
            for d in (Path(tmp) / "claude_01", Path(tmp) / "claude_01" / "instructions"):
                self.assertEqual(d.stat().st_mode & 0o777, 0o700)

    def test_local_copy_stays_inside_root_for_dot_names(self) -> None:
        from feravyx_hub.worker import save_local_copy

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"FERAVYX_LOCAL_DIR": str(Path(tmp) / "root")}):
            for name in ("..", ".", "../../x", ""):
                path = save_local_copy(name, "instructions", {"id": "asg_1", "title": "../t"}, "body")
                self.assertIsNotNone(path)
                assert path is not None
                self.assertTrue(str(path).startswith(str((Path(tmp) / "root").resolve()) + os.sep), (name, path))


    def test_local_copy_creates_missing_parents_and_refuses_symlinked_agent_folder(self) -> None:
        from feravyx_hub.worker import save_local_copy

        with tempfile.TemporaryDirectory() as tmp:
            deep = Path(tmp) / "a" / "b" / "root"
            with mock.patch.dict(os.environ, {"FERAVYX_LOCAL_DIR": str(deep)}):
                self.assertIsNotNone(save_local_copy("claude_01", "reports", {"id": "asg_1", "title": "t"}, "x"))
                self.assertEqual(deep.stat().st_mode & 0o777, 0o700)
            shared = Path(tmp) / "shared"
            shared.mkdir(mode=0o755)
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (shared / "evil").symlink_to(outside)
            with mock.patch.dict(os.environ, {"FERAVYX_LOCAL_DIR": str(shared)}):
                self.assertIsNone(save_local_copy("evil", "reports", {"id": "asg_1", "title": "t"}, "x"))
                self.assertEqual(list(outside.iterdir()), [])
                self.assertEqual(shared.stat().st_mode & 0o777, 0o755, "an existing root keeps its permissions")


class ReadableCliResultTests(unittest.TestCase):
    def test_extracts_result_text_or_keeps_raw(self) -> None:
        from feravyx_hub.adapters.cli_adapters import readable_cli_result

        self.assertEqual(readable_cli_result('{"type":"result","result":"Verdict: PASS"}'), "Verdict: PASS")
        self.assertEqual(readable_cli_result('{"a":1}\n{"type":"result","result":"done"}'), "done")
        self.assertEqual(readable_cli_result("plain text"), "plain text")
        self.assertEqual(readable_cli_result('{"result":""}'), '{"result":""}')
        mixed = 'Verdict: FAIL\nfinding A\n{"result":"ok"}\nfinding B'
        self.assertEqual(readable_cli_result(mixed), mixed)
        self.assertEqual(readable_cli_result('{"a":1}\n{"result":"no type"}'), '{"a":1}\n{"result":"no type"}')


if __name__ == "__main__":
    unittest.main()
