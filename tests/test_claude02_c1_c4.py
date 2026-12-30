"""Regression tests for Claude_02 final-acceptance conditions C1-C4 (CLAUDE02_FINAL_ACCEPTANCE.md).

All tests are offline and deterministic: no AI quota, no GitHub, ephemeral 127.0.0.1 servers only.
"""

from __future__ import annotations

import http.client
import json
import os
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast
from unittest import mock

from feravyx_hub.adapters import AdapterRegistry, AgentAdapter, ExecutionContext, ExecutionResult
from feravyx_hub.adapters.cli_adapters import ClaudeCLIAdapter, parse_usage_from_cli_json
from feravyx_hub.config import HubConfig
from feravyx_hub.security import validate_workspace_dir
from feravyx_hub.server import create_http_server
from feravyx_hub.services import PLANNER_ALLOWED_ACTIONS, Actor, HubError, HubService
from feravyx_hub.worker import HTTPHubClient, HubHTTPError, LocalWorker

WEB_DIR = Path(__file__).resolve().parents[1] / "src" / "feravyx_hub" / "web"


def _iso_in(seconds: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


# ----------------------------------------------------------------------------
# Shared fixtures
# ----------------------------------------------------------------------------

_local_copies = tempfile.TemporaryDirectory()
_env = mock.patch.dict(os.environ, {"FERAVYX_LOCAL_DIR": _local_copies.name})


def setUpModule() -> None:  # workers must never write test copies into the real ~/FERAVYX
    _env.start()


def tearDownModule() -> None:
    _env.stop()
    _local_copies.cleanup()


class _HubFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.cfg = HubConfig(data_dir=Path(self.tmp.name) / "data")
        self.svc = HubService(self.cfg)
        rec = self.svc.bootstrap_owner("feras", "StrongPass123!", "Feras")
        self.owner = Actor("owner", rec["id"], "Feras")
        self.proj = self.svc.create_project(self.owner, slug="p1", name="P1", repo_path=str(self.workspace))
        self.other = self.svc.create_project(self.owner, slug="p2", name="P2", repo_path=str(self.workspace))
        self.worker_rec = self._agent("worker_a")
        self.planner_rec = self._agent("chatgpt_planner", allowed_actions=list(PLANNER_ALLOWED_ACTIONS))
        self.worker = Actor("agent", self.worker_rec["id"], "worker_a")
        self.planner = Actor(
            "agent", self.planner_rec["id"], "planner", allowed_actions=tuple(PLANNER_ALLOWED_ACTIONS)
        )

    def _agent(self, name: str, project: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
        rec = self.svc.register_agent(self.owner, name=name, display_name=name, adapter_type="simulated", **kw)
        self.svc.grant_agent_to_project(self.owner, project_id=(project or self.proj)["id"], agent_id=rec["id"])
        self.svc.configure_usage_policy(self.owner, agent_id=rec["id"], provider="local", metering_mode="local_unmetered")
        return rec

    def tearDown(self) -> None:
        self.tmp.cleanup()


# ----------------------------------------------------------------------------
# C1: restricted planner interface, server-side authorization, no owner privileges
# ----------------------------------------------------------------------------
class C1PlannerAuthorizationTests(_HubFixture):
    def test_planner_can_plan_but_never_execute_or_administer(self) -> None:
        asg = self.svc.create_assignment(
            self.planner, project_id=self.proj["id"], target_agent_id=self.worker_rec["id"],
            title="Plan step", prompt_markdown="Do a safe thing",
        )
        self.assertEqual(asg["status"], "queued")

        forbidden_calls = {
            "claim": lambda: self.svc.claim_next_assignment(self.planner, agent_id=self.planner_rec["id"], worker_id="w"),
            "start": lambda: self.svc.start_assignment(self.planner, asg["id"], "w"),
            "renew": lambda: self.svc.renew_assignment_lease(self.planner, asg["id"], "w"),
            "fail": lambda: self.svc.fail_assignment(self.planner, asg["id"], worker_id="w", error_message="x"),
            "heartbeat": lambda: self.svc.heartbeat_agent(self.planner, self.planner_rec["id"]),
            "usage": lambda: self.svc.record_usage_event(self.planner, agent_id=self.planner_rec["id"], units_used=1),
            "report": lambda: self.svc.submit_report(self.planner, assignment_id=asg["id"], worker_id="w", summary="s", markdown_body="b"),
        }
        for name, call in forbidden_calls.items():
            with self.subTest(call=name), self.assertRaises(HubError) as ctx:
                call()
            self.assertEqual(ctx.exception.status_code, 403, name)

        owner_only = {
            "approve": lambda: self.svc.approve_assignment(self.planner, asg["id"], approved=True),
            "rotate": lambda: self.svc.rotate_agent_token(self.planner, self.worker_rec["id"]),
            "revoke": lambda: self.svc.revoke_agent_token(self.planner, self.worker_rec["id"]),
            "policy": lambda: self.svc.configure_usage_policy(self.planner, agent_id=self.planner_rec["id"], provider="x"),
            "other_project": lambda: self.svc.list_assignments(self.planner, project_id=self.other["id"]),
        }
        for name, call in owner_only.items():
            with self.subTest(call=name), self.assertRaises(HubError) as ctx:
                call()
            self.assertEqual(ctx.exception.status_code, 403, name)

    def test_unknown_allowed_actions_rejected(self) -> None:
        with self.assertRaises(HubError):
            self.svc.register_agent(self.owner, name="x", display_name="x", adapter_type="simulated", allowed_actions=["approve"])

    def test_planner_ui_offers_no_owner_controls(self) -> None:
        js = (WEB_DIR / "planner.js").read_text()
        html = (WEB_DIR / "planner.html").read_text()
        for owner_api in ("/approve", "rotate-token", "/revoke", "/disable", "usage-policy",
                          "/auth/login", "X-CSRF-Token", "localStorage.", "sessionStorage.", "document.cookie",
                          "innerHTML"):
            self.assertNotIn(owner_api, js, owner_api)
        self.assertIn('credentials: "omit"', js)
        self.assertNotIn("password\" id=\"login-password", html)


class C1PlannerHTTPOriginTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = HubConfig(host="127.0.0.1", port=0, data_dir=Path(self.tmp.name))
        self.server, self.app = create_http_server(self.cfg)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        svc = self.app.service
        owner = Actor("owner", svc.bootstrap_owner("feras", "StrongPass123!", "Feras")["id"], "Feras")
        proj = svc.create_project(owner, slug="p", name="P")
        self.worker = svc.register_agent(owner, name="worker", display_name="w", adapter_type="simulated")
        self.planner = svc.register_agent(owner, name="planner", display_name="p", adapter_type="planner_interface",
                                          allowed_actions=list(PLANNER_ALLOWED_ACTIONS))
        for a in (self.worker, self.planner):
            svc.grant_agent_to_project(owner, project_id=proj["id"], agent_id=a["id"])
        self.project_id = proj["id"]

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def _req(self, method: str, path: str, host: str, body: Any = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        hdrs = {"Host": f"{host}:{self.port}", "Content-Type": "application/json", **(headers or {})}
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        cookie = resp.getheader("Set-Cookie", "")
        conn.close()
        return resp.status, data, cookie

    def test_owner_session_never_usable_on_planner_origin(self) -> None:
        creds = {"username": "feras", "password": "StrongPass123!"}
        status, _, _ = self._req("POST", "/api/v1/auth/login", "localhost", creds)
        self.assertEqual(status, 403)  # owner login refused on the planner origin

        status, body, cookie = self._req("POST", "/api/v1/auth/login", "127.0.0.1", creds)
        self.assertEqual(status, 200)
        session_cookie = cookie.split(";", 1)[0]
        csrf = json.loads(body)["csrf_token"]
        owner_hdrs = {"Cookie": session_cookie, "X-CSRF-Token": csrf}
        self.assertEqual(self._req("GET", "/api/v1/audit", "127.0.0.1", headers=owner_hdrs)[0], 200)
        # Same owner cookie presented to the planner origin is ignored server-side
        self.assertEqual(self._req("GET", "/api/v1/audit", "localhost", headers=owner_hdrs)[0], 401)

        # A planner bearer token always wins over any cookie: no owner privilege leaks
        planner_hdrs = {"Authorization": f"Bearer {self.planner['agent_token']}", **owner_hdrs}
        self.assertEqual(self._req("GET", "/api/v1/audit", "127.0.0.1", headers=planner_hdrs)[0], 403)

    def test_planner_pages_and_bearer_authorization(self) -> None:
        status, page, _ = self._req("GET", "/", "localhost")
        self.assertEqual(status, 200)
        self.assertIn(b"FERAVYX Planner", page)  # owner dashboard never served on planner origin
        self.assertEqual(self._req("GET", "/planner.js", "localhost")[0], 200)

        auth = {"Authorization": f"Bearer {self.planner['agent_token']}"}
        status, me, _ = self._req("GET", "/api/v1/auth/me", "localhost", headers=auth)
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(me)["is_planner"])

        status, created, _ = self._req("POST", "/api/v1/assignments", "localhost", {
            "project_id": self.project_id, "target_agent_id": self.worker["id"],
            "title": "Planner task", "prompt_markdown": "safe work",
        }, auth)
        self.assertEqual(status, 201, created)
        asg_id = json.loads(created)["id"]
        for path, body in (("/api/v1/workers/claim", {}), (f"/api/v1/assignments/{asg_id}/approve", {}),
                           (f"/api/v1/agents/{self.worker['id']}/rotate-token", {})):
            self.assertEqual(self._req("POST", path, "localhost", body, auth)[0], 403, path)


# ----------------------------------------------------------------------------
# C2: fail closed when the owner-approved project directory is missing or invalid
# ----------------------------------------------------------------------------
class C2WorkspaceTests(_HubFixture):
    def test_validate_workspace_dir(self) -> None:
        a_file = self.workspace / "f.txt"
        a_file.write_text("x")
        bad = ["", "   ", "relative/dir", str(self.workspace / "missing"), str(a_file), "/", str(Path.home()), "/usr"]
        for raw in bad:
            with self.subTest(path=raw):
                self.assertFalse(validate_workspace_dir(raw)[0])
        ok, _, resolved = validate_workspace_dir(str(self.workspace))
        self.assertTrue(ok)
        self.assertEqual(resolved, str(self.workspace.resolve()))

    def test_project_repo_path_must_be_absolute(self) -> None:
        with self.assertRaises(HubError):
            self.svc.create_project(self.owner, slug="rel", name="Rel", repo_path="some/relative")

    def test_cli_adapter_refuses_invalid_workspace_and_never_launches(self) -> None:
        marker = Path(self.tmp.name) / "launched.marker"
        fake_bin = Path(self.tmp.name) / "fake-claude"
        fake_bin.write_text(f"#!/bin/sh\npwd > '{marker}'\necho '{{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"Done.\",\"usage\":{{\"input_tokens\":1}}}}'\n")
        fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
        old = os.environ.get("FERAVYX_CLAUDE_BIN")
        os.environ["FERAVYX_CLAUDE_BIN"] = str(fake_bin)
        try:
            adapter = ClaudeCLIAdapter()
            for bad in ("", str(self.workspace / "missing")):
                res = adapter.execute(ExecutionContext("a", "p", "g", "n", "t", "prompt", repo_path=bad))
                self.assertEqual(res.status, "failed")
                self.assertTrue(res.error_message.startswith("workspace_"))
                self.assertFalse(marker.exists(), "binary must never launch without a valid workspace")
            ok = adapter.execute(ExecutionContext("a", "p", "g", "n", "t", "prompt", repo_path=str(self.workspace)))
            self.assertEqual(ok.status, "completed")
            self.assertEqual(marker.read_text().strip(), str(self.workspace.resolve()))
        finally:
            if old is None:
                os.environ.pop("FERAVYX_CLAUDE_BIN", None)
            else:
                os.environ["FERAVYX_CLAUDE_BIN"] = old

    def test_worker_refuses_and_reports_non_retryable_failure(self) -> None:
        client = _FakeClient(approved_repo_path="")
        registry = AdapterRegistry()
        registry.register(_WorkspaceAdapter())
        worker = LocalWorker(client=cast(HTTPHubClient, client), agent_id="agt", agent_name="w", adapter_type="ws_adapter",
                             registry=registry, repo_path=str(self.workspace))  # worker fallback must be ignored
        res = worker.run_once()
        self.assertEqual(res["status"], "refused")
        self.assertEqual(client.started, 0)
        self.assertEqual(len(client.failed), 1)
        self.assertFalse(client.failed[0]["retryable"])
        self.assertIn("workspace_missing", client.failed[0]["error_message"])


# ----------------------------------------------------------------------------
# C3: lease renewal, network failure recovery, cancellation, duplicate execution
# ----------------------------------------------------------------------------
class _WorkspaceAdapter(AgentAdapter):
    adapter_type = "ws_adapter"
    execution_mode = "real"
    requires_workspace = True

    def health_check(self) -> tuple[bool, str]:
        return True, "ok"

    def execute(self, ctx: ExecutionContext, cancel_event: threading.Event | None = None) -> ExecutionResult:
        return ExecutionResult("completed", "s", "b", self.adapter_type, self.execution_mode)


class _SlowAdapter(AgentAdapter):
    """Runs for `duration` seconds unless cancelled; records what happened."""

    adapter_type = "slow"
    execution_mode = "simulated"

    def __init__(self, duration: float) -> None:
        self.duration = duration
        self.cancelled_after: float | None = None

    def health_check(self) -> tuple[bool, str]:
        return True, "ok"

    def execute(self, ctx: ExecutionContext, cancel_event: threading.Event | None = None) -> ExecutionResult:
        t0 = time.monotonic()
        assert cancel_event is not None
        if cancel_event.wait(self.duration):
            self.cancelled_after = time.monotonic() - t0
            return ExecutionResult("failed", "cancelled", "", self.adapter_type, "simulated", error_message="cancelled")
        return ExecutionResult("completed", "done", "body", self.adapter_type, "simulated",
                               usage_units=10, usage_measured=True)


class _FakeClient:
    """Scriptable Hub client. `get_script` / `renew_script` are lists of callables or values consumed in order."""

    def __init__(self, *, approved_repo_path: str = "", lease_seconds: float = 30.0) -> None:
        self.approved_repo_path = approved_repo_path
        self.lease_seconds = lease_seconds
        self.started = 0
        self.failed: list[dict[str, Any]] = []
        self.reports: list[dict[str, Any]] = []
        self.renewals = 0
        self.gets = 0
        self.get_script: list[Any] = []
        self.renew_script: list[Any] = []
        self.report_script: list[Any] = []
        self.status = "running"
        self.holder = "SELF"

    def heartbeat(self, agent_id: str, status: str = "online") -> dict[str, Any]:
        return {}

    def claim_next(self, agent_id: str, worker_id: str) -> dict[str, Any]:
        self.worker_id = worker_id
        return {"claimed": True, "assignment": {
            "id": "asg_1", "project_id": "prj", "title": "t", "prompt_markdown": "p", "metadata": {},
            "approved_repo_path": self.approved_repo_path, "claim_lease_expires_at": _iso_in(self.lease_seconds),
        }}

    def start_assignment(self, assignment_id: str, worker_id: str) -> dict[str, Any]:
        self.started += 1
        return {"claim_lease_expires_at": _iso_in(self.lease_seconds)}

    @staticmethod
    def _step(script: list[Any]) -> Any:
        if script:
            item = script.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item
        return None

    def get_assignment(self, assignment_id: str) -> dict[str, Any]:
        self.gets += 1
        scripted = self._step(self.get_script)
        if scripted is not None:
            return scripted
        holder = self.worker_id if self.holder == "SELF" else self.holder
        return {"status": self.status, "claimed_by_worker_id": holder}

    def renew_lease(self, assignment_id: str, worker_id: str) -> dict[str, Any]:
        scripted = self._step(self.renew_script)
        self.renewals += 1
        if scripted is not None:
            return scripted
        return {"claim_lease_expires_at": _iso_in(self.lease_seconds)}

    def fail_assignment(self, assignment_id: str, worker_id: str, error_message: str, retryable: bool = True) -> dict[str, Any]:
        self.failed.append({"error_message": error_message, "retryable": retryable})
        return {}

    def submit_report(self, assignment_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        scripted = self._step(self.report_script)
        if scripted is not None:
            return scripted
        self.reports.append(payload)
        return {"id": "rep_1"}


def _worker(client: _FakeClient, adapter: AgentAdapter, **kw: Any) -> LocalWorker:
    reg = AdapterRegistry()
    reg.register(adapter)
    params: dict[str, Any] = {"watch_interval": 0.05, "lease_renew_interval": 0.15, "lease_safety_margin": 0.5,
                              "sleep": lambda _s: None}
    params.update(kw)
    return LocalWorker(client=cast(HTTPHubClient, client), agent_id="agt", agent_name="w", adapter_type=adapter.adapter_type,
                       registry=reg, **params)  # type: ignore[arg-type]


NET_ERR = urllib.error.URLError("connection refused")


class C3LeaseAndRecoveryTests(unittest.TestCase):
    def test_transient_errors_do_not_stop_renewal_or_monitoring(self) -> None:
        client = _FakeClient()
        client.get_script = [NET_ERR, NET_ERR, HubHTTPError(503, "unavailable", "GET", "/x", "")]
        client.renew_script = [NET_ERR]
        adapter = _SlowAdapter(duration=1.0)
        res = _worker(client, adapter).run_once()
        self.assertEqual(res["status"], "completed")
        self.assertIsNone(adapter.cancelled_after)
        self.assertGreaterEqual(client.renewals, 2, "renewals must continue after transient failures")
        self.assertEqual(len(client.reports), 1)
        self.assertTrue(client.reports[0]["usage_measured"])

    def test_cancellation_detected_after_transient_error(self) -> None:
        client = _FakeClient()
        client.get_script = [NET_ERR, {"status": "cancelled", "claimed_by_worker_id": None}]
        adapter = _SlowAdapter(duration=5.0)
        res = _worker(client, adapter).run_once()
        self.assertEqual(res["status"], "cancelled")
        self.assertIsNotNone(adapter.cancelled_after)
        self.assertEqual(client.reports, [])

    def test_definitive_renewal_rejection_stops_execution_without_report(self) -> None:
        client = _FakeClient()
        client.renew_script = [HubHTTPError(409, "lease_expired", "POST", "/renew", "")]
        adapter = _SlowAdapter(duration=5.0)
        res = _worker(client, adapter).run_once()
        self.assertEqual(res["status"], "lease_lost")
        self.assertIsNotNone(adapter.cancelled_after)
        self.assertEqual(client.reports, [])

    def test_reassigned_task_is_stopped(self) -> None:
        client = _FakeClient()
        client.holder = "wrk_other_worker"
        adapter = _SlowAdapter(duration=5.0)
        res = _worker(client, adapter).run_once()
        self.assertEqual(res["status"], "lease_lost")
        self.assertEqual(client.reports, [])

    def test_network_outage_cancels_before_lease_expiry(self) -> None:
        client = _FakeClient(lease_seconds=2.0)
        client.get_script = [NET_ERR] * 1000
        client.renew_script = [NET_ERR] * 1000
        adapter = _SlowAdapter(duration=10.0)
        t0 = time.monotonic()
        res = _worker(client, adapter, lease_safety_margin=0.5).run_once()
        self.assertEqual(res["status"], "lease_lost")
        self.assertIn("lease_deadline_unrenewed", res["reason"])
        assert adapter.cancelled_after is not None
        self.assertLess(time.monotonic() - t0, 2.0, "must stop before the Hub can requeue the lease")
        self.assertEqual(client.reports, [])

    def test_report_retry_is_idempotent(self) -> None:
        client = _FakeClient()
        client.report_script = [NET_ERR, HubHTTPError(409, "invalid_lifecycle_state", "POST", "/r", "")]
        client.get_script = []
        adapter = _SlowAdapter(duration=0.1)
        orig_get = client.get_assignment

        def get_after_report(assignment_id: str) -> dict[str, Any]:
            if not client.report_script:
                return {"status": "completed", "claimed_by_worker_id": client.worker_id}
            return orig_get(assignment_id)

        client.get_assignment = get_after_report  # type: ignore[method-assign]
        res = _worker(client, adapter).run_once()
        self.assertTrue(res["report"]["deduplicated"])

    def test_default_worker_ids_are_unique(self) -> None:
        a = LocalWorker(client=_FakeClient(), agent_id="a", agent_name="n", adapter_type="simulated")  # type: ignore[arg-type]
        b = LocalWorker(client=_FakeClient(), agent_id="a", agent_name="n", adapter_type="simulated")  # type: ignore[arg-type]
        self.assertNotEqual(a.worker_id, b.worker_id)


class C3EndToEndNoGitHubTests(unittest.TestCase):
    """Planner -> Hub -> worker -> report over real loopback HTTP with a short lease, no GitHub configured."""

    def test_long_task_survives_short_lease_via_renewal_without_github(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cfg = HubConfig(host="127.0.0.1", port=0, data_dir=Path(tmp.name), claim_lease_seconds=2)
        self.assertFalse(any("github" in f for f in vars(cfg)))
        server, app = create_http_server(cfg)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        svc = app.service
        owner = Actor("owner", svc.bootstrap_owner("feras", "StrongPass123!", "Feras")["id"], "Feras")
        proj = svc.create_project(owner, slug="p", name="P", repo_path=tmp.name)
        worker = svc.register_agent(owner, name="w", display_name="w", adapter_type="slow")
        planner = svc.register_agent(owner, name="pl", display_name="pl", adapter_type="planner_interface",
                                     allowed_actions=list(PLANNER_ALLOWED_ACTIONS))
        for a in (worker, planner):
            svc.grant_agent_to_project(owner, project_id=proj["id"], agent_id=a["id"])
        svc.configure_usage_policy(owner, agent_id=worker["id"], provider="local", metering_mode="local_unmetered")
        asg = svc.create_assignment(Actor("agent", planner["id"], "pl", allowed_actions=PLANNER_ALLOWED_ACTIONS),
                                    project_id=proj["id"], target_agent_id=worker["id"],
                                    title="long", prompt_markdown="takes longer than one lease")

        adapter = _SlowAdapter(duration=3.5)  # > lease (2s): only renewal keeps it alive
        reg = AdapterRegistry()
        reg.register(adapter)
        lw = LocalWorker(client=HTTPHubClient(f"http://127.0.0.1:{port}", worker["agent_token"]),
                         agent_id=worker["id"], agent_name="w", adapter_type="slow", registry=reg,
                         watch_interval=0.1, lease_renew_interval=0.4, lease_safety_margin=0.5)
        res = lw.run_once()
        self.assertEqual(res["status"], "completed", res)
        self.assertIsNone(adapter.cancelled_after)
        final = svc.get_assignment(owner, asg["id"])
        self.assertEqual(final["status"], "completed")
        self.assertEqual(final["retry_count"], 0, "lease must never have been reaped/requeued")


# ----------------------------------------------------------------------------
# C4: cumulative usage accounting incl. cached tokens; 12% where reliable, conservative fallbacks otherwise
# ----------------------------------------------------------------------------
class C4UsageParsingTests(unittest.TestCase):
    def test_codex_per_turn_usage_is_summed_with_cached_counted(self) -> None:
        turn = '{"type":"turn.completed","usage":{"input_tokens":1000,"cached_input_tokens":600,"output_tokens":200}}'
        total, meta = parse_usage_from_cli_json("\n".join([turn] * 3))
        self.assertEqual(total, 3600.0)  # 3 x (1000 input incl. 600 cached + 200 output)
        self.assertTrue(meta["usage_measured"])
        self.assertEqual(meta["usage_schema"], "per_event_sum")
        self.assertEqual(meta["usage_breakdown"]["cached_input_tokens"], 1800.0)

    def test_claude_result_includes_cache_read_and_creation(self) -> None:
        out = json.dumps({"type": "result", "usage": {"input_tokens": 10, "output_tokens": 90,
                          "cache_read_input_tokens": 5000, "cache_creation_input_tokens": 400}})
        total, meta = parse_usage_from_cli_json(out)
        self.assertEqual(total, 5500.0)
        self.assertEqual(meta["usage_schema"], "claude_result")

    def test_cumulative_snapshots_use_last_not_sum(self) -> None:
        snaps = [json.dumps({"msg": {"type": "token_count", "info": {"total_token_usage":
                 {"input_tokens": n, "cached_input_tokens": 0, "output_tokens": 10}}}}) for n in (100, 300, 700)]
        total, meta = parse_usage_from_cli_json("\n".join(snaps))
        self.assertEqual(total, 710.0)
        self.assertEqual(meta["usage_schema"], "cumulative_snapshot")

    def test_schema_drift_and_unrecognised_output(self) -> None:
        total, _ = parse_usage_from_cli_json('{"usage":{"input_tokens":100,"cached_input_tokens":500,"output_tokens":0}}')
        self.assertEqual(total, 600.0)  # cached > input => added (over- rather than under-count)
        total, meta = parse_usage_from_cli_json("plain text answer\n{\"note\": 1}")
        self.assertEqual(total, 0.0)
        self.assertFalse(meta["usage_measured"])


class C4UsageGuardTierTests(_HubFixture):
    def _claimable(self, agent: dict[str, Any], title: str) -> dict[str, Any]:
        return self.svc.create_assignment(self.owner, project_id=self.proj["id"], target_agent_id=agent["id"],
                                          title=title, prompt_markdown=f"{title} body")

    def test_reliable_source_reports_informational_12_percent_without_blocking(self) -> None:
        st = self.svc.configure_usage_policy(self.owner, agent_id=self.worker_rec["id"], provider="anthropic",
                                             weekly_quota_limit=1000, telemetry_source="ccusage_local",
                                             baseline_daily_used=119, mark_verified_now=True)
        self.assertTrue(st["allowed"])
        self.assertEqual(st["measurement_quality"], "reliable")
        self.assertFalse(st["threshold_reached"])
        st = self.svc.configure_usage_policy(self.owner, agent_id=self.worker_rec["id"], provider="anthropic",
                                             weekly_quota_limit=1000, telemetry_source="ccusage_local",
                                             baseline_daily_used=120, mark_verified_now=True)
        self.assertTrue(st["allowed"])
        self.assertTrue(st["threshold_reached"])
        self.assertEqual(st["reason"], "informational_threshold_reached")

    def test_ccusage_cannot_measure_other_providers_and_reports_unavailable(self) -> None:
        st = self.svc.configure_usage_policy(self.owner, agent_id=self.worker_rec["id"], provider="openai",
                                             weekly_quota_limit=1000, telemetry_source="ccusage_local",
                                             mark_verified_now=True)
        self.assertTrue(st["allowed"])
        self.assertEqual(st["measurement_quality"], "unavailable")

    def test_unknown_telemetry_reports_unavailable_without_blocking(self) -> None:
        st = self.svc.configure_usage_policy(self.owner, agent_id=self.worker_rec["id"], provider="x",
                                             weekly_quota_limit=1000, telemetry_source="unknown")
        self.assertTrue(st["allowed"])
        self.assertEqual(st["measurement_quality"], "unavailable")

    def test_policy_parameter_validation(self) -> None:
        cases: list[dict[str, Any]] = [
            {"partial_daily_cap_pct": 0}, {"unmeasured_run_charge_pct": 101}, {"fallback_daily_task_cap": 0},
        ]
        for kw in cases:
            with self.subTest(kw=kw), self.assertRaises(HubError):
                self.svc.configure_usage_policy(self.owner, agent_id=self.worker_rec["id"], provider="x", **kw)


if __name__ == "__main__":
    unittest.main()
