"""FERAVYX agent connector: MCP over stdio for an AI agent's desktop app (Claude Desktop, Codex app, Antigravity).

The desktop app starts this process; a scheduled task in the app asks "check FERAVYX" every few minutes.
The agent gets its next instruction, works on it in the app (where the owner can watch the chat), and sends
the report back. Everything goes through the Hub's normal HTTP API with the agent's own token, so the same
connector works against a local Hub and the cloud Hub, and the Hub's permission checks apply unchanged.

While an instruction is open, a background thread renews the Hub lease. If the app session ends without a
report, renewals stop, the lease expires and the Hub puts the instruction back in the queue.
"""

from __future__ import annotations

import json
import os
import stat
import threading
from pathlib import Path
from typing import Any, TextIO

from .worker import HTTPHubClient, save_local_copy

PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26")
SERVER_INFO = {"name": "feravyx-agent", "version": "1.0.0"}
REPORTABLE = ("completed", "partial", "failed", "blocked", "waiting_for_permission")
MAX_LINE = 2_000_000
RENEW_EVERY_SECONDS = 60.0

INSTRUCTIONS = (
    "FERAVYX Agent Hub connector. Call feravyx_next_instruction. If it returns no instruction, stop "
    "immediately and do nothing else. If it returns one, follow the project rules at the top, do the work in "
    "the given work folder, then call feravyx_submit_report exactly once with the result."
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "feravyx_next_instruction",
        "description": (
            "Get your next instruction from the FERAVYX Agent Hub. Returns the instruction you are already "
            "working on if there is one. If there is nothing to do it says so: then stop and end the session."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": False, "idempotentHint": True},
    },
    {
        "name": "feravyx_submit_report",
        "description": "Send your report for the instruction you are working on. Call once, when you are finished.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "assignment_id": {"type": "string", "description": "The assignment_id from feravyx_next_instruction."},
                "status": {"type": "string", "enum": list(REPORTABLE), "description": "Your honest outcome."},
                "summary": {"type": "string", "description": "One or two lines: the result."},
                "report_markdown": {"type": "string", "description": "The full report."},
            },
            "required": ["assignment_id", "status", "summary", "report_markdown"],
            "additionalProperties": False,
        },
    },
    {
        "name": "feravyx_my_status",
        "description": "Show whether you are working on a FERAVYX instruction right now. Does not take new work.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True},
    },
]


class ToolFailure(Exception):
    pass


def load_identity(path: str) -> dict[str, str]:
    """Read {"hub_url", "agent_id", "agent_name", "token"} from a private (0600) file, never from argv."""
    p = Path(path).expanduser()
    st = p.stat()
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ValueError(f"{p} must be readable only by you (chmod 600).")
    data = json.loads(p.read_text(encoding="utf-8"))
    for key in ("hub_url", "agent_id", "agent_name", "token"):
        if not str(data.get(key) or "").strip():
            raise ValueError(f"{p} is missing '{key}'.")
    return {k: str(data[k]).strip() for k in ("hub_url", "agent_id", "agent_name", "token")}


class AgentConnector:
    def __init__(self, client: Any, *, agent_id: str, agent_name: str, renew_every: float = RENEW_EVERY_SECONDS) -> None:
        self.client = client
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.worker_id = f"{agent_name}-desktop"
        self.renew_every = renew_every
        self.current: dict[str, Any] | None = None
        self._stop_renew = threading.Event()
        self._renew_thread: threading.Thread | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------- tools
    def next_instruction(self) -> dict[str, Any]:
        with self._lock:
            if self.current:
                return self._instruction_view(self.current, resumed=True)
            try:  # lets the owner see when this app last checked in; never blocks the check itself
                self.client.heartbeat(self.agent_id, "online")
            except Exception:  # noqa: BLE001
                pass
            res = self.client.claim_next(self.agent_id, self.worker_id)
            if not res.get("claimed") or not res.get("assignment"):
                return {"instruction": None, "message": "No instruction for you right now. Stop here and end the session."}
            asg = res["assignment"]
            self.client.start_assignment(str(asg["id"]), self.worker_id)
            text = str(asg.get("project_preamble") or "") + str(asg.get("prompt_markdown") or "")
            asg["_full_text"] = text
            asg["_local_copy"] = str(save_local_copy(self.agent_name, "instructions", asg, text) or "")
            self.current = asg
            self._start_renewing(str(asg["id"]))
            return self._instruction_view(asg, resumed=False)

    def submit_report(self, args: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            asg_id = str(args.get("assignment_id") or "")
            if not self.current or str(self.current["id"]) != asg_id:
                raise ToolFailure("That is not the instruction you are working on. Call feravyx_next_instruction first.")
            status = str(args.get("status") or "")
            if status not in REPORTABLE:
                raise ToolFailure(f"status must be one of: {', '.join(REPORTABLE)}.")
            summary = str(args.get("summary") or "").strip()
            body = str(args.get("report_markdown") or "").strip()
            if not summary or not body:
                raise ToolFailure("Give both a short summary and the full report.")
            payload = {
                "worker_id": self.worker_id,
                "status": status,
                "summary": summary[:2000],
                "markdown_body": body,
                "structured_result": {"source": "desktop_app_connector"},
                "usage_units": 0.0,
                "usage_measured": False,
            }
            rep = self.client.submit_report(asg_id, payload)
            local = save_local_copy(self.agent_name, "reports", self.current, f"Status: {status}\n\n{summary}\n\n{body}")
            self._stop_renewing()
            self.current = None
            return {"sent": True, "report_id": rep.get("id"), "local_copy": str(local or ""),
                    "message": "Report sent to the FERAVYX Agent Hub. You are done; end the session."}

    def my_status(self) -> dict[str, Any]:
        if not self.current:
            return {"working_on": None}
        return {"working_on": {"assignment_id": self.current["id"], "title": self.current.get("title", "")}}

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _instruction_view(asg: dict[str, Any], *, resumed: bool) -> dict[str, Any]:
        return {
            "assignment_id": asg["id"],
            "title": asg.get("title", ""),
            "project_id": asg.get("project_id", ""),
            "work_folder": asg.get("approved_repo_path", ""),
            "instruction": asg.get("_full_text", ""),
            "local_copy": asg.get("_local_copy", ""),
            "resumed": resumed,
            "next_step": "Do the work in work_folder, then call feravyx_submit_report once with this assignment_id.",
        }

    def _start_renewing(self, asg_id: str) -> None:
        self._stop_renew = threading.Event()
        stop = self._stop_renew

        def loop() -> None:
            while not stop.wait(self.renew_every):
                try:
                    self.client.renew_lease(asg_id, self.worker_id)
                except Exception:  # noqa: BLE001 - a lost lease shows up on submit; keep trying
                    continue

        self._renew_thread = threading.Thread(target=loop, daemon=True, name=f"renew-{asg_id}")
        self._renew_thread.start()

    def _stop_renewing(self) -> None:
        self._stop_renew.set()

    # ------------------------------------------------------------- MCP
    def handle(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            if isinstance(msg, dict) and ("result" in msg or "error" in msg):
                return None
            return _err(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")
        mid, method, params = msg.get("id"), str(msg["method"]), msg.get("params") or {}
        if mid is None:
            return None
        if method == "initialize":
            req = str(params.get("protocolVersion", ""))
            return _ok(mid, {
                "protocolVersion": req if req in PROTOCOL_VERSIONS else "2025-06-18",
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": INSTRUCTIONS,
            })
        if method == "ping":
            return _ok(mid, {})
        if method == "tools/list":
            return _ok(mid, {"tools": TOOLS})
        if method in ("resources/list", "prompts/list"):
            return _ok(mid, {method.split("/")[0]: []})
        if method == "tools/call":
            name = str(params.get("name", ""))
            args = params.get("arguments") or {}
            try:
                if name == "feravyx_next_instruction":
                    data = self.next_instruction()
                elif name == "feravyx_submit_report":
                    data = self.submit_report(args if isinstance(args, dict) else {})
                elif name == "feravyx_my_status":
                    data = self.my_status()
                else:
                    return _ok(mid, _tool_err(f"Unknown tool: {name}"))
            except ToolFailure as exc:
                return _ok(mid, _tool_err(str(exc)))
            except Exception as exc:  # noqa: BLE001 - Hub/network errors become readable tool errors
                return _ok(mid, _tool_err(f"FERAVYX Hub error: {str(exc)[:300]}"))
            return _ok(mid, {"content": [{"type": "text", "text": json.dumps(data, indent=1)}], "structuredContent": data, "isError": False})
        return _err(mid, -32601, f"Method not found: {method}")


def _ok(mid: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _err(mid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def _tool_err(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message[:500]}], "isError": True}


def serve(connector: AgentConnector, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    print(f"feravyx-agent: connector started for {connector.agent_name}.", file=stderr, flush=True)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        if len(line) > MAX_LINE:
            resp: Any = _err(None, -32600, "Message too large")
        else:
            try:
                msg = json.loads(line)
            except ValueError:
                resp = _err(None, -32700, "Parse error")
            else:
                if isinstance(msg, list):
                    resp = [r for r in map(connector.handle, msg) if r] or None
                else:
                    resp = connector.handle(msg)
        if resp is not None:
            stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
            stdout.flush()
    connector._stop_renewing()
    return 0


def main_from_identity(identity_file: str, stdin: TextIO, stdout: TextIO, stderr: TextIO) -> int:
    if os.environ.get("FERAVYX_HUB_WORKER_CONTEXT"):
        print("feravyx-agent: refused: started inside a FERAVYX background worker.", file=stderr, flush=True)
        return 3
    try:
        ident = load_identity(identity_file)
    except (OSError, ValueError) as exc:
        print(f"feravyx-agent: refused: {exc}", file=stderr, flush=True)
        return 2
    client = HTTPHubClient(ident["hub_url"], ident["token"])
    return serve(AgentConnector(client, agent_id=ident["agent_id"], agent_name=ident["agent_name"]), stdin, stdout, stderr)
