"""Supported desktop session integration, structured execution event parsing,
permission request extraction, and safe manual handover for Claude, Codex, and Antigravity.

Honest capability model:
- Probes actual installed macOS apps (/Applications/Claude.app, /Applications/Codex.app,
  /Applications/Antigravity.app) and local CLI binaries without fabricating support.
- Retains verified CLI fallback whenever native desktop control is not installed or supported.
- Never uses shell=True or bypasses agent permission boundaries.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
from pathlib import Path
from typing import Any

_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{4,160}$")


def _find_bin(name: str, extra_paths: tuple[str, ...] = ()) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for raw in extra_paths:
        p = Path(raw).expanduser()
        if p.is_file():
            return str(p)
    return None


def inspect_desktop_capabilities() -> dict[str, Any]:
    """Probe real installed desktop applications and CLI session interfaces on this host."""
    claude_app = Path("/Applications/Claude.app").exists()
    codex_app = Path("/Applications/Codex.app").exists()
    agy_app = Path("/Applications/Antigravity.app").exists()

    claude_bin = _find_bin("claude", ("~/.local/bin/claude", "/opt/homebrew/bin/claude"))
    codex_bin = _find_bin("codex", ("~/.local/bin/codex", "/opt/homebrew/bin/codex"))
    agy_bin = _find_bin("agy", ("~/.gemini/bin/agy", "/opt/homebrew/bin/agy"))

    return {
        "claude_cli": {
            "agent": "claude",
            "desktop_app_path": "/Applications/Claude.app",
            "desktop_app_installed": claude_app,
            "cli_binary": claude_bin or "",
            "cli_installed": bool(claude_bin),
            "structured_events_supported": bool(claude_bin),
            "structured_events_flags": ["--output-format", "stream-json", "--verbose"],
            "desktop_handover_supported": bool(claude_app and claude_bin),
            "cli_resume_supported": bool(claude_bin),
            "fallback_mode": "desktop_app" if (claude_app and claude_bin) else "terminal_resume",
            "notes": (
                "Claude Desktop is installed; `claude --desktop --resume <session_id>` opens the exact session in Claude.app."
                if (claude_app and claude_bin)
                else "Claude Desktop not detected; falls back to terminal `claude --resume <session_id>`."
            ),
        },
        "codex_cli": {
            "agent": "codex",
            "desktop_app_path": "/Applications/Codex.app",
            "desktop_app_installed": codex_app,
            "cli_binary": codex_bin or "",
            "cli_installed": bool(codex_bin),
            "structured_events_supported": bool(codex_bin),
            "structured_events_flags": ["exec", "--json"],
            "desktop_handover_supported": bool(codex_app and codex_bin),
            "cli_resume_supported": bool(codex_bin),
            "fallback_mode": "desktop_app" if (codex_app and codex_bin) else "terminal_resume",
            "notes": (
                "Codex Desktop is installed (`codex app`); CLI `codex resume <thread_id>` also available."
                if (codex_app and codex_bin)
                else "Codex Desktop app (/Applications/Codex.app) is not installed on this Mac; using verified CLI fallback `codex resume <thread_id>` and `codex exec --json` structured events."
            ),
        },
        "antigravity_cli": {
            "agent": "antigravity",
            "desktop_app_path": "/Applications/Antigravity.app",
            "desktop_app_installed": agy_app,
            "cli_binary": agy_bin or "",
            "cli_installed": bool(agy_bin),
            "structured_events_supported": bool(agy_bin),
            "structured_events_flags": ["--output-format", "stream-json"],
            "desktop_handover_supported": bool(agy_app and agy_bin),
            "cli_resume_supported": bool(agy_bin),
            "fallback_mode": "desktop_app" if (agy_app and agy_bin) else "terminal_resume",
            "notes": (
                "Antigravity.app is installed; inspect/resume via `agy --conversation <id>`, `agy agentview`, or `conversation://<id>`."
                if (agy_app and agy_bin)
                else "Antigravity.app not detected; falls back to CLI `agy --conversation <id>`."
            ),
        },
    }


def sanitize_session_id(session_id: str) -> str:
    sid = str(session_id or "").strip()
    if not sid or not _SAFE_SESSION_ID_RE.match(sid):
        return ""
    return sid


def parse_structured_events(
    adapter_type: str, stdout: str
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse NDJSON/JSON CLI output into (session_id, structured_events, permission_requests)."""
    session_id = ""
    events: list[dict[str, Any]] = []
    permissions: list[dict[str, Any]] = []
    if not stdout or not stdout.strip():
        return session_id, events, permissions

    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    parsed_objs: list[dict[str, Any]] = []
    for ln in lines:
        if not ln.startswith("{"):
            continue
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                parsed_objs.append(obj)
        except ValueError:
            continue
    if not parsed_objs:
        try:
            whole = json.loads(stdout.strip())
            if isinstance(whole, dict):
                parsed_objs.append(whole)
        except ValueError:
            return session_id, events, permissions

    for obj in parsed_objs:
        # Extract real session/thread/conversation ID
        for key in ("session_id", "thread_id", "conversation_id"):
            val = obj.get(key)
            if isinstance(val, str) and not session_id:
                cand = sanitize_session_id(val)
                if cand:
                    session_id = cand

        ev_type = str(obj.get("type") or obj.get("event") or "").strip().lower()
        subtype = str(obj.get("subtype") or "").strip().lower()

        if ev_type in ("system", "thread.started", "session.started") or subtype == "init":
            events.append({
                "event_kind": "session_started",
                "summary": f"Session started ({adapter_type})" + (f" [{session_id}]" if session_id else ""),
                "details": {"type": ev_type, "subtype": subtype, "session_id": session_id},
            })
        elif ev_type in ("assistant", "item.completed", "item.started", "tool_use", "tool_call"):
            raw_item = obj.get("item")
            item: dict[str, Any] = raw_item if isinstance(raw_item, dict) else {}
            item_type = str(item.get("type") or ev_type)
            summary_text = str(
                item.get("command")
                or item.get("text")
                or obj.get("tool_name")
                or obj.get("message")
                or item_type
            )[:240]
            kind = "tool_use" if ("tool" in item_type or "command" in item_type) else "progress"
            events.append({
                "event_kind": kind,
                "summary": summary_text,
                "details": {"type": ev_type, "item_type": item_type},
            })
        elif ev_type in ("result", "turn.completed"):
            is_err = bool(obj.get("is_error"))
            events.append({
                "event_kind": "error" if is_err else "completed",
                "summary": str(obj.get("result") or obj.get("subtype") or ("error" if is_err else "turn completed"))[:240],
                "details": {"type": ev_type, "is_error": is_err},
            })
        elif ev_type in ("error", "turn.failed"):
            events.append({
                "event_kind": "error",
                "summary": str(obj.get("message") or obj.get("error") or "execution error")[:240],
                "details": {"type": ev_type},
            })

        # Extract permission denials / approval requests
        denials = obj.get("permission_denials")
        if isinstance(denials, list):
            for d in denials:
                if isinstance(d, dict):
                    tool_name = str(d.get("tool_name") or d.get("tool") or "tool")
                    reason = str(d.get("reason") or d.get("message") or "permission required")[:300]
                    perm = {"tool": tool_name, "reason": reason, "session_id": session_id}
                    permissions.append(perm)
                    events.append({
                        "event_kind": "permission_request",
                        "summary": f"Permission required for {tool_name}: {reason}",
                        "details": perm,
                    })
        elif ev_type in ("permission_request", "approval_required", "exec_approval_request"):
            perm = {
                "tool": str(obj.get("tool_name") or obj.get("command") or "action")[:120],
                "reason": str(obj.get("reason") or obj.get("message") or "owner approval required")[:300],
                "session_id": session_id,
            }
            permissions.append(perm)
            events.append({
                "event_kind": "permission_request",
                "summary": f"Permission required: {perm['tool']} — {perm['reason']}",
                "details": perm,
            })

    return session_id, events[:100], permissions[:20]


def build_handover_descriptor(
    adapter_type: str,
    session_id: str,
    workdir: str = "",
    *,
    capabilities: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a safe, argv-only manual handover descriptor for inspecting/resuming an agent session."""
    caps = capabilities if capabilities is not None else inspect_desktop_capabilities()
    cap = caps.get(adapter_type, {})
    sid = sanitize_session_id(session_id)
    wd = str(workdir or "").strip()

    desktop_argv: list[str] | None = None
    cli_resume_argv: list[str] | None = None
    deep_link = ""

    if sid:
        if adapter_type == "claude_cli":
            cli_resume_argv = ["claude", "--resume", sid]
            if cap.get("desktop_handover_supported"):
                desktop_argv = ["claude", "--desktop", "--resume", sid]
        elif adapter_type == "codex_cli":
            cli_resume_argv = ["codex", "resume", sid]
            if cap.get("desktop_handover_supported"):
                desktop_argv = ["codex", "app"]
        elif adapter_type == "antigravity_cli":
            cli_resume_argv = ["agy", "--conversation", sid]
            deep_link = f"conversation://{sid}"
            if cap.get("desktop_handover_supported"):
                desktop_argv = ["agy", "--conversation", sid]

    preferred_argv = desktop_argv or cli_resume_argv
    display_cmd = ""
    if preferred_argv:
        cmd_str = " ".join(shlex.quote(a) for a in preferred_argv)
        display_cmd = f"cd {shlex.quote(wd)} && {cmd_str}" if wd else cmd_str

    return {
        "adapter_type": adapter_type,
        "session_id": sid,
        "workdir": wd,
        "desktop_app_installed": bool(cap.get("desktop_app_installed")),
        "desktop_handover_supported": bool(desktop_argv),
        "cli_resume_supported": bool(cli_resume_argv),
        "desktop_argv": desktop_argv,
        "cli_resume_argv": cli_resume_argv,
        "deep_link": deep_link,
        "display_command": display_cmd,
        "fallback_mode": str(cap.get("fallback_mode") or "cli_only"),
        "notes": str(cap.get("notes") or "No native desktop integration for this adapter; use CLI/report inspection."),
    }
