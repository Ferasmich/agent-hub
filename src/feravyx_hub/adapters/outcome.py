"""Deterministic classification of an agent CLI run's real outcome (no LLM calls).

A CLI exiting with code 0 only means the process ended cleanly. The agent may still have stopped because
a tool permission was refused, declared itself BLOCKED, or finished only part of the work. This module
reads the CLI's structured result and an explicit status line at the top of the agent's final message.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

# Report statuses the Hub accepts (see HubService.submit_report).
REPORT_STATUSES: tuple[str, ...] = (
    "completed",
    "failed",
    "partial",
    "blocked",
    "waiting_for_permission",
    "interrupted",
)

# An explicit status declaration on one of the first lines of the final message, e.g.
# "**Status: BLOCKED.**", "BLOCKED: no edits made", "Status - partially completed", "## Result: FAILED".
_STATUS_LINE = re.compile(
    r"^(?:status|result|outcome|state)?\s*[:=\-–—]?\s*"
    r"(blocked|partial(?:ly)?(?:\s+complete(?:d)?)?|failed|failure|incomplete|"
    r"waiting\s+for\s+(?:permission|approval)|needs?\s+(?:permission|approval)|"
    r"completed?|done|success(?:ful)?)\b",
    re.IGNORECASE,
)
_MARKUP = re.compile(r"[*_`#>\[\]]+")


@dataclass
class CLIOutcome:
    status: str
    reason_code: str
    detail: str
    final_text: str = ""
    signals: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "reason_code": self.reason_code, "detail": self.detail, "signals": self.signals}


def _json_objects(stdout: str) -> list[dict[str, Any]]:
    text = stdout.strip()
    if not text:
        return []
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return [obj]
        if isinstance(obj, list):
            return [o for o in obj if isinstance(o, dict)]
    except ValueError:
        pass
    out: list[dict[str, Any]] = []
    for line in text.splitlines():  # JSON Lines (codex exec --json, stream-json)
        line = line.strip()
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                out.append(obj)
    return out


def _final_text(objs: list[dict[str, Any]], stdout: str) -> str:
    for obj in reversed(objs):
        if isinstance(obj.get("result"), str):  # Claude Code result object
            return obj["result"]
        item = obj.get("item")
        if isinstance(item, dict) and item.get("type") in ("agent_message", "assistant_message"):
            if isinstance(item.get("text"), str):  # codex exec --json
                return item["text"]
        for key in ("response", "text", "final_message", "output"):
            if isinstance(obj.get(key), str) and obj[key].strip():
                return obj[key]
    return "" if objs else stdout


def _declared_status(text: str) -> tuple[str, str]:
    """Return (normalized status, matched line) from the first few non-empty lines, or ("", "")."""
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()][:5]
    for raw in lines:
        line = _MARKUP.sub("", raw).strip()
        m = _STATUS_LINE.match(line)
        if not m:
            continue
        word = m.group(1).lower()
        if word.startswith("blocked"):
            return "blocked", raw
        if word.startswith(("partial", "incomplete")):
            return "partial", raw
        if word.startswith(("fail",)):
            return "failed", raw
        if word.startswith(("waiting", "need")):
            return "waiting_for_permission", raw
        return "completed", raw
    return "", ""


def classify_cli_outcome(exit_code: int | None, stdout: str, stderr: str = "") -> CLIOutcome:
    objs = _json_objects(stdout)
    result_obj = next((o for o in reversed(objs) if "is_error" in o or "subtype" in o or "permission_denials" in o), {})
    final_text = _final_text(objs, stdout)
    declared, declared_line = _declared_status(final_text)
    denials = result_obj.get("permission_denials") or []
    denied_tools = sorted({str(d.get("tool_name", "?")) for d in denials if isinstance(d, dict)})
    signals: dict[str, Any] = {
        "exit_code": exit_code,
        "declared_status": declared or None,
        "permission_denials": len(denials),
        "denied_tools": denied_tools,
        "is_error": result_obj.get("is_error"),
        "subtype": result_obj.get("subtype"),
    }
    first_line = declared_line or next((ln.strip() for ln in final_text.splitlines() if ln.strip()), "")
    first_line = first_line[:300]

    if exit_code not in (0, None):
        if declared == "blocked":
            return CLIOutcome("blocked", "agent_reported_blocked", first_line, final_text, signals)
        return CLIOutcome("failed", f"exit_code_{exit_code}", first_line or f"CLI exited with code {exit_code}.", final_text, signals)
    if result_obj.get("is_error") is True or str(result_obj.get("subtype") or "").startswith("error_during"):
        return CLIOutcome("failed", "cli_reported_error", first_line or str(result_obj.get("subtype")), final_text, signals)
    if str(result_obj.get("subtype") or "") == "error_max_turns":
        return CLIOutcome("partial", "max_turns_reached", "The agent stopped at its turn limit.", final_text, signals)
    if denials and declared != "completed":
        return CLIOutcome(
            "waiting_for_permission",
            "tool_permission_denied",
            f"{len(denials)} tool call(s) were refused ({', '.join(denied_tools)}). " + first_line,
            final_text,
            signals,
        )
    if declared in ("blocked", "partial", "failed", "waiting_for_permission"):
        code = {
            "blocked": "agent_reported_blocked",
            "partial": "agent_reported_partial",
            "failed": "agent_reported_failed",
            "waiting_for_permission": "agent_requested_permission",
        }[declared]
        return CLIOutcome(declared, code, first_line, final_text, signals)
    if not final_text.strip():
        return CLIOutcome("failed", "empty_output", "The CLI exited cleanly but produced no result.", final_text, signals)
    return CLIOutcome("completed", "completed", first_line, final_text, signals)
