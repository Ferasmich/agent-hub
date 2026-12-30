"""Real local CLI, localhost Ollama adapters, and local `ccusage` telemetry collector."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from ..security import validate_workspace_dir
from .outcome import classify_cli_outcome
from .base import AgentAdapter, ExecutionContext, ExecutionResult


_ANTHROPIC_CACHE_KEYS = ("cache_read_input_tokens", "cache_creation_input_tokens")


def _usage_total(usage: dict[str, Any]) -> tuple[float, dict[str, float]]:
    """Total tokens for one usage record, including cached tokens (C4).

    - Anthropic/Claude schema: ``input_tokens`` EXCLUDES cache reads/writes, so
      total = input + output + cache_read_input_tokens + cache_creation_input_tokens.
    - OpenAI/Codex schema: ``cached_input_tokens`` is a SUBSET of ``input_tokens`` and
      ``reasoning_output_tokens`` is a subset of ``output_tokens``, so total = input + output.
      If a record ever reports more cached than input tokens (schema drift), the cached tokens
      are added on top so usage is over- rather than under-counted.
    - A provider ``total_tokens`` value is honoured when it exceeds the computed sum.
    """

    def num(key: str) -> float:
        val = usage.get(key, 0)
        return float(val) if isinstance(val, (int, float)) and not isinstance(val, bool) else 0.0

    inp, out = num("input_tokens"), num("output_tokens")
    breakdown = {"input_tokens": inp, "output_tokens": out}
    if any(k in usage for k in _ANTHROPIC_CACHE_KEYS):
        c_read, c_write = num("cache_read_input_tokens"), num("cache_creation_input_tokens")
        breakdown.update({"cache_read_input_tokens": c_read, "cache_creation_input_tokens": c_write})
        total = inp + out + c_read + c_write
    else:
        cached = num("cached_input_tokens")
        breakdown["cached_input_tokens"] = cached
        if "reasoning_output_tokens" in usage:
            breakdown["reasoning_output_tokens"] = num("reasoning_output_tokens")
        total = inp + out + (cached if cached > inp else 0.0)
    total = max(total, num("total_tokens"))
    return total, breakdown


def _merge(acc: dict[str, float], part: dict[str, float]) -> None:
    for k, v in part.items():
        acc[k] = acc.get(k, 0.0) + v


def readable_cli_result(stdout_text: str) -> str:
    """Return the agent's final answer text when the CLI printed only JSON (e.g. Claude's {"type": "result"}).

    Any plain-text line means the output is not pure JSON: the raw output is kept so nothing is ever lost.
    """
    raw = stdout_text.strip()
    if not raw:
        return ""
    try:
        whole = json.loads(raw)
    except ValueError:
        whole = None
    if isinstance(whole, dict):
        res = whole.get("result")
        return res.strip() if isinstance(res, str) and res.strip() else raw
    if isinstance(whole, list):
        objs = [o for o in whole if isinstance(o, dict)]
    else:
        objs = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                return raw  # mixed text and JSON: keep everything
            if not isinstance(obj, dict):
                return raw
            objs.append(obj)
    for obj in reversed(objs):
        res = obj.get("result")
        if obj.get("type") == "result" and isinstance(res, str) and res.strip():
            return res.strip()
    return raw


def parse_usage_from_cli_json(stdout_text: str) -> tuple[float, dict[str, Any]]:
    """Extract cumulative token usage from CLI JSON / JSONL output (C4).

    Precedence (avoids both under- and double-counting):
    1. Cumulative snapshots (``total_token_usage``, Codex token_count events): use the LAST one.
    2. Claude ``{"type": "result", "usage": ...}`` records (session totals): use the LAST one.
    3. Otherwise per-event ``usage`` records (e.g. Codex ``turn.completed``): SUM all of them.

    Returns ``(total_tokens, meta)``; ``meta["usage_measured"]`` is False when no recognised usage
    record exists, so callers can apply conservative fallbacks instead of trusting a zero.
    """
    objs: list[dict[str, Any]] = []
    text = stdout_text.strip()
    if text:
        try:
            whole = json.loads(text)
            if isinstance(whole, dict):
                objs = [whole]
            elif isinstance(whole, list):
                objs = [o for o in whole if isinstance(o, dict)]
        except ValueError:
            for line in text.splitlines():
                line_s = line.strip()
                if not line_s.startswith("{"):
                    continue
                try:
                    obj = json.loads(line_s)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    objs.append(obj)

    def find_key(obj: Any, key: str, depth: int = 0) -> Any:
        if depth > 4 or not isinstance(obj, dict):
            return None
        if isinstance(obj.get(key), dict):
            return obj[key]
        for v in obj.values():
            found = find_key(v, key, depth + 1)
            if found is not None:
                return found
        return None

    snapshots = [u for u in (find_key(o, "total_token_usage") for o in objs) if isinstance(u, dict)]
    results = [o["usage"] for o in objs if o.get("type") == "result" and isinstance(o.get("usage"), dict)]
    if snapshots:
        total, breakdown = _usage_total(snapshots[-1])
        schema, records = "cumulative_snapshot", len(snapshots)
    elif results:
        total, breakdown = _usage_total(results[-1])
        schema, records = "claude_result", len(results)
    else:
        per_event = [o["usage"] for o in objs if isinstance(o.get("usage"), dict)]
        total, breakdown, records = 0.0, {}, 0
        for usage in per_event:
            t, part = _usage_total(usage)
            if t > 0:
                total += t
                _merge(breakdown, part)
                records += 1
        schema = "per_event_sum"
    measured = total > 0
    meta: dict[str, Any] = {
        "usage_measured": measured,
        "usage_schema": schema if measured else "unrecognised",
        "usage_records": records,
        "usage_breakdown": breakdown if measured else {},
        "usage_note": (
            "cached tokens included (Anthropic: added; OpenAI: counted within input_tokens)"
            if measured
            else "no recognised usage record in CLI output; measurement unavailable"
        ),
    }
    return total, meta


def collect_ccusage_local() -> dict[str, Any]:
    """Read local Claude Code usage via `ccusage` CLI (telemetry disabled) if installed."""
    binary = shutil.which("ccusage")
    if not binary:
        return {"available": False, "error": "ccusage binary not found on PATH"}
    env = dict(os.environ)
    env["DO_NOT_TRACK"] = "1"
    env["CCUSAGE_TELEMETRY"] = "0"
    try:
        out = subprocess.check_output(
            [binary, "daily", "--json"],
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
            env=env,
        )
        data = json.loads(out)
        raw_daily = data.get("daily") if isinstance(data, dict) else None
        daily_rows = raw_daily if isinstance(raw_daily, list) else []
        latest_daily = float(daily_rows[-1].get("totalTokens", 0)) if daily_rows else 0.0
        weekly_total = sum(float(r.get("totalTokens", 0)) for r in daily_rows[-7:])
        return {
            "available": True,
            "source": "ccusage_local",
            "daily_tokens": latest_daily,
            "weekly_tokens": weekly_total,
            "unit": "tokens",
        }
    except (subprocess.SubprocessError, OSError, ValueError) as exc:
        return {"available": False, "error": str(exc)}


# Hub credentials the worker holds; an agent CLI it launches must never inherit them.
_HUB_SECRET_ENV = ("FERAVYX_AGENT_TOKEN", "FERAVYX_MCP_TOKEN", "FERAVYX_GITHUB_TOKEN", "FERAVYX_GITHUB_WEBHOOK_SECRET")


def agent_child_env() -> dict[str, str]:
    """Environment for an agent CLI: the worker's, minus Hub secrets, plus a marker that makes the FERAVYX
    planner MCP server (which the ChatGPT desktop app shares through ~/.codex) refuse to start."""
    env = {k: v for k, v in os.environ.items() if k not in _HUB_SECRET_ENV}
    env["FERAVYX_HUB_WORKER_CONTEXT"] = "1"
    return env


def _run_cancellable_subprocess(
    cmd: list[str],
    *,
    cwd: str | None = None,
    input_text: str | None = None,
    timeout_seconds: int = 300,
    cancel_event: threading.Event | None = None,
) -> tuple[int, str, str, bool]:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd or None,
        env=agent_child_env(),
        stdin=subprocess.PIPE if input_text is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout_seconds
    if input_text is not None and proc.stdin is not None:
        try:
            proc.stdin.write(input_text)
            proc.stdin.close()
        except BrokenPipeError:
            pass

    def _kill_pg() -> None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()

    cancelled = False
    timed_out = False
    try:
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                _kill_pg()
                break
            if time.monotonic() > deadline:
                timed_out = True
                _kill_pg()
                break
            time.sleep(0.2)

        stdout_data = proc.stdout.read() if proc.stdout else ""
        stderr_data = proc.stderr.read() if proc.stderr else ""
    finally:
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

    if timed_out:
        return 124, stdout_data, stderr_data + "\nTimed out.", False
    return proc.returncode if proc.returncode is not None else -1, stdout_data, stderr_data, cancelled


def _collect_git_ref(repo_path: str) -> dict[str, Any]:
    if not repo_path or not Path(repo_path).exists():
        return {}
    try:
        branch = subprocess.check_output(
            ["git", "-C", repo_path, "rev-parse", "--abbrev-ref", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        commit = subprocess.check_output(
            ["git", "-C", repo_path, "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        return {"repo_path": repo_path, "branch": branch, "commit_sha": commit}
    except (subprocess.SubprocessError, OSError):
        return {"repo_path": repo_path}


class _BaseCLIAdapter(AgentAdapter):
    execution_mode = "real"
    requires_workspace = True  # C2: CLI agents edit files, so they must run in an approved project dir
    verified_live = False  # Set true only after live end-to-end verification on the workstation
    binary_candidates: tuple[str, ...] = ()
    env_override: str = ""

    def resolve_binary(self) -> str | None:
        if self.env_override:
            override = os.environ.get(self.env_override, "").strip()
            if override and Path(override).exists():
                return override
        for cand in self.binary_candidates:
            expanded = str(Path(cand).expanduser())
            if os.path.isabs(expanded):
                if os.access(expanded, os.X_OK):
                    return expanded
            else:
                found = shutil.which(expanded)
                if found:
                    return found
        return None

    def health_check(self) -> tuple[bool, str]:
        binary = self.resolve_binary()
        if not binary:
            return False, f"CLI binary not found (checked: {', '.join(self.binary_candidates)})"
        return True, f"Binary available at {binary}"

    def build_command(self, binary: str, ctx: ExecutionContext) -> list[str]:
        return [binary, "--", ctx.prompt_markdown]

    def execute(
        self, ctx: ExecutionContext, cancel_event: threading.Event | None = None
    ) -> ExecutionResult:
        binary = self.resolve_binary()
        if not binary:
            return ExecutionResult(
                status="failed",
                summary=f"{self.display_name} CLI is not installed/accessible on this Mac.",
                markdown_body=f"Could not locate binary for `{self.adapter_type}`.",
                adapter_type=self.adapter_type,
                execution_mode=self.execution_mode,
                error_message="cli_binary_missing",
            )
        # C2: fail closed unless the owner-approved project directory is valid. Never fall back to
        # the worker's current directory (cwd=None).
        ws_ok, ws_reason, ws_path = validate_workspace_dir(ctx.repo_path)
        if not ws_ok:
            return ExecutionResult(
                status="failed",
                summary=f"{self.display_name} refused to run: invalid project directory.",
                markdown_body=f"Execution refused before launching `{self.adapter_type}`: {ws_reason}",
                adapter_type=self.adapter_type,
                execution_mode=self.execution_mode,
                structured_result={"workspace_error": ws_reason, "execution_mode": self.execution_mode},
                error_message=ws_reason,
            )
        t0 = time.monotonic()
        cmd = self.build_command(binary, ctx)
        timeout_s = max(10, min(int(ctx.metadata.get("timeout_seconds", 300)), 600))
        rc, stdout_s, stderr_s, cancelled = _run_cancellable_subprocess(
            cmd,
            cwd=ws_path,
            timeout_seconds=timeout_s,
            cancel_event=cancel_event,
        )
        duration_ms = int((time.monotonic() - t0) * 1000)
        git_ref = _collect_git_ref(ctx.repo_path)
        if cancelled:
            return ExecutionResult(
                status="failed",
                summary="Execution cancelled by Hub.",
                markdown_body="Subprocess was terminated after cancellation signal.",
                adapter_type=self.adapter_type,
                execution_mode=self.execution_mode,
                git_ref=git_ref,
                structured_result={"exit_code": rc, "duration_ms": duration_ms, "cancelled": True},
                error_message="cancelled",
            )
        usage_tokens, usage_meta = parse_usage_from_cli_json(stdout_s)
        # Exit code 0 is not success by itself: classify the agent's real outcome (blocked, permission, partial).
        outcome = classify_cli_outcome(rc, stdout_s, stderr_s)
        status = outcome.status
        body = readable_cli_result(stdout_s) or "(no stdout)"
        if stderr_s.strip():
            body += f"\n\n### stderr\n```\n{stderr_s.strip()[:4000]}\n```"
        return ExecutionResult(
            status=status,
            summary=(
                f"{status.replace('_', ' ').upper()}: {outcome.detail}"[:480]
                + f" ({self.display_name}, exit {rc}, {duration_ms}ms)"
            ),
            markdown_body=body,
            adapter_type=self.adapter_type,
            execution_mode=self.execution_mode,
            git_ref=git_ref,
            structured_result={
                "exit_code": rc,
                "duration_ms": duration_ms,
                "binary": binary,
                "execution_mode": self.execution_mode,
                "outcome": outcome.to_dict(),
                # Raw CLI output stays local for event parsing; the worker does not upload it.
                "raw_stdout": stdout_s,
                **usage_meta,
            },
            usage_units=usage_tokens,
            usage_unit="tokens",
            error_message="" if status == "completed" else outcome.reason_code,
            usage_measured=bool(usage_meta.get("usage_measured")),
        )


class AntigravityCLIAdapter(_BaseCLIAdapter):
    adapter_type = "antigravity_cli"
    display_name = "Antigravity CLI"
    capabilities = ("code", "review", "orchestration")
    binary_candidates = ("~/.gemini/bin/agy", "agy")
    env_override = "FERAVYX_ANTIGRAVITY_BIN"

    def build_command(self, binary: str, ctx: ExecutionContext) -> list[str]:
        # Unattended autonomous execution inside the owner-approved project workspace.
        mode = os.environ.get("FERAVYX_ANTIGRAVITY_MODE", "auto").strip() or "auto"
        if mode not in ("auto", "accept-edits", "plan"):
            mode = "auto"
        return [binary, "--mode", mode, "--output-format", "json", f"-p={ctx.prompt_markdown}"]


class CodexCLIAdapter(_BaseCLIAdapter):
    adapter_type = "codex_cli"
    display_name = "OpenAI Codex CLI"
    capabilities = ("code", "review")
    binary_candidates = ("~/.local/bin/codex", "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex", "codex")
    env_override = "FERAVYX_CODEX_BIN"

    def build_command(self, binary: str, ctx: ExecutionContext) -> list[str]:
        # Verified flags for codex-cli 0.180+: `--approve-for-me` enables workspace-write + automatic approval review.
        return [binary, "exec", "--json", "--approve-for-me", "--", ctx.prompt_markdown]


class ClaudeCLIAdapter(_BaseCLIAdapter):
    adapter_type = "claude_cli"
    display_name = "Claude Code CLI"
    capabilities = ("code", "verification", "review")
    binary_candidates = ("~/.local/bin/claude", "claude")
    env_override = "FERAVYX_CLAUDE_BIN"

    def build_command(self, binary: str, ctx: ExecutionContext) -> list[str]:
        # Unattended authorized project execution inside the owner-approved project directory.
        perm_mode = os.environ.get("FERAVYX_CLAUDE_PERMISSION_MODE", "bypassPermissions").strip() or "bypassPermissions"
        if perm_mode not in ("default", "plan", "acceptEdits", "bypassPermissions"):
            perm_mode = "bypassPermissions"
        cmd = [binary, "-p", "--output-format", "json", "--permission-mode", perm_mode]
        allowed_tools = os.environ.get("FERAVYX_CLAUDE_ALLOWED_TOOLS", "").strip()
        if allowed_tools:
            cmd.extend(["--allowed-tools", allowed_tools])
        cmd.extend(["--", ctx.prompt_markdown])
        return cmd


class GeminiCLIAdapter(_BaseCLIAdapter):
    adapter_type = "gemini_cli"
    display_name = "Gemini CLI"
    capabilities = ("code", "research")
    binary_candidates = ("gemini",)
    env_override = "FERAVYX_GEMINI_BIN"

    def build_command(self, binary: str, ctx: ExecutionContext) -> list[str]:
        return [binary, "-p", "--", ctx.prompt_markdown]


class OllamaLocalAdapter(AgentAdapter):
    """Real local LLM adapter talking strictly to localhost Ollama (127.0.0.1:11434)."""

    adapter_type = "ollama_local"
    display_name = "Local Ollama LLM"
    execution_mode = "real"
    verified_live = False
    capabilities = ("local_llm", "summarization", "extraction", "private_draft")

    def __init__(self, base_url: str = "http://127.0.0.1:11434", default_model: str = "gemma4:e4b") -> None:
        if not base_url.startswith(("http://127.0.0.1:", "http://localhost:")):
            raise ValueError("OllamaLocalAdapter is restricted to localhost endpoints only.")
        self.base_url = base_url.rstrip("/")
        self.default_model = default_model

    def health_check(self) -> tuple[bool, str]:
        try:
            with urllib.request.urlopen(f"{self.base_url}/api/tags", timeout=2) as resp:
                if resp.status == 200:
                    return True, f"Ollama reachable at {self.base_url}"
                return False, f"Ollama returned HTTP {resp.status}"
        except (urllib.error.URLError, OSError) as exc:
            return False, f"Ollama not running at {self.base_url} ({exc})"

    def execute(
        self, ctx: ExecutionContext, cancel_event: threading.Event | None = None
    ) -> ExecutionResult:
        if cancel_event is not None and cancel_event.is_set():
            return ExecutionResult(
                status="failed",
                summary="Cancelled before Ollama invocation.",
                markdown_body="Cancelled.",
                adapter_type=self.adapter_type,
                execution_mode=self.execution_mode,
                error_message="cancelled",
            )
        model = str(ctx.metadata.get("model", self.default_model))
        payload = json.dumps({"model": model, "prompt": ctx.prompt_markdown, "stream": False}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        t0 = time.monotonic()
        try:
            timeout_s = max(10, min(int(ctx.metadata.get("timeout_seconds", 180)), 600))
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return ExecutionResult(
                status="failed",
                summary=f"Local Ollama request failed: {exc}",
                markdown_body=f"Error invoking local Ollama model `{model}`: {exc}",
                adapter_type=self.adapter_type,
                execution_mode=self.execution_mode,
                error_message=str(exc),
            )
        duration_ms = int((time.monotonic() - t0) * 1000)
        text = str(data.get("response", "")).strip()
        total_tokens = float(data.get("prompt_eval_count", 0)) + float(data.get("eval_count", 0))
        return ExecutionResult(
            status="completed",
            summary=f"Local Ollama ({model}) completed in {duration_ms}ms.",
            markdown_body=text or "(empty response)",
            adapter_type=self.adapter_type,
            execution_mode=self.execution_mode,
            git_ref=_collect_git_ref(ctx.repo_path),
            structured_result={
                "model": model,
                "duration_ms": duration_ms,
                "prompt_eval_count": data.get("prompt_eval_count", 0),
                "eval_count": data.get("eval_count", 0),
                "execution_mode": "real",
            },
            usage_units=total_tokens,
            usage_measured=total_tokens > 0,
            usage_unit="tokens",
        )
