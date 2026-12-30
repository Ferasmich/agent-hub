"""Local Mac worker for polling assignments, renewing leases, executing adapters, and uploading results."""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import signal
import socket
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .adapters import AdapterRegistry, ExecutionContext, build_default_registry
from .security import open_bearer_request, validate_workspace_dir


class HubHTTPError(RuntimeError):
    """A definitive HTTP error answer from the Hub (C3: distinguishes rejection from network failure)."""

    def __init__(self, status: int, code: str, method: str, path: str, body: str) -> None:
        super().__init__(f"Hub HTTP {status} ({code}) on {method} {path}: {body[:500]}")
        self.status = status
        self.code = code

    @property
    def transient(self) -> bool:
        return self.status in (408, 429) or self.status >= 500


def is_transient_error(exc: BaseException) -> bool:
    """Network-level failures and 5xx/429 are retryable; 4xx answers from the Hub are definitive."""
    if isinstance(exc, HubHTTPError):
        return exc.transient
    return isinstance(exc, (urllib.error.URLError, TimeoutError, ConnectionError, OSError))


def _parse_utc(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(raw))
    except (TypeError, ValueError):
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class HTTPHubClient:
    """Standardized HTTP client used by local Mac workers to talk to FERAVYX Agent Hub."""

    def __init__(self, hub_url: str, agent_token: str, timeout: int = 30) -> None:
        cleaned = hub_url.rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("hub_url must start with http:// or https://")
        self.hub_url = cleaned
        self.agent_token = agent_token
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.hub_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {self.agent_token}",
            "Accept": "application/json",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with open_bearer_request(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                code = str(json.loads(err_body).get("error", ""))
            except (ValueError, AttributeError):
                code = ""
            raise HubHTTPError(exc.code, code, method, path, err_body) from exc

    def heartbeat(self, agent_id: str, status: str = "online") -> dict[str, Any]:
        for attempt in range(2):
            try:
                return self._request("POST", f"/api/v1/agents/{agent_id}/heartbeat", {"status": status})
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt == 1:
                    raise
                time.sleep(1.5)
        return {}

    def claim_next(self, agent_id: str, worker_id: str) -> dict[str, Any]:
        for attempt in range(2):
            try:
                return self._request("POST", "/api/v1/workers/claim", {"agent_id": agent_id, "worker_id": worker_id})
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt == 1:
                    raise
                time.sleep(1.5)
        return {"claimed": False, "reason": "transient_error", "assignment": None}

    def start_assignment(self, assignment_id: str, worker_id: str) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/assignments/{assignment_id}/start", {"worker_id": worker_id})

    def renew_lease(self, assignment_id: str, worker_id: str) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/assignments/{assignment_id}/renew-lease", {"worker_id": worker_id})

    def get_assignment(self, assignment_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/assignments/{assignment_id}")

    def fail_assignment(
        self, assignment_id: str, worker_id: str, error_message: str, retryable: bool = True
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/assignments/{assignment_id}/fail",
            {"worker_id": worker_id, "error_message": error_message, "retryable": retryable},
        )

    def submit_report(self, assignment_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/api/v1/assignments/{assignment_id}/reports", payload)

    def record_execution_events(
        self, assignment_id: str, events: list[dict[str, Any]], session_id: str = ""
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/assignments/{assignment_id}/execution-events",
            {"events": events, "session_id": session_id},
        )

    def upload_report_file(
        self, report_id: str, filename: str, content: bytes, content_type: str = "text/plain"
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/reports/{report_id}/files",
            {
                "filename": filename,
                "content_type": content_type,
                "content_base64": base64.b64encode(content).decode("ascii"),
            },
        )



def local_copy_root() -> Path:
    """Folder where workers keep a copy of every instruction and report (FERAVYX_LOCAL_DIR, default ~/FERAVYX)."""
    return Path(os.environ.get("FERAVYX_LOCAL_DIR", "~/FERAVYX")).expanduser()


def save_local_copy(agent_name: str, kind: str, asg: dict[str, Any], body: str) -> Path | None:
    """Best-effort private copy (folders 0700, file created 0600); never blocks or fails the assignment."""
    try:
        safe_agent = re.sub(r"[^A-Za-z0-9_-]+", "_", agent_name or "").strip("_")[:64] or "agent"
        safe_title = re.sub(r"[^A-Za-z0-9]+", "-", str(asg.get("title") or "")).strip("-").lower()[:50] or "untitled"
        safe_kind = "reports" if kind == "reports" else "instructions"
        root_raw = local_copy_root()
        if not root_raw.exists():
            root_raw.mkdir(parents=True, mode=0o700)  # only a root we create is made private
        root = root_raw.resolve()
        folder = root / safe_agent / safe_kind
        for d in (root / safe_agent, folder):
            if not d.exists():
                d.mkdir(mode=0o700)
            if d.is_symlink():
                return None
        stamp = time.strftime("%Y-%m-%d_%H%M")
        suffix = re.sub(r"[^A-Za-z0-9]+", "", str(asg.get("id") or ""))[-8:]
        path = (folder / f"{stamp}_{safe_title}_{suffix}.md").resolve()
        if not path.is_relative_to(root) or path.parent != folder.resolve():
            return None
        header = f"# {asg.get('title', '')}\n\nAssignment: {asg.get('id', '')}\nProject: {asg.get('project_id', '')}\n\n"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(header + body)
        os.chmod(path, 0o600)
        return path
    except Exception:  # noqa: BLE001 - local copy is a convenience only
        return None

class LocalWorker:
    """Runs on the local Mac to claim assignments, renew leases, execute via adapter, and upload reports.

    C3 guarantees:
    - The lease watcher survives transient network/5xx errors and keeps renewing and checking for
      cancellation; it never exits silently.
    - If the Hub definitively rejects a renewal (lease expired, reassigned, cancelled, token revoked),
      or renewals keep failing until the local lease deadline minus a safety margin, the subprocess is
      cancelled before the Hub can hand the task to another worker (no duplicate execution).
    - A report is never submitted for a lost lease; report submission retries transient failures and
      treats an already-completed assignment as delivered (idempotent).
    """

    def __init__(
        self,
        *,
        client: HTTPHubClient,
        agent_id: str,
        agent_name: str,
        adapter_type: str,
        worker_id: str | None = None,
        registry: AdapterRegistry | None = None,
        repo_path: str = "",
        poll_interval: float = 3.0,
        lease_renew_interval: float = 60.0,
        watch_interval: float = 2.0,
        lease_safety_margin: float = 15.0,
        report_retry_attempts: int = 4,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.client = client
        self.agent_id = agent_id
        self.agent_name = agent_name
        self.adapter_type = adapter_type
        # C3: unique per process so two workers for the same agent on one host never share a lease id
        self.worker_id = worker_id or f"wrk_{socket.gethostname()}_{agent_name}_{secrets.token_hex(4)}"
        self.registry = registry or build_default_registry()
        # Only used by adapters that do not touch files (e.g. git ref for simulated/Ollama). File-editing
        # adapters run exclusively in the owner-approved project directory supplied by the Hub (C2).
        self.repo_path = repo_path
        self.poll_interval = poll_interval
        self.lease_renew_interval = lease_renew_interval
        self.watch_interval = watch_interval
        self.lease_safety_margin = lease_safety_margin
        self.report_retry_attempts = max(1, report_retry_attempts)
        self._sleep = sleep
        self._stop_event = threading.Event()

    # ------------------------------------------------------------------
    def _lease_remaining(self, expires_iso: Any) -> float | None:
        exp = _parse_utc(str(expires_iso)) if expires_iso else None
        if exp is None:
            return None
        return (exp - datetime.now(timezone.utc)).total_seconds()

    def _fail_safely(self, asg_id: str, message: str, *, retryable: bool) -> None:
        try:
            self.client.fail_assignment(asg_id, self.worker_id, message, retryable=retryable)
        except Exception:  # noqa: BLE001 - lease expiry will requeue/fail it server-side
            pass

    def run_once(self) -> dict[str, Any]:
        adapter = self.registry.get(self.adapter_type)
        if not adapter:
            raise RuntimeError(f"Adapter '{self.adapter_type}' is not registered.")

        # claim_next atomically refreshes last_heartbeat_at on the Hub, avoiding a redundant round-trip.
        claim_resp = self.client.claim_next(self.agent_id, self.worker_id)
        if not claim_resp.get("claimed") or not claim_resp.get("assignment"):
            return {"executed": False, "reason": claim_resp.get("reason", "idle"), "claim": claim_resp}

        asg = claim_resp["assignment"]
        asg_id = str(asg["id"])

        # C2: file-editing adapters run ONLY in the owner-approved project directory (never the
        # worker's cwd or a worker-supplied fallback). Fail closed and notify the owner otherwise.
        approved_repo_path = str(asg.get("approved_repo_path") or "")
        if getattr(adapter, "requires_workspace", False):
            ws_ok, ws_reason, ws_path = validate_workspace_dir(approved_repo_path)
            if not ws_ok:
                self._fail_safely(asg_id, f"Execution refused: {ws_reason}", retryable=False)
                return {"executed": False, "assignment_id": asg_id, "status": "refused", "reason": ws_reason}
            exec_repo_path = ws_path
        else:
            exec_repo_path = approved_repo_path or self.repo_path

        save_local_copy(self.agent_name, "instructions", asg, str(asg.get("project_preamble") or "") + str(asg["prompt_markdown"]))
        started = self.client.start_assignment(asg_id, self.worker_id)
        lease_expires = (started or {}).get("claim_lease_expires_at") or asg.get("claim_lease_expires_at")
        initial_remaining = self._lease_remaining(lease_expires)
        # Safety margin scales with the lease so short leases are not cancelled immediately.
        margin = self.lease_safety_margin
        if initial_remaining is not None and initial_remaining > 0:
            margin = min(margin, max(initial_remaining / 4.0, 0.5))

        cancel_event = threading.Event()
        stop_watch = threading.Event()
        outcome: dict[str, str] = {}

        def _watch() -> None:
            nonlocal lease_expires
            last_renew = time.monotonic()
            consecutive_errors = 0
            while not stop_watch.wait(self.watch_interval):
                try:
                    latest = self.client.get_assignment(asg_id)
                    status = latest.get("status")
                    if status == "cancelled":
                        outcome["reason"] = "cancelled"
                        cancel_event.set()
                        return
                    holder = latest.get("claimed_by_worker_id")
                    if status not in ("claimed", "running") or (holder and holder != self.worker_id):
                        outcome["reason"] = f"lease_lost:{status}"
                        cancel_event.set()
                        return
                    if latest.get("claim_lease_expires_at"):
                        lease_expires = latest["claim_lease_expires_at"]
                    remaining = self._lease_remaining(lease_expires)
                    renew_due = time.monotonic() - last_renew >= self.lease_renew_interval or (
                        remaining is not None and remaining <= margin * 2
                    )
                    if renew_due:
                        renewed = self.client.renew_lease(asg_id, self.worker_id)
                        lease_expires = renewed.get("claim_lease_expires_at", lease_expires)
                        last_renew = time.monotonic()
                    consecutive_errors = 0
                except Exception as exc:  # noqa: BLE001
                    if not is_transient_error(exc):
                        # Definitive rejection (409 lease_expired/conflict, 401 revoked, 403, 404)
                        outcome["reason"] = f"lease_rejected:{exc}"
                        cancel_event.set()
                        return
                    consecutive_errors += 1
                    outcome["last_transient_error"] = str(exc)[:200]
                # Fail-safe against duplicate execution: stop before the Hub can requeue the task.
                remaining = self._lease_remaining(lease_expires)
                if remaining is not None and remaining <= margin:
                    outcome["reason"] = f"lease_deadline_unrenewed(errors={consecutive_errors})"
                    cancel_event.set()
                    return

        watcher = threading.Thread(target=_watch, daemon=True, name=f"lease-watch-{asg_id}")
        watcher.start()

        try:
            ctx = ExecutionContext(
                assignment_id=asg_id,
                project_id=str(asg["project_id"]),
                agent_id=self.agent_id,
                agent_name=self.agent_name,
                title=str(asg["title"]),
                prompt_markdown=str(asg.get("project_preamble") or "") + str(asg["prompt_markdown"]),
                repo_path=exec_repo_path,
                metadata=dict(asg.get("metadata") or {}),
            )
            result = adapter.execute(ctx, cancel_event=cancel_event)
        except Exception as exc:  # noqa: BLE001
            stop_watch.set()
            watcher.join(timeout=self.watch_interval * 2)
            if cancel_event.is_set():
                return {"executed": True, "assignment_id": asg_id, "status": "aborted", "reason": outcome.get("reason")}
            self._fail_safely(asg_id, str(exc), retryable=True)
            return {"executed": True, "assignment_id": asg_id, "status": "failed", "error": str(exc)}
        finally:
            stop_watch.set()
        watcher.join(timeout=self.watch_interval * 2)

        if cancel_event.is_set():
            reason = outcome.get("reason", "cancelled")
            status = "cancelled" if reason == "cancelled" else "lease_lost"
            # Never report on a lost lease: the Hub may already have reassigned the task.
            return {"executed": True, "assignment_id": asg_id, "status": status, "reason": reason}

        # Capture structured execution events, session_id & permission requests for desktop inspection
        from .desktop_sessions import parse_structured_events, sanitize_session_id

        raw_for_parse = str(result.structured_result.get("raw_stdout") or result.markdown_body or "")
        parsed_sid, parsed_events, _perms = parse_structured_events(self.adapter_type, raw_for_parse)
        cli_sid = sanitize_session_id(
            str(
                result.structured_result.get("cli_session_id")
                or result.structured_result.get("session_id")
                or parsed_sid
            )
        )
        if parsed_events or cli_sid:
            try:
                self.client.record_execution_events(
                    asg_id,
                    parsed_events or [{"event_kind": "completed", "summary": result.summary[:240], "details": {}}],
                    session_id=cli_sid,
                )
            except Exception:  # noqa: BLE001 - best-effort; never block report submission
                pass

        payload = {
            "worker_id": self.worker_id,
            "status": result.status,
            "summary": result.summary,
            "markdown_body": result.markdown_body,
            "git_ref": result.git_ref,
            "structured_result": {k: v for k, v in result.structured_result.items() if k != "raw_stdout"},
            "usage_units": result.usage_units,
            "usage_unit": result.usage_unit,
            "usage_measured": result.usage_measured,
            "cli_session_id": cli_sid,
        }
        report = self._submit_report_with_retry(asg_id, payload)
        save_local_copy(
            self.agent_name,
            "reports",
            asg,
            f"Status: {result.status}\n\n{result.summary}\n\n{result.markdown_body}",
        )
        return {"executed": True, "assignment_id": asg_id, "status": result.status, "report": report}

    def _submit_report_with_retry(self, asg_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Retry transient failures; a 409 after a lost response means the first attempt landed."""
        had_transient_failure = False
        last_exc: Exception | None = None
        for attempt in range(self.report_retry_attempts):
            try:
                return self.client.submit_report(asg_id, payload)
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if isinstance(exc, HubHTTPError) and exc.status == 409 and had_transient_failure:
                    try:
                        latest = self.client.get_assignment(asg_id)
                    except Exception:  # noqa: BLE001
                        latest = {}
                    if latest.get("status") in ("completed", "failed"):
                        return {"delivered": True, "deduplicated": True, "assignment_status": latest.get("status")}
                if not is_transient_error(exc):
                    raise
                had_transient_failure = True
                self._sleep(min(2.0 ** attempt, 10.0))
        assert last_exc is not None
        raise last_exc

    def run_forever(self) -> None:
        def _handle_sig(_signum: int, _frame: Any) -> None:
            self._stop_event.set()

        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)

        while not self._stop_event.is_set():
            try:
                res = self.run_once()
                if res.get("executed"):
                    print(f"[{self.worker_id}] Processed {res.get('assignment_id')} -> {res.get('status')}", flush=True)
                elif res.get("status") == "refused":
                    print(f"[{self.worker_id}] Refused {res.get('assignment_id')}: {res.get('reason')}", flush=True)
            except Exception as exc:  # noqa: BLE001
                print(f"[{self.worker_id}] Worker poll error: {exc}", flush=True)
            self._stop_event.wait(self.poll_interval)
        try:
            self.client.heartbeat(self.agent_id, status="offline")
        except Exception:  # noqa: BLE001
            pass
