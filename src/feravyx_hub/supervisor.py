"""Deterministic Supervisor: process ownership, sleep/wake recovery, blocker visibility, and resource guard.

Zero LLM calls are made by this module.
"""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import signal
import socket
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .adapters.cli_adapters import collect_ccusage_local
from .audit import record_audit
from .config import HubConfig
from .db import Database, utc_now_iso
from .lifecycle import (
    PROTECTED_PAUSE_CODES,
    apply_blocker_state,
    emit_outbox_event,
    evaluate_claimability,
    is_emergency_stopped,
)
from .notifier import OutboxNotifier
from .policies import UsageGuard
from .security import open_bearer_request


def _default_uptime() -> float:
    if hasattr(time, "CLOCK_UPTIME_RAW"):
        return time.clock_gettime(time.CLOCK_UPTIME_RAW)
    return time.monotonic()


def inspect_process(pid: int) -> dict[str, Any]:
    """Deterministically inspect a process's lstart, stat, cpu, and rss using `ps`."""
    if pid <= 0:
        return {"alive": False}
    try:
        out = subprocess.check_output(
            ["ps", "-o", "lstart=,stat=,%cpu=,rss=", "-p", str(pid)],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
    except (subprocess.SubprocessError, OSError):
        return {"alive": False}
    if not out:
        return {"alive": False}
    # lstart is 5 space-separated fields (e.g. "Sun Dec 27 01:58:03 2026") followed by stat, cpu, rss
    parts = out.split()
    if len(parts) < 8:
        return {"alive": True, "lstart": out, "stat": "", "cpu": 0.0, "rss_kb": 0}
    lstart = " ".join(parts[:5])
    stat = parts[5]
    try:
        cpu = float(parts[6])
    except ValueError:
        cpu = 0.0
    try:
        rss_kb = int(parts[7])
    except ValueError:
        rss_kb = 0
    return {"alive": True, "lstart": lstart, "stat": stat, "cpu": cpu, "rss_kb": rss_kb}


def capture_git_checkpoint(repo_path: str) -> str:
    """Create a non-destructive git snapshot (`git stash create`) without modifying the working tree."""
    if not repo_path or not Path(repo_path).exists():
        return ""
    try:
        ref = subprocess.check_output(
            ["git", "-C", repo_path, "stash", "create"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        if ref:
            return ref
        return subprocess.check_output(
            ["git", "-C", repo_path, "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
    except (subprocess.SubprocessError, OSError):
        return ""


def terminate_process_group(pgid: int, *, force_after_seconds: float = 5.0) -> bool:
    """Safely terminate an owned process group (SIGTERM -> SIGKILL)."""
    if pgid <= 0:
        return False
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    deadline = time.monotonic() + force_after_seconds
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.1)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    return True


def build_continuation_prompt(
    *,
    original_prompt: str,
    checkpoint_ref: str,
    repo_path: str,
    blocker_code: str,
    recent_events: list[str],
) -> str:
    """Build a bounded deterministic continuation prompt from persisted execution evidence."""
    diff_stat = ""
    if repo_path and Path(repo_path).exists():
        try:
            diff_stat = subprocess.check_output(
                ["git", "-C", repo_path, "diff", "--stat"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=5,
            ).strip()[:1500]
        except (subprocess.SubprocessError, OSError):
            diff_stat = ""
    events_txt = "\n".join(f"- {e[:200]}" for e in recent_events[-20:]) or "- (none)"
    return (
        "### Bounded Continuation Instructions\n"
        f"Previous attempt was interrupted (`{blocker_code}`). Verify existing workspace changes before continuing.\n"
        f"- **Checkpoint Ref:** `{checkpoint_ref or 'none'}`\n"
        f"- **Git Diff Stat:**\n```\n{diff_stat or '(clean)'}\n```\n"
        f"- **Recent Observed Events:**\n{events_txt}\n\n"
        f"### Original Task\n{original_prompt[:4000]}"
    )


@dataclass
class SupervisorTickReport:
    wake_detected: bool = False
    reconciled_assignments: int = 0
    reconciled_executions: int = 0
    emergency_killed: int = 0
    outbox_flushed: int = 0
    ccusage_refreshed: bool = False
    disk_free_gb: float = 0.0
    watchdog_stale: bool = False


class HubSupervisor:
    """Deterministic control-loop supervisor holding an exclusive flock."""

    def __init__(
        self,
        config: HubConfig,
        *,
        wall_clock: Callable[[], float] | None = None,
        uptime_clock: Callable[[], float] | None = None,
        now_utc_fn: Callable[[], datetime] | None = None,
        process_inspector: Callable[[int], dict[str, Any]] | None = None,
        group_terminator: Callable[[int], bool] | None = None,
        enable_macos_notifications: bool = False,
        remote_hub_url: str | None = None,
        remote_token: str | None = None,
    ) -> None:
        self.config = config
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(config.db_path)
        self.notifier = OutboxNotifier(self.db, enable_macos=enable_macos_notifications)
        self._remote_hub_url = remote_hub_url.rstrip("/") if remote_hub_url else None
        self._remote_token = remote_token or None
        self._wall = wall_clock or time.time
        self._uptime = uptime_clock or _default_uptime
        self._now_utc = now_utc_fn or (lambda: datetime.now(timezone.utc))
        self._inspect_proc = process_inspector or inspect_process
        self._kill_group = group_terminator or (lambda pgid: terminate_process_group(pgid, force_after_seconds=3.0))
        self._last_wall = self._wall()
        self._last_uptime = self._uptime()
        self._last_ccusage_refresh: float = 0.0
        self._lock_fh: Any = None
        self._stop = False

    def acquire_lock(self) -> bool:
        lock_path = self.config.data_dir / "supervisor.lock"
        fh = open(lock_path, "a+")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fh.close()
            return False
        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid()}\n")
        fh.flush()
        self._lock_fh = fh
        return True

    def release_lock(self) -> None:
        if self._lock_fh is not None:
            try:
                fcntl.flock(self._lock_fh.fileno(), fcntl.LOCK_UN)
                self._lock_fh.close()
            except OSError:
                pass
            self._lock_fh = None

    def _detect_wake(self) -> bool:
        cur_wall = self._wall()
        cur_uptime = self._uptime()
        gap = (cur_wall - self._last_wall) - (cur_uptime - self._last_uptime)
        self._last_wall = cur_wall
        self._last_uptime = cur_uptime
        return gap > 30.0

    def reconcile_once(self) -> SupervisorTickReport:
        report = SupervisorTickReport()
        now_dt = self._now_utc()
        now_iso = now_dt.replace(microsecond=0).isoformat()
        report.wake_detected = self._detect_wake()

        # Resource check: disk space
        usage_disk = shutil.disk_usage(self.config.data_dir)
        report.disk_free_gb = round(usage_disk.free / (1024**3), 2)

        # 0. Refresh genuinely available ccusage telemetry (every 30 min, never fabricated) BEFORE blockers are
        #    evaluated, so a tick never parks tasks on telemetry it is about to refresh.
        if (self._wall() - self._last_ccusage_refresh) >= 1800:
            report.ccusage_refreshed = self._refresh_ccusage_if_available(now_iso)
            self._last_ccusage_refresh = self._wall()

        with self.db.write_tx() as conn:
            # 1. Emergency stop kill-switch (honored even if HTTP server is down)
            if is_emergency_stopped(conn, self.config):
                active_execs = conn.execute(
                    "SELECT id, assignment_id, pid, pgid, proc_start_time FROM executions WHERE status IN ('starting', 'running')"
                ).fetchall()
                for ex in active_execs:
                    pgid = int(ex["pgid"] or 0)
                    pid = int(ex["pid"] or 0)
                    if pgid > 0 and self._verify_owned_process(pid, str(ex["proc_start_time"] or "")):
                        self._kill_group(pgid)
                        report.emergency_killed += 1
                    self._mark_execution_interrupted(
                        conn,
                        execution_id=str(ex["id"]),
                        assignment_id=str(ex["assignment_id"]),
                        end_reason="emergency_stop",
                        now_iso=now_iso,
                    )
                self._write_heartbeat(conn, now_iso, report)
                return report

            # 2. Reconcile active executions (process identity, wake re-establishment, lease expiry)
            active_execs = conn.execute(
                """
                SELECT e.*, a.claim_lease_expires_at, a.status AS asg_status, a.project_id,
                       a.target_agent_id, p.repo_path
                FROM executions e
                JOIN assignments a ON a.id = e.assignment_id
                JOIN projects p ON p.id = a.project_id
                WHERE e.status IN ('starting', 'running')
                """
            ).fetchall()

            for ex in active_execs:
                report.reconciled_executions += 1
                ex_id = str(ex["id"])
                asg_id = str(ex["assignment_id"])
                pid = int(ex["pid"] or 0)
                pgid = int(ex["pgid"] or 0)
                recorded_lstart = str(ex["proc_start_time"] or "")
                proc = self._inspect_proc(pid) if pid > 0 else {"alive": False}
                same_proc = bool(proc.get("alive")) and (
                    not recorded_lstart or str(proc.get("lstart", "")) == recorded_lstart
                )

                if report.wake_detected and same_proc:
                    # Process survived sleep -> re-establish lease with incremented epoch, ZERO duplicate execution!
                    new_epoch = int(ex["lease_epoch"]) + 1
                    new_lease = (
                        now_dt + timedelta(seconds=self.config.claim_lease_seconds)
                    ).replace(microsecond=0).isoformat()
                    conn.execute(
                        "UPDATE executions SET lease_epoch = ?, last_activity_at = ?, status = 'running' WHERE id = ?",
                        (new_epoch, now_iso, ex_id),
                    )
                    conn.execute(
                        "UPDATE assignments SET lease_epoch = ?, claim_lease_expires_at = ?, status = 'running', updated_at = ? WHERE id = ?",
                        (new_epoch, new_lease, now_iso, asg_id),
                    )
                    record_audit(
                        conn,
                        actor_type="system",
                        actor_id="supervisor",
                        action="execution.wake_reestablished",
                        entity_type="assignment",
                        entity_id=asg_id,
                        details={"execution_id": ex_id, "new_epoch": new_epoch, "pid": pid},
                    )
                    continue

                # If PID is dead or reused by an unrelated process (lstart mismatch) -> NEVER kill unrelated process!
                if pid > 0 and not same_proc:
                    reason = "pid_reused_treated_dead" if proc.get("alive") else "process_died"
                    ckpt = capture_git_checkpoint(str(ex["repo_path"] or ""))
                    self._mark_execution_interrupted(
                        conn,
                        execution_id=ex_id,
                        assignment_id=asg_id,
                        end_reason=reason,
                        now_iso=now_iso,
                        checkpoint_ref=ckpt,
                    )
                    continue

                # Check expired lease without active renewal -> move to `interrupted` (never blindly re-queue!)
                lease_exp = ex["claim_lease_expires_at"]
                if lease_exp and str(lease_exp) < now_iso:
                    if same_proc and pgid > 0:
                        self._kill_group(pgid)
                    ckpt = capture_git_checkpoint(str(ex["repo_path"] or ""))
                    self._mark_execution_interrupted(
                        conn,
                        execution_id=ex_id,
                        assignment_id=asg_id,
                        end_reason="lease_expired",
                        now_iso=now_iso,
                        checkpoint_ref=ckpt,
                    )

            # 3. Reconcile queued / waiting_for_usage / scheduled / retrying assignments -> explicit blockers + ETA
            pending_rows = conn.execute(
                """
                SELECT * FROM assignments
                WHERE status IN ('queued', 'waiting_for_usage', 'scheduled', 'retrying')
                   OR (status = 'paused' AND COALESCE(blocker_code, '') NOT IN ('owner_paused', 'assignment_paused', 'manual_handover', ''))
                ORDER BY priority DESC, created_at ASC
                """
            ).fetchall()
            for row in pending_rows:
                if str(row["status"]) == "paused" and str(row["blocker_code"] or "") in PROTECTED_PAUSE_CODES:
                    continue  # defence in depth: never release an owner/handover hold automatically
                res = evaluate_claimability(
                    conn, config=self.config, assignment_row=row, now_dt=now_dt, check_reservation=True
                )
                if res.eligible:
                    changed = apply_blocker_state(
                        conn,
                        assignment_id=str(row["id"]),
                        new_status="queued",
                        blocker_code="",
                        blocker_detail="",
                        eta_at=None,
                        notify_owner=False,
                    )
                else:
                    changed = apply_blocker_state(
                        conn,
                        assignment_id=str(row["id"]),
                        new_status=res.recommended_status,
                        blocker_code=res.blocker_code,
                        blocker_detail=res.blocker_detail,
                        eta_at=res.eta_at,
                        notify_owner=(res.recommended_status in ("waiting_for_usage", "blocked")),
                    )
                if changed:
                    report.reconciled_assignments += 1

            # 3b. Usage threshold alerts: one deduplicated owner alert per agent, reason and UTC day when a
            #     measured allowance (e.g. the owner's 12% daily decision threshold) is reached, even if no
            #     task is currently queued for that agent. Never fires for unmetered/unconfigured agents.
            self._emit_usage_threshold_alerts(conn, now_iso)

            # 4. Watchdog staleness check (> 15 min)
            wd_row = conn.execute(
                "SELECT last_heartbeat_at FROM supervisor_heartbeats WHERE component = 'watchdog'"
            ).fetchone()
            if wd_row:
                wd_dt = datetime.fromisoformat(str(wd_row["last_heartbeat_at"]))
                if wd_dt.tzinfo is None:
                    wd_dt = wd_dt.replace(tzinfo=timezone.utc)
                if (now_dt - wd_dt).total_seconds() > 900:
                    report.watchdog_stale = True
                    emit_outbox_event(
                        conn,
                        dedup_key=f"watchdog:stale:{now_iso[:13]}",
                        entity_type="system",
                        entity_id="watchdog",
                        event_type="watchdog.stale",
                        title="FERAVYX Watchdog heartbeat is stale",
                        body_markdown=f"Watchdog has not reported since `{wd_row['last_heartbeat_at']}`.",
                        severity="warning",
                    )

            # 5. Disk-low safety pause (< 2 GB free)
            if report.disk_free_gb < 2.0:
                emit_outbox_event(
                    conn,
                    dedup_key=f"disk:low:{now_iso[:13]}",
                    entity_type="system",
                    entity_id="disk",
                    event_type="system.disk_low",
                    title="Low disk space on Mac workstation",
                    body_markdown=f"Only {report.disk_free_gb:.2f} GB free; pausing new claims is recommended.",
                    severity="warning",
                )

            self._write_heartbeat(conn, now_iso, report)

        # 7. Flush deduplicated outbox events
        flushed = self.notifier.flush_pending()
        report.outbox_flushed = len(flushed)
        return report

    _USAGE_ALERT_REASONS = {
        "daily_allocation_exceeded": "Daily usage threshold reached",
        "weekly_quota_exceeded": "Weekly quota reached",
        "fallback_task_cap_reached": "Daily task cap reached",
        "usage_telemetry_stale": "Usage telemetry is stale",
        "owner_safe_stop": "Owner safe stop is active",
    }

    def _emit_usage_threshold_alerts(self, conn: Any, now_iso: str) -> None:
        agents = conn.execute(
            "SELECT id, name, display_name FROM agents WHERE revoked_at IS NULL AND COALESCE(disabled, 0) = 0"
        ).fetchall()
        for ag in agents:
            dec = UsageGuard.evaluate(conn, str(ag["id"]))
            if dec.allowed or dec.reason not in self._USAGE_ALERT_REASONS:
                continue
            label = self._USAGE_ALERT_REASONS[dec.reason]
            used = (
                f"{dec.daily_used:.0f} / {dec.daily_limit:.0f} {dec.unit} in the rolling 24 h window"
                if dec.daily_used is not None and dec.daily_limit is not None
                else "usage figures unavailable"
            )
            emit_outbox_event(
                conn,
                dedup_key=f"usage:{ag['id']}:{dec.reason}:{now_iso[:10]}",
                entity_type="agent",
                entity_id=str(ag["id"]),
                event_type=f"usage.{dec.reason}",
                title=f"{label}: {ag['display_name']}",
                body_markdown=(
                    f"{dec.detail}\n\n**Measured:** {used} ({dec.measurement_quality}, source `{dec.telemetry_source}`).\n"
                    "New tasks for this agent stay queued until the window frees up or the owner records a usage decision."
                ),
                severity="warning",
                channels=["hub_inbox", "macos"],
            )

    def _verify_owned_process(self, pid: int, recorded_lstart: str) -> bool:
        if pid <= 0:
            return False
        info = self._inspect_proc(pid)
        if not info.get("alive"):
            return False
        if recorded_lstart and str(info.get("lstart", "")) != recorded_lstart:
            return False
        return True

    def _mark_execution_interrupted(
        self,
        conn: Any,
        *,
        execution_id: str,
        assignment_id: str,
        end_reason: str,
        now_iso: str,
        checkpoint_ref: str = "",
    ) -> None:
        conn.execute(
            """
            UPDATE executions
            SET status = 'interrupted', ended_at = ?, end_reason = ?, checkpoint_ref = ?
            WHERE id = ?
            """,
            (now_iso, end_reason, checkpoint_ref, execution_id),
        )
        # Settle/release active budget reservation and charge unmeasured fallback if needed
        conn.execute(
            "UPDATE budget_reservations SET status = 'settled', settled_at = ? WHERE execution_id = ? AND status = 'active'",
            (now_iso, execution_id),
        )
        apply_blocker_state(
            conn,
            assignment_id=assignment_id,
            new_status="interrupted",
            blocker_code=end_reason,
            blocker_detail=f"Execution `{execution_id}` interrupted ({end_reason}); awaiting recovery decision.",
            eta_at=None,
            actor_type="system",
            actor_id="supervisor",
            notify_owner=True,
        )

    def _refresh_ccusage_if_available(self, now_iso: str) -> bool:
        data = collect_ccusage_local()
        if not data.get("available"):
            return False
        with self.db.write_tx() as conn:
            rows = conn.execute(
                "SELECT agent_id FROM usage_policies WHERE telemetry_source = 'ccusage_local' AND provider = 'anthropic'"
            ).fetchall()
            if not rows:
                return False
            for r in rows:
                conn.execute(
                    """
                    UPDATE usage_policies
                    SET baseline_daily_used = ?, baseline_weekly_used = ?, last_verified_at = ?, updated_at = ?
                    WHERE agent_id = ?
                    """,
                    (float(data["daily_tokens"]), float(data["weekly_tokens"]), now_iso, now_iso, r["agent_id"]),
                )
        return True

    def _write_heartbeat(self, conn: Any, now_iso: str, report: SupervisorTickReport) -> None:
        conn.execute(
            """
            INSERT INTO supervisor_heartbeats (component, host, pid, status, details_json, last_heartbeat_at)
            VALUES ('supervisor', ?, ?, 'running', ?, ?)
            ON CONFLICT(component) DO UPDATE SET
                host = excluded.host,
                pid = excluded.pid,
                status = excluded.status,
                details_json = excluded.details_json,
                last_heartbeat_at = excluded.last_heartbeat_at
            """,
            (
                socket.gethostname(),
                os.getpid(),
                json.dumps({"disk_free_gb": report.disk_free_gb, "wake_detected": report.wake_detected}),
                now_iso,
            ),
        )
        alive_file = self.config.data_dir / "supervisor.alive"
        alive_file.write_text(f"{now_iso}\n")
        self._push_remote_heartbeat(report)

    def _push_remote_heartbeat(self, report: SupervisorTickReport) -> None:
        if not self._remote_hub_url or not self._remote_token:
            return
        import urllib.request

        payload = json.dumps({
            "component": "supervisor",
            "host": socket.gethostname(),
            "pid": os.getpid(),
            "status": "running",
            "details": {"disk_free_gb": report.disk_free_gb, "wake_detected": report.wake_detected},
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self._remote_hub_url}/api/v1/supervisor/heartbeat",
            data=payload,
            headers={
                "Authorization": f"Bearer {self._remote_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with open_bearer_request(req, timeout=8) as resp:
                resp.read(256)
        except Exception:  # noqa: BLE001 - retry on next supervisor tick
            pass

    def graceful_shutdown(self) -> int:
        """Handle SIGTERM: mark active attempts interrupted with checkpoint and terminate owned groups."""
        now_iso = self._now_utc().replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            active_execs = conn.execute(
                """
                SELECT e.id, e.assignment_id, e.pid, e.pgid, e.proc_start_time, p.repo_path
                FROM executions e
                JOIN assignments a ON a.id = e.assignment_id
                JOIN projects p ON p.id = a.project_id
                WHERE e.status IN ('starting', 'running')
                """
            ).fetchall()
            for ex in active_execs:
                pgid = int(ex["pgid"] or 0)
                pid = int(ex["pid"] or 0)
                if pgid > 0 and self._verify_owned_process(pid, str(ex["proc_start_time"] or "")):
                    self._kill_group(pgid)
                ckpt = capture_git_checkpoint(str(ex["repo_path"] or ""))
                self._mark_execution_interrupted(
                    conn,
                    execution_id=str(ex["id"]),
                    assignment_id=str(ex["assignment_id"]),
                    end_reason="shutdown",
                    now_iso=now_iso,
                    checkpoint_ref=ckpt,
                )
        self.release_lock()
        return 0

    def run_forever(self, interval_seconds: float = 10.0) -> int:
        if not self.acquire_lock():
            print("Another FERAVYX supervisor instance already holds supervisor.lock; exiting.", flush=True)
            return 0

        def _handle_term(_sig: int, _frame: Any) -> None:
            self._stop = True

        signal.signal(signal.SIGINT, _handle_term)
        signal.signal(signal.SIGTERM, _handle_term)
        print(f"FERAVYX Supervisor started (pid={os.getpid()}, interval={interval_seconds}s)", flush=True)
        try:
            while not self._stop:
                self.reconcile_once()
                time.sleep(interval_seconds)
        finally:
            self.graceful_shutdown()
        return 0
