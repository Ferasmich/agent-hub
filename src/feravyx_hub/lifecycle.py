"""Unified lifecycle state machine, claimability evaluator, blocker/ETA engine, and transition-only audit."""

from __future__ import annotations

import json
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from .audit import record_audit
from .config import HubConfig
from .db import utc_now_iso
from .policies import UsageDecision, UsageGuard

TERMINAL_STATUSES: frozenset[str] = frozenset({"completed", "failed", "cancelled", "rejected"})
# Pause reasons only an explicit owner action may lift. Automated paths (supervisor reconciliation, worker
# polling, schedules, usage refresh) must never release them. `manual_handover` ends only by an owner handback.
PROTECTED_PAUSE_CODES: tuple[str, ...] = ("owner_paused", "assignment_paused", "manual_handover")

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    "scheduled": frozenset({"queued", "paused", "cancelled", "waiting_for_usage", "blocked"}),
    "pending_approval": frozenset({"queued", "rejected", "cancelled", "blocked"}),
    "waiting_for_approval": frozenset({"queued", "rejected", "cancelled", "blocked"}),
    "queued": frozenset(
        {"claimed", "starting", "waiting_for_usage", "scheduled", "paused", "blocked", "cancelled", "pending_approval"}
    ),
    "waiting_for_usage": frozenset({"queued", "claimed", "starting", "paused", "cancelled", "blocked", "scheduled"}),
    "claimed": frozenset({"running", "queued", "retrying", "interrupted", "cancelled", "failed"}),
    "starting": frozenset({"running", "queued", "retrying", "interrupted", "cancelled", "failed"}),
    "running": frozenset({"completed", "failed", "retrying", "interrupted", "cancelled", "paused"}),
    "retrying": frozenset({"queued", "waiting_for_usage", "paused", "cancelled", "failed", "blocked"}),
    "paused": frozenset({"queued", "scheduled", "waiting_for_usage", "cancelled"}),
    "interrupted": frozenset({"recovering", "queued", "cancelled", "failed", "paused"}),
    "recovering": frozenset({"running", "claimed", "starting", "interrupted", "failed", "cancelled"}),
    "blocked": frozenset({"queued", "paused", "cancelled", "failed"}),
    "completed": frozenset(),
    "failed": frozenset({"queued"}),  # explicit owner requeue
    "cancelled": frozenset(),
    "rejected": frozenset(),
}


def _parse_dt(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


@dataclass(frozen=True)
class ClaimabilityResult:
    eligible: bool
    blocker_code: str
    blocker_detail: str
    recommended_status: str
    eta_at: str | None = None
    usage_decision: UsageDecision | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "eligible": self.eligible,
            "blocker_code": self.blocker_code,
            "blocker_detail": self.blocker_detail,
            "recommended_status": self.recommended_status,
            "eta_at": self.eta_at,
            "usage_decision": self.usage_decision.to_dict() if self.usage_decision else None,
        }


def compute_usage_eta(conn: sqlite3.Connection, agent_id: str, now_dt: datetime) -> str | None:
    """Compute earliest rolling-24h window release ETA from oldest usage event."""
    since_24h = (now_dt - timedelta(hours=24)).replace(microsecond=0).isoformat()
    row = conn.execute(
        """
        SELECT recorded_at FROM usage_events
        WHERE agent_id = ? AND recorded_at >= ? AND units_used > 0
        ORDER BY recorded_at ASC LIMIT 1
        """,
        (agent_id, since_24h),
    ).fetchone()
    if not row:
        return None
    oldest = _parse_dt(str(row["recorded_at"]))
    return (oldest + timedelta(hours=24)).replace(microsecond=0).isoformat()


def check_working_hours(
    conn: sqlite3.Connection, project_id: str, agent_id: str, now_dt: datetime
) -> tuple[bool, str | None, str]:
    """Check enabled schedule rows (agent -> project -> global). Returns (in_window, next_eta, detail)."""
    for scope_type, scope_id in (("agent", agent_id), ("project", project_id), ("global", "global")):
        row = conn.execute(
            "SELECT * FROM schedules WHERE scope_type = ? AND scope_id = ? AND enabled = 1",
            (scope_type, scope_id),
        ).fetchone()
        if not row:
            continue
        try:
            tz = ZoneInfo(str(row["timezone"]))
        except Exception:
            tz = timezone.utc
        local_now = now_dt.astimezone(tz)
        days = set(json.loads(str(row["days_json"] or "[0,1,2,3,4,5,6]")))
        start_h = int(row["start_hour"])
        end_h = int(row["end_hour"])
        in_day = local_now.weekday() in days
        in_hour = start_h <= local_now.hour < end_h
        if in_day and in_hour:
            return True, None, "Within working hours."
        # Compute next eligible window start (up to 8 days ahead)
        for day_offset in range(0, 8):
            cand_date = (local_now + timedelta(days=day_offset)).date()
            cand_dt = datetime(cand_date.year, cand_date.month, cand_date.day, start_h, 0, tzinfo=tz)
            if cand_dt > local_now and cand_dt.weekday() in days:
                eta = cand_dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
                return (
                    False,
                    eta,
                    f"Outside configured {scope_type} working hours ({start_h:02d}:00–{end_h:02d}:00 {row['timezone']}).",
                )
        return False, None, f"Outside configured {scope_type} working hours."
    return True, None, "No schedule restriction."


def get_control_flag(conn: sqlite3.Connection, scope_key: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT value_json FROM control_flags WHERE scope_key = ?", (scope_key,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(str(row["value_json"]))
    except ValueError:
        return None


def is_emergency_stopped(conn: sqlite3.Connection, config: HubConfig) -> bool:
    if (config.data_dir / "EMERGENCY_STOP").exists():
        return True
    flag = get_control_flag(conn, "global:emergency_stop")
    return bool(flag and flag.get("active"))


def approval_allows_execution(row: sqlite3.Row) -> bool:
    """Only an explicit approval or an assignment with no approval requirement can run."""
    decision = row["approval_status"]
    return decision == "approved" or (decision == "not_required" and not row["requires_owner_approval"])


def evaluate_claimability(
    conn: sqlite3.Connection,
    *,
    config: HubConfig,
    assignment_row: sqlite3.Row,
    now_dt: datetime | None = None,
    check_reservation: bool = False,
) -> ClaimabilityResult:
    """Single source of truth for whether an assignment can be claimed right now."""
    now = now_dt or datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat()
    asg_id = str(assignment_row["id"])
    agent_id = str(assignment_row["target_agent_id"])
    project_id = str(assignment_row["project_id"])
    status = str(assignment_row["status"])

    # 0. Manual handover is checked first, so no other verdict (e.g. global_paused) can overwrite its blocker.
    if status == "paused" and str(assignment_row["blocker_code"] or "") == "manual_handover":
        return ClaimabilityResult(
            False, "manual_handover", "Under manual handover: an explicit owner handback is required.", "paused"
        )

    # 1. Global emergency stop / pause / drain
    if is_emergency_stopped(conn, config):
        return ClaimabilityResult(False, "emergency_stop", "Global emergency stop is active.", "paused")
    g_pause = get_control_flag(conn, "global:paused")
    if g_pause and g_pause.get("active"):
        return ClaimabilityResult(False, "global_paused", "Global execution is paused by owner.", "paused")
    g_drain = get_control_flag(conn, "global:drain")
    if g_drain and g_drain.get("active"):
        return ClaimabilityResult(False, "global_draining", "Hub is draining; no new claims permitted.", "paused")

    # 2. Assignment approval / pause
    if status == "rejected" or assignment_row["approval_status"] == "rejected":
        return ClaimabilityResult(False, "rejected", "Owner rejected this assignment.", "rejected")
    if status in ("pending_approval", "waiting_for_approval") or not approval_allows_execution(assignment_row):
        return ClaimabilityResult(False, "waiting_for_approval", "Awaiting owner approval.", "pending_approval")
    # Only a pause the owner placed on this task holds it; a task parked in 'paused' by a global
    # pause/drain or an agent pause is re-evaluated so it is released once that condition clears.
    pause_code = str(assignment_row["blocker_code"] or "")
    if status == "paused" and (pause_code in PROTECTED_PAUSE_CODES or pause_code == ""):
        return ClaimabilityResult(False, "assignment_paused", "Assignment is paused by owner.", "paused")

    # 3. Schedule / not_before / retry backoff
    not_before = assignment_row["not_before"] if "not_before" in assignment_row.keys() else None
    if not_before and str(not_before) > now_iso:
        return ClaimabilityResult(
            False, "scheduled_future", f"Scheduled to run after {not_before}.", "scheduled", eta_at=str(not_before)
        )
    next_eligible = assignment_row["next_eligible_at"]
    if next_eligible and str(next_eligible) > now_iso:
        return ClaimabilityResult(
            False, "retry_backoff", f"Retry backoff active until {next_eligible}.", "retrying", eta_at=str(next_eligible)
        )
    in_hours, hours_eta, hours_detail = check_working_hours(conn, project_id, agent_id, now)
    if not in_hours:
        return ClaimabilityResult(False, "outside_working_hours", hours_detail, "scheduled", eta_at=hours_eta)

    # 4. Dependencies
    unmet = conn.execute(
        """
        SELECT dep.id, dep.status FROM assignment_dependencies d
        JOIN assignments dep ON dep.id = d.depends_on_assignment_id
        WHERE d.assignment_id = ? AND dep.status != 'completed'
        """,
        (asg_id,),
    ).fetchall()
    if unmet:
        dep_summary = ", ".join(f"{r['id']}({r['status']})" for r in unmet)
        return ClaimabilityResult(False, "waiting_for_dependency", f"Waiting on dependencies: {dep_summary}.", "queued")

    # 5. Agent state & circuit breaker
    agent = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
    if not agent:
        return ClaimabilityResult(False, "agent_missing", "Target agent not found.", "blocked")
    if int(agent["disabled"]) or agent["revoked_at"] is not None:
        return ClaimabilityResult(False, "agent_disabled", "Target agent is disabled or revoked.", "paused")
    if str(agent["status"]) in ("paused", "rate_limited"):
        return ClaimabilityResult(False, f"agent_{agent['status']}", f"Target agent is {agent['status']}.", "paused")
    circuit_until = agent["circuit_open_until"] if "circuit_open_until" in agent.keys() else None
    if circuit_until and str(circuit_until) > now_iso:
        return ClaimabilityResult(
            False,
            "circuit_breaker_open",
            f"Agent circuit breaker open until {circuit_until} after consecutive failures.",
            "paused",
            eta_at=str(circuit_until),
        )

    # 6. UsageGuard + optional pre-claim budget reservation check
    usage = UsageGuard.evaluate(conn, agent_id, now_dt=now)
    if usage.allowed and check_reservation and usage.metering_mode == "metered":
        reserve = UsageGuard.compute_reservation_units(conn, agent_id, usage.daily_limit)
        if reserve > 0:
            usage = UsageGuard.evaluate(conn, agent_id, now_dt=now, reserve_units=reserve)

    if not usage.allowed:
        eta: str | None = None
        if usage.reason in ("daily_allocation_exceeded", "budget_reservation_insufficient"):
            eta = compute_usage_eta(conn, agent_id, now)
        return ClaimabilityResult(
            False,
            usage.reason,
            usage.detail,
            "waiting_for_usage",
            eta_at=eta,
            usage_decision=usage,
        )

    return ClaimabilityResult(True, "", "", "queued", eta_at=None, usage_decision=usage)


def emit_outbox_event(
    conn: sqlite3.Connection,
    *,
    dedup_key: str,
    entity_type: str,
    entity_id: str,
    event_type: str,
    title: str,
    body_markdown: str,
    severity: str = "info",
    channels: list[str] | None = None,
) -> dict[str, Any] | None:
    """Insert a deduplicated durable outbox notification event. Returns None if already emitted."""
    evt_id = f"obx_{uuid.uuid4().hex[:12]}"
    now = utc_now_iso()
    res = conn.execute(
        """
        INSERT OR IGNORE INTO outbox_events (
            id, dedup_key, entity_type, entity_id, event_type, title, body_markdown,
            severity, channels_json, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
        """,
        (
            evt_id,
            dedup_key,
            entity_type,
            entity_id,
            event_type,
            title,
            body_markdown,
            severity,
            json.dumps(channels or ["hub_inbox", "macos"]),
            now,
        ),
    )
    if res.rowcount == 0:
        return None
    return {
        "id": evt_id,
        "dedup_key": dedup_key,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "event_type": event_type,
        "title": title,
        "severity": severity,
        "status": "pending",
        "created_at": now,
    }


def apply_blocker_state(
    conn: sqlite3.Connection,
    *,
    assignment_id: str,
    new_status: str,
    blocker_code: str,
    blocker_detail: str,
    eta_at: str | None = None,
    actor_type: str = "system",
    actor_id: str = "supervisor",
    notify_owner: bool = True,
) -> bool:
    """Transition assignment blocker state, writing audit & outbox ONLY on actual state/blocker change."""
    row = conn.execute(
        "SELECT id, project_id, title, status, blocker_code, blocker_detail, eta_at FROM assignments WHERE id = ?",
        (assignment_id,),
    ).fetchone()
    if not row:
        return False
    prev_status = str(row["status"])
    prev_code = str(row["blocker_code"] or "")
    if prev_status == new_status and prev_code == blocker_code and str(row["eta_at"] or "") == str(eta_at or ""):
        return False  # No change -> zero audit spam, zero duplicate notifications!

    now = utc_now_iso()
    blocker_since = now if blocker_code else None
    conn.execute(
        """
        UPDATE assignments
        SET status = ?, blocker_code = ?, blocker_detail = ?, blocker_since = ?, eta_at = ?, updated_at = ?
        WHERE id = ?
        """,
        (new_status, blocker_code, blocker_detail[:500], blocker_since, eta_at, now, assignment_id),
    )
    record_audit(
        conn,
        actor_type=actor_type,
        actor_id=actor_id,
        action="assignment.state_changed",
        entity_type="assignment",
        entity_id=assignment_id,
        details={
            "from_status": prev_status,
            "to_status": new_status,
            "blocker_code": blocker_code,
            "blocker_detail": blocker_detail[:300],
            "eta_at": eta_at,
        },
    )
    if notify_owner and new_status in ("waiting_for_usage", "interrupted", "blocked", "pending_approval"):
        emit_outbox_event(
            conn,
            dedup_key=f"asg:{assignment_id}:{new_status}:{blocker_code}",
            entity_type="assignment",
            entity_id=assignment_id,
            event_type=f"assignment.{new_status}",
            title=f"{new_status.replace('_', ' ').title()}: {row['title']}",
            body_markdown=(
                f"Assignment `{assignment_id}` transitioned `{prev_status}` → `{new_status}`.\n\n"
                f"**Blocker:** `{blocker_code}` — {blocker_detail}"
                + (f"\n**Expected eligible:** `{eta_at}`" if eta_at else "")
            ),
            severity="warning",
            channels=["hub_inbox", "macos"],
        )
    return True
