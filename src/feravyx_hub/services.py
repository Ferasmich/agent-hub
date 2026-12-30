"""Core domain services for FERAVYX Agent Hub."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import socket
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .audit import record_audit, verify_audit_chain
from .config import HubConfig
from .db import Database, utc_now_iso
from .lifecycle import (
    PROTECTED_PAUSE_CODES,
    TERMINAL_STATUSES,
    apply_blocker_state,
    approval_allows_execution,
    check_working_hours,
    evaluate_claimability,
    emit_outbox_event,
    get_control_flag,
    is_emergency_stopped,
)
from .adapters.outcome import REPORT_STATUSES
from .policies import HUB_ONLY_TELEMETRY_SOURCES, ApprovalGate, LoopSafeguard, UsageGuard
from .security import (
    SecretGuard,
    ensure_within_dir,
    generate_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    sanitize_filename,
    verify_password,
    verify_totp,
    wrap_untrusted_report_for_display,
)
from .webauthn import (
    WebAuthnError,
    build_authentication_options,
    build_registration_options,
    generate_challenge,
    verify_authentication_response,
    verify_registration_response,
)


class HubError(Exception):
    def __init__(self, message: str, status_code: int = 400, code: str = "bad_request") -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code


@dataclass(frozen=True)
class Actor:
    actor_type: str  # "owner" | "agent" | "system"
    actor_id: str
    display_name: str
    csrf_token: str = ""
    allowed_actions: tuple[str, ...] = ("create_assignment", "submit_report", "notify")
    passkey_verified: bool = False
    step_up_verified_at: str = ""
    session_token_hash: str = ""
    oauth_scopes: frozenset[str] | None = None

    @property
    def is_owner(self) -> bool:
        return self.actor_type == "owner"

    def can_action(self, action: str) -> bool:
        if self.is_owner or self.actor_type == "system":
            return True
        return action in self.allowed_actions

    def has_oauth_scope(self, scope: str) -> bool:
        if self.is_owner or self.oauth_scopes is None:
            return True
        return scope in self.oauth_scopes

    @property
    def is_planner(self) -> bool:
        """Planner identities (e.g. chatgpt_planner) may plan work but never execute it (C1)."""
        return self.actor_type == "agent" and EXECUTION_ACTION not in self.allowed_actions


# C1: the execution capability. Claiming, starting, renewing, failing, reporting, heartbeats and
# usage events all require it, so a planner identity (create_assignment/notify only) can never act
# as a worker. Kept as the existing "submit_report" action so stored agent tokens keep working.
EXECUTION_ACTION = "submit_report"
PLANNER_ALLOWED_ACTIONS: tuple[str, ...] = ("create_assignment", "notify")

# Owner task controls may only act on work that is not claimed, not running, not terminal and
# not awaiting approval (prevents duplicate execution, silent costly re-runs and approval bypass).
_WAITING_STATES: tuple[str, ...] = (
    "queued", "waiting_for_usage", "scheduled", "retrying", "blocked", "interrupted", "waiting_for_permission", "partial",
)
CONTROL_ALLOWED_FROM: dict[str, tuple[str, ...]] = {
    "pause": _WAITING_STATES,
    "resume": ("paused",),
    "schedule": (*_WAITING_STATES, "paused"),
    "run_now": (*_WAITING_STATES, "paused"),
    "requeue": (*_WAITING_STATES, "paused"),
    "handback": ("paused",),
}
# Pauses the owner placed directly on a task; everything else in 'paused' is re-evaluated.
OWNER_PAUSE_CODES: tuple[str, ...] = PROTECTED_PAUSE_CODES


def _require_execution_role(actor: Actor) -> None:
    if not actor.can_action(EXECUTION_ACTION):
        raise HubError(
            "This identity is a restricted planner and cannot execute, claim, renew, fail, "
            "report on, or meter assignments.",
            status_code=403,
            code="planner_forbidden",
        )


def _parse_json(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


def _parse_iso_dt(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _row_to_project(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    # Columns kept only in databases created before the GitHub bridge was removed.
    d.pop("allowed_github_senders_json", None)
    d.pop("github_repo", None)
    d["settings"] = _normalize_project_settings(_parse_json(d.pop("settings_json", "{}"), {}))
    return d


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")[:40]
    return base or f"project-{uuid.uuid4().hex[:6]}"


_AGENT_NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
DELETE_PASSKEY_MAX_AGE_SECONDS = 300

PROJECT_STATUSES = ("active", "paused", "finished")
PROJECT_APPROVAL_KEYS = ("deploy", "github", "paid", "delete", "secrets")
PROJECT_APPROVAL_LABELS = {
    "deploy": "Deploying to production",
    "github": "Posting to GitHub",
    "paid": "Creating paid resources",
    "delete": "Deleting files or data",
    "secrets": "Using passwords or keys",
}
_MAX_INSTRUCTION_CHARS = 20000


def _normalize_project_settings(raw: Any) -> dict[str, Any]:
    """Coerce stored or submitted project settings into a fixed, bounded shape."""
    src = raw if isinstance(raw, dict) else {}
    raw_approvals = src.get("approvals")
    approvals_in: dict[str, Any] = raw_approvals if isinstance(raw_approvals, dict) else {}
    steps: list[dict[str, str]] = []
    for st in src.get("work_order") or []:
        if isinstance(st, dict) and str(st.get("label") or "").strip():
            steps.append({"label": str(st["label"]).strip()[:40], "agent_id": str(st.get("agent_id") or "").strip()[:64]})
    return {
        "lead_agent_id": str(src.get("lead_agent_id") or "").strip()[:64],
        "owner_instruction": str(src.get("owner_instruction") or "")[:_MAX_INSTRUCTION_CHARS],
        "lead_instruction": str(src.get("lead_instruction") or "")[:_MAX_INSTRUCTION_CHARS],
        "work_order": steps[:12],
        # Default is "ask first" for every risky action; only an explicit False turns one off.
        "approvals": {k: approvals_in.get(k) is not False for k in PROJECT_APPROVAL_KEYS},
    }


def _redact_project_for(actor: Actor, project: dict[str, Any]) -> dict[str, Any]:
    """Only the owner and the responsible agent may read the responsible agent's instruction."""
    settings = project.get("settings") or {}
    if not actor.is_owner and settings.get("lead_agent_id") != actor.actor_id:
        project["settings"] = {**settings, "lead_instruction": ""}
    return project


def build_project_preamble(project: dict[str, Any], *, agent_id: str) -> str:
    """Project rules prepended to every instruction an agent receives in that project."""
    settings = project.get("settings") or {}
    lines = [f"## FERAVYX project: {project.get('name', '')}"]
    owner_instr = str(settings.get("owner_instruction") or "").strip()
    if owner_instr:
        lines += ["", "### Owner instruction (read first)", owner_instr]
    if settings.get("lead_agent_id") == agent_id:
        lead_instr = str(settings.get("lead_instruction") or "").strip()
        lines += ["", "You are the responsible agent for this project."]
        if lead_instr:
            lines += ["", "### Instruction for the responsible agent", lead_instr]
    asks = [PROJECT_APPROVAL_LABELS[k] for k, on in (settings.get("approvals") or {}).items() if on and k in PROJECT_APPROVAL_LABELS]
    if asks:
        lines += ["", "### Stop and ask the owner before", *[f"- {a}" for a in asks]]
    if len(lines) == 1:
        return ""
    return "\n".join(lines) + "\n\n---\n\n"


def _row_to_agent(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d.pop("token_hash", None)
    d["capabilities"] = _parse_json(d.pop("capabilities_json", "[]"), [])
    d["allowed_actions"] = _parse_json(
        d.pop("allowed_actions_json", '["create_assignment","submit_report","notify"]'),
        ["create_assignment", "submit_report", "notify"],
    )
    d["metadata"] = _parse_json(d.pop("metadata_json", "{}"), {})
    d["verified_live"] = bool(d.get("verified_live", 0))
    d["can_create_assignments"] = bool(d.get("can_create_assignments", 0))
    d["disabled"] = bool(d.get("disabled", 0))
    return d


# Version of the dashboard/status contract. The dashboard refuses to render against a server that
# reports a lower level (e.g. an outdated process still running after a code update).
API_LEVEL = 2
SUPERVISOR_STALE_AFTER_SECONDS = 60
WATCHDOG_STALE_AFTER_SECONDS = 900


def _parse_iso(raw: Any) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _age_seconds(raw: Any, now_dt: datetime) -> int | None:
    dt = _parse_iso(raw)
    return None if dt is None else max(0, int((now_dt - dt).total_seconds()))


def _latest_iso(*values: Any) -> str | None:
    parsed = [(d, str(v)) for v in values if (d := _parse_iso(v)) is not None]
    return max(parsed)[1] if parsed else None


def _component_health(heartbeats: dict[str, dict[str, Any]], now_dt: datetime) -> dict[str, Any]:
    """Supervisor/watchdog liveness from their own heartbeat rows (a dead monitor is reported, not hidden)."""
    out: dict[str, Any] = {}
    for comp, limit in (("supervisor", SUPERVISOR_STALE_AFTER_SECONDS), ("watchdog", WATCHDOG_STALE_AFTER_SECONDS)):
        hb = heartbeats.get(comp)
        age = _age_seconds(hb.get("last_heartbeat_at"), now_dt) if hb else None
        if hb is None:
            status = "not_running"
        elif str(hb.get("status")) == "stopped":
            status = "stopped"
        elif age is not None and age > limit:
            status = "stale"
        else:
            status = "ok"
        out[comp] = {"status": status, "age_seconds": age, "stale_after_seconds": limit}
    return out


_ACTIVE_STATES = ("claimed", "starting", "running")
_WAITING_SUMMARY_STATES = (
    "queued", "waiting_for_usage", "scheduled", "retrying", "blocked", "paused", "pending_approval", "interrupted",
)


def _summarize_projects(
    projects: list[dict[str, Any]], assignments: list[dict[str, Any]], monitor: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for p in projects:
        tasks = [t for t in assignments if t.get("project_id") == p["id"]]
        counts: dict[str, int] = {}
        for t in tasks:
            counts[str(t.get("status"))] = counts.get(str(t.get("status")), 0) + 1
        active = sum(counts.get(s, 0) for s in _ACTIVE_STATES)
        waiting = sum(counts.get(s, 0) for s in _WAITING_SUMMARY_STATES)
        working_agents = sorted(
            str(m["display_name"])
            for m in monitor
            if (m.get("current_assignment") or {}).get("project_id") == p["id"] and m["state"] in ("running", "stalled")
        )
        out.append(
            {
                "id": p["id"],
                "name": p.get("name"),
                "slug": p.get("slug"),
                "counts": counts,
                "active": active,
                "waiting": waiting,
                "ongoing": active + waiting > 0,
                "working_agents": working_agents,
                "last_activity_at": _latest_iso(*(t.get("updated_at") for t in tasks)),
            }
        )
    out.sort(key=lambda x: (not x["ongoing"], -(x["active"]), str(x["name"])))
    return out


def _build_timeline(
    progress: list[dict[str, Any]],
    outbox: list[dict[str, Any]],
    audit_rows: list[dict[str, Any]],
    assignments: list[dict[str, Any]],
    limit: int = 60,
) -> list[dict[str, Any]]:
    """Merge recorded lifecycle evidence into one newest-first timeline (no content, no arguments)."""
    titles = {str(t["id"]): str(t.get("title") or "") for t in assignments}
    items: list[dict[str, Any]] = []
    for ev in progress:
        items.append(
            {
                "at": ev.get("created_at"),
                "kind": "progress",
                "source": ev.get("source", "observed"),
                "title": f"{ev.get('stage') or 'progress'}: {ev.get('message') or ''}"[:200],
                "entity_id": ev.get("assignment_id"),
                "subject": titles.get(str(ev.get("assignment_id")), ""),
            }
        )
    for ob in outbox:
        items.append(
            {
                "at": ob.get("created_at"),
                "kind": "alert",
                "source": "hub",
                "severity": ob.get("severity"),
                "title": str(ob.get("title") or "")[:200],
                "entity_id": ob.get("entity_id"),
                "subject": titles.get(str(ob.get("entity_id")), ""),
            }
        )
    for au in audit_rows:
        items.append(
            {
                "at": au.get("timestamp"),
                "kind": "lifecycle",
                "source": f"{au.get('actor_type')}:{au.get('actor_id')}",
                "title": str(au.get("action")),
                "entity_id": au.get("entity_id"),
                "subject": titles.get(str(au.get("entity_id")), ""),
            }
        )
    items.sort(key=lambda i: (_parse_iso(i.get("at")) or datetime.min.replace(tzinfo=timezone.utc)), reverse=True)
    return items[:limit]


def _row_to_assignment(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["risk_flags"] = _parse_json(d.pop("risk_flags_json", "[]"), [])
    d["notify_on_complete"] = _parse_json(d.pop("notify_on_complete_json", "{}"), {})
    d["metadata"] = _parse_json(d.pop("metadata_json", "{}"), {})
    d["requires_owner_approval"] = bool(d.get("requires_owner_approval", 0))
    d["is_review_task"] = bool(d.get("is_review_task", 0))
    deps = conn.execute(
        "SELECT depends_on_assignment_id FROM assignment_dependencies WHERE assignment_id = ?",
        (d["id"],),
    ).fetchall()
    d["depends_on"] = [str(r["depends_on_assignment_id"]) for r in deps]
    return d


def _row_to_report(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["git_ref"] = _parse_json(d.pop("git_ref_json", "{}"), {})
    d["structured_result"] = _parse_json(d.pop("structured_result_json", "{}"), {})
    files = conn.execute(
        "SELECT id, original_filename, content_type, size_bytes, sha256_hex, uploaded_at "
        "FROM report_files WHERE report_id = ? ORDER BY uploaded_at ASC",
        (d["id"],),
    ).fetchall()
    d["files"] = [dict(f) for f in files]
    return d


class HubService:
    """High-level orchestration service backed by SQLite."""

    def __init__(self, config: HubConfig) -> None:
        self.config = config
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.config.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(config.db_path)
        self.mcp_events_manager: Any = None

    # ------------------------------------------------------------------
    # Authentication, Rate Limiting, MFA & Owners
    # ------------------------------------------------------------------
    def bootstrap_owner(
        self, username: str, password: str, display_name: str = "Owner"
    ) -> dict[str, Any]:
        username = username.strip().lower()
        if not username:
            raise HubError("Username is required.")
        pw_hash = hash_password(password)
        now = utc_now_iso()
        owner_id = f"own_{uuid.uuid4().hex[:12]}"
        with self.db.write_tx() as conn:
            existing = conn.execute(
                "SELECT id, username, display_name, mfa_enabled FROM owners WHERE username = ?",
                (username,),
            ).fetchone()
            if existing:
                out = dict(existing)
                out["mfa_enabled"] = bool(out["mfa_enabled"])
                return out
            conn.execute(
                "INSERT INTO owners (id, username, password_hash, display_name, created_at) VALUES (?, ?, ?, ?, ?)",
                (owner_id, username, pw_hash, display_name, now),
            )
            record_audit(
                conn,
                actor_type="system",
                actor_id="bootstrap",
                action="owner.created",
                entity_type="owner",
                entity_id=owner_id,
                details={"username": username, "display_name": display_name},
            )
        return {"id": owner_id, "username": username, "display_name": display_name, "mfa_enabled": False}

    def has_owner(self) -> bool:
        with self.db.read() as conn:
            row = conn.execute("SELECT COUNT(*) FROM owners").fetchone()
            return int(row[0]) > 0

    def enable_owner_mfa(self, actor: Actor) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can enable MFA.", status_code=403, code="forbidden")
        secret = generate_totp_secret()
        with self.db.write_tx() as conn:
            owner = conn.execute("SELECT username FROM owners WHERE id = ?", (actor.actor_id,)).fetchone()
            if not owner:
                raise HubError("Owner not found.", status_code=404, code="not_found")
            conn.execute(
                "UPDATE owners SET totp_secret = ?, mfa_enabled = 1 WHERE id = ?",
                (secret, actor.actor_id),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="owner.mfa_enabled",
                entity_type="owner",
                entity_id=actor.actor_id,
                details={},
            )
            uri = f"otpauth://totp/FERAVYX-Agent-Hub:{owner['username']}?secret={secret}&issuer=FERAVYX-Agent-Hub"
            return {"mfa_enabled": True, "totp_secret": secret, "otpauth_uri": uri}

    def disable_owner_mfa(self, actor: Actor, totp_code: str) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can disable MFA.", status_code=403, code="forbidden")
        with self.db.write_tx() as conn:
            owner = conn.execute(
                "SELECT totp_secret, mfa_enabled FROM owners WHERE id = ?", (actor.actor_id,)
            ).fetchone()
            if not owner:
                raise HubError("Owner not found.", status_code=404, code="not_found")
            if int(owner["mfa_enabled"]) and not verify_totp(str(owner["totp_secret"]), totp_code):
                raise HubError("Invalid TOTP code.", status_code=401, code="mfa_invalid")
            conn.execute(
                "UPDATE owners SET totp_secret = '', mfa_enabled = 0 WHERE id = ?",
                (actor.actor_id,),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="owner.mfa_disabled",
                entity_type="owner",
                entity_id=actor.actor_id,
                details={},
            )
        return {"mfa_enabled": False}

    def login_owner(self, username: str, password: str, *, totp_code: str = "") -> dict[str, Any]:
        username = username.strip().lower()
        now_dt = datetime.now(timezone.utc)
        pending_error: HubError | None = None
        result: dict[str, Any] | None = None

        with self.db.write_tx() as conn:
            owner = conn.execute("SELECT * FROM owners WHERE username = ?", (username,)).fetchone()
            if not owner:
                record_audit(
                    conn,
                    actor_type="owner",
                    actor_id=username or "unknown",
                    action="auth.login_failed",
                    entity_type="session",
                    entity_id="none",
                    details={"username": username, "reason": "unknown_user"},
                )
                pending_error = HubError("Invalid credentials.", status_code=401, code="unauthorized")
            else:
                locked_until = owner["locked_until"]
                if locked_until and now_dt < _parse_iso_dt(str(locked_until)):
                    record_audit(
                        conn,
                        actor_type="owner",
                        actor_id=str(owner["id"]),
                        action="auth.login_rate_limited",
                        entity_type="owner",
                        entity_id=str(owner["id"]),
                        details={"locked_until": str(locked_until)},
                    )
                    pending_error = HubError(
                        "Too many failed login attempts. Account temporarily locked.",
                        status_code=429,
                        code="rate_limited",
                    )
                elif not verify_password(password, str(owner["password_hash"])):
                    attempts = int(owner["failed_login_attempts"]) + 1
                    new_locked: str | None = None
                    if attempts >= self.config.login_max_attempts:
                        new_locked = (
                            now_dt + timedelta(seconds=self.config.login_lockout_seconds)
                        ).replace(microsecond=0).isoformat()
                    conn.execute(
                        "UPDATE owners SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
                        (attempts, new_locked, owner["id"]),
                    )
                    record_audit(
                        conn,
                        actor_type="owner",
                        actor_id=str(owner["id"]),
                        action="auth.login_failed",
                        entity_type="owner",
                        entity_id=str(owner["id"]),
                        details={"attempts": attempts, "locked": new_locked is not None},
                    )
                    if new_locked:
                        pending_error = HubError(
                            "Too many failed login attempts. Account temporarily locked.",
                            status_code=429,
                            code="rate_limited",
                        )
                    else:
                        pending_error = HubError("Invalid credentials.", status_code=401, code="unauthorized")
                elif int(owner["mfa_enabled"]) and not totp_code:
                    pending_error = HubError("MFA TOTP code is required.", status_code=401, code="mfa_required")
                elif int(owner["mfa_enabled"]) and not verify_totp(str(owner["totp_secret"]), totp_code):
                    attempts = int(owner["failed_login_attempts"]) + 1
                    new_locked = (
                        (now_dt + timedelta(seconds=self.config.login_lockout_seconds))
                        .replace(microsecond=0)
                        .isoformat()
                        if attempts >= self.config.login_max_attempts
                        else None
                    )
                    conn.execute(
                        "UPDATE owners SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
                        (attempts, new_locked, owner["id"]),
                    )
                    record_audit(
                        conn,
                        actor_type="owner",
                        actor_id=str(owner["id"]),
                        action="auth.mfa_failed",
                        entity_type="owner",
                        entity_id=str(owner["id"]),
                        details={"attempts": attempts},
                    )
                    pending_error = HubError("Invalid MFA TOTP code.", status_code=401, code="mfa_invalid")
                else:
                    conn.execute(
                        "UPDATE owners SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?",
                        (owner["id"],),
                    )
                    raw_session = generate_token("fhs")
                    csrf_token = secrets.token_urlsafe(24)
                    expires = (
                        now_dt + timedelta(seconds=self.config.session_ttl_seconds)
                    ).replace(microsecond=0).isoformat()
                    conn.execute(
                        "INSERT INTO sessions (token_hash, owner_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                        (hash_token(raw_session), owner["id"], csrf_token, expires, utc_now_iso()),
                    )
                    record_audit(
                        conn,
                        actor_type="owner",
                        actor_id=str(owner["id"]),
                        action="auth.login_succeeded",
                        entity_type="owner",
                        entity_id=str(owner["id"]),
                        details={"username": username, "mfa_used": bool(owner["mfa_enabled"])},
                    )
                    result = {
                        "session_token": raw_session,
                        "csrf_token": csrf_token,
                        "expires_at": expires,
                        "owner": {
                            "id": str(owner["id"]),
                            "username": str(owner["username"]),
                            "display_name": str(owner["display_name"]),
                            "mfa_enabled": bool(owner["mfa_enabled"]),
                        },
                    }

        if pending_error is not None:
            raise pending_error
        assert result is not None
        return result

    def authenticate_session(self, raw_session: str) -> Actor | None:
        if not raw_session:
            return None
        with self.db.read() as conn:
            row = conn.execute(
                """
                SELECT s.owner_id, s.csrf_token, s.expires_at, s.passkey_verified_at,
                       s.step_up_verified_at, s.token_hash, o.display_name
                FROM sessions s JOIN owners o ON o.id = s.owner_id
                WHERE s.token_hash = ?
                """,
                (hash_token(raw_session),),
            ).fetchone()
            if not row:
                return None
            if datetime.now(timezone.utc) >= _parse_iso_dt(str(row["expires_at"])):
                return None
            return Actor(
                actor_type="owner",
                actor_id=str(row["owner_id"]),
                display_name=str(row["display_name"]),
                csrf_token=str(row["csrf_token"]),
                passkey_verified=bool(row["passkey_verified_at"]),
                step_up_verified_at=str(row["step_up_verified_at"] or ""),
                session_token_hash=str(row["token_hash"]),
            )

    # ------------------------------------------------------------------
    # Mandatory WebAuthn Passkey Auth, Step-Up & Secure Recovery
    # ------------------------------------------------------------------
    def _effective_origin(self, origin_override: str = "") -> str:
        if origin_override:
            return origin_override.rstrip("/")
        if self.config.public_origin:
            return self.config.public_origin.rstrip("/")
        return f"http://{self.config.webauthn_rp_id}:{self.config.port}"

    def has_active_passkeys(self, owner_id: str) -> bool:
        with self.db.read() as conn:
            cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM webauthn_credentials WHERE owner_id = ? AND revoked_at IS NULL",
                    (owner_id,),
                ).fetchone()[0]
            )
            return cnt > 0

    def is_passkey_required(self, owner_id: str) -> bool:
        return bool(self.config.require_passkey_auth or self.has_active_passkeys(owner_id))

    def assert_passkey_session(self, actor: Actor) -> None:
        if not actor.is_owner:
            return
        if self.is_passkey_required(actor.actor_id) and not actor.passkey_verified:
            raise HubError(
                "Separate WebAuthn passkey verification is required for every Agent Hub session.",
                status_code=403,
                code="passkey_required",
            )

    def assert_passkey_step_up(self, actor: Actor) -> None:
        if not actor.is_owner:
            return
        if not self.is_passkey_required(actor.actor_id):
            return
        self._require_fresh_passkey(actor)

    def _require_fresh_passkey(self, actor: Actor) -> None:
        # 7-day authenticated Passkey session: require Passkey verification at sign-in without
        # short-lived 5-minute step-up friction during normal dashboard operation.
        if not actor.passkey_verified:
            raise HubError(
                "Passkey verification is required.",
                status_code=403,
                code="passkey_required",
            )
        if actor.step_up_verified_at:
            elapsed = (datetime.now(timezone.utc) - _parse_iso_dt(actor.step_up_verified_at)).total_seconds()
            if elapsed < 0 or elapsed > self.config.step_up_ttl_seconds:
                raise HubError(
                    "Your 7-day passkey session expired; please sign in with your passkey again.",
                    status_code=401,
                    code="session_expired",
                )

    def _require_recent_passkey(
        self, actor: Actor, max_age_seconds: int, message: str = "Confirm with your passkey to continue."
    ) -> None:
        """Permanent actions need a passkey check from the last few minutes, not only the 7-day session."""
        if not actor.is_owner or not self.is_passkey_required(actor.actor_id):
            return
        ts = actor.step_up_verified_at
        elapsed = (datetime.now(timezone.utc) - _parse_iso_dt(ts)).total_seconds() if ts else None
        if elapsed is None or elapsed < 0 or elapsed > max_age_seconds:
            raise HubError(message, status_code=403, code="passkey_required")

    def _assert_handover_access(self, conn: sqlite3.Connection, actor: Actor) -> None:
        # Check enrollment and the current session inside the transaction that changes the hold.
        self._require_fresh_passkey(actor)
        # Registration alone can upgrade a session, but only a signed assertion records last_used_at.
        session = conn.execute(
            """
            SELECT 1 FROM sessions s
            WHERE s.owner_id = ? AND s.token_hash = ? AND s.expires_at > ?
              AND s.auth_level = 'passkey' AND s.passkey_verified_at IS NOT NULL AND s.step_up_verified_at = ?
              AND EXISTS (
                  SELECT 1 FROM webauthn_credentials c
                  WHERE c.owner_id = s.owner_id AND c.revoked_at IS NULL AND c.last_used_at >= s.step_up_verified_at
              )
            """,
            (actor.actor_id, actor.session_token_hash, utc_now_iso(), actor.step_up_verified_at),
        ).fetchone()
        if not session:
            raise HubError("A current session verified by an active passkey is required.", status_code=403, code="passkey_required")

    def begin_passkey_registration(
        self, actor: Actor, *, label: str = "Passkey", origin: str = ""
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Owner only.", status_code=403, code="forbidden")
        SecretGuard.assert_clean_value(label)
        # If owner already has active passkeys, adding another requires fresh step-up!
        if self.has_active_passkeys(actor.actor_id):
            self.assert_passkey_step_up(actor)
            self._require_recent_passkey(actor, DELETE_PASSKEY_MAX_AGE_SECONDS, "Confirm with your passkey to add another one.")
        eff_origin = self._effective_origin(origin)
        challenge = generate_challenge()
        ch_id = f"wch_{uuid.uuid4().hex[:12]}"
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        expires = (now_dt + timedelta(minutes=5)).replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            owner = conn.execute("SELECT id, username, display_name FROM owners WHERE id = ?", (actor.actor_id,)).fetchone()
            if not owner:
                raise HubError("Owner not found.", status_code=404, code="not_found")
            existing = [
                str(r["credential_id"])
                for r in conn.execute(
                    "SELECT credential_id FROM webauthn_credentials WHERE owner_id = ? AND revoked_at IS NULL",
                    (actor.actor_id,),
                ).fetchall()
            ]
            conn.execute(
                """
                INSERT INTO webauthn_challenges (id, owner_id, purpose, challenge, rp_id, origin, expires_at, created_at)
                VALUES (?, ?, 'register', ?, ?, ?, ?, ?)
                """,
                (ch_id, actor.actor_id, challenge, self.config.webauthn_rp_id, eff_origin, expires, now),
            )
        options = build_registration_options(
            owner_id=str(owner["id"]),
            username=str(owner["username"]),
            display_name=str(owner["display_name"]),
            rp_id=self.config.webauthn_rp_id,
            rp_name=self.config.webauthn_rp_name,
            challenge=challenge,
            existing_credential_ids=existing,
        )
        return {"challenge_id": ch_id, "options": options, "expires_at": expires, "label": label.strip()[:80]}

    def complete_passkey_registration(
        self,
        actor: Actor | None,
        *,
        challenge_id: str,
        client_data_json_b64: str,
        attestation_object_b64: str,
        label: str = "Passkey",
    ) -> dict[str, Any]:
        SecretGuard.assert_clean_value(label)
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            ch = conn.execute("SELECT * FROM webauthn_challenges WHERE id = ?", (challenge_id,)).fetchone()
            if not ch or ch["used_at"] is not None or str(ch["purpose"]) not in ("register", "recovery"):
                raise HubError("Invalid or already-used WebAuthn registration challenge.", status_code=400, code="invalid_challenge")
            if now_dt >= _parse_iso_dt(str(ch["expires_at"])):
                raise HubError("WebAuthn registration challenge expired.", status_code=400, code="challenge_expired")
            if str(ch["purpose"]) == "register" and (actor is None or actor.actor_id != str(ch["owner_id"])):
                raise HubError("Challenge does not belong to this owner.", status_code=403, code="forbidden")
            try:
                verified = verify_registration_response(
                    client_data_json_b64=client_data_json_b64,
                    attestation_object_b64=attestation_object_b64,
                    expected_challenge=str(ch["challenge"]),
                    expected_rp_id=str(ch["rp_id"]),
                    expected_origin=str(ch["origin"]),
                )
            except WebAuthnError as exc:
                raise HubError(str(exc), status_code=400, code="webauthn_failed") from exc

            conn.execute("UPDATE webauthn_challenges SET used_at = ? WHERE id = ?", (now, challenge_id))
            cred_pk_id = f"pkc_{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO webauthn_credentials (
                    id, owner_id, credential_id, public_key_cose_b64, alg, sign_count, label, created_at, last_used_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cred_pk_id,
                    ch["owner_id"],
                    verified.credential_id,
                    verified.public_key_cose_b64,
                    verified.alg,
                    verified.sign_count,
                    label.strip()[:80] or "Passkey",
                    now,
                    now,
                ),
            )
            if str(ch["purpose"]) == "recovery":
                # Recovery means a passkey was lost or stolen: retire every earlier passkey and end every session,
                # so the missing device can neither sign in again nor stay signed in.
                conn.execute(
                    "UPDATE webauthn_credentials SET revoked_at = ? WHERE owner_id = ? AND revoked_at IS NULL AND id != ?",
                    (now, ch["owner_id"], cred_pk_id),
                )
                conn.execute("DELETE FROM sessions WHERE owner_id = ?", (ch["owner_id"],))
            # Upgrade current session if registering from an active session
            if actor and actor.session_token_hash:
                conn.execute(
                    "UPDATE sessions SET passkey_verified_at = ?, step_up_verified_at = ?, auth_level = 'passkey' WHERE token_hash = ?",
                    (now, now, actor.session_token_hash),
                )
            # Generate 8 single-use recovery codes (shown once) if owner has no unused recovery codes
            unused = int(
                conn.execute(
                    "SELECT COUNT(*) FROM recovery_codes WHERE owner_id = ? AND used_at IS NULL",
                    (ch["owner_id"],),
                ).fetchone()[0]
            )
            new_recovery_codes: list[str] = []
            if unused == 0:
                for _ in range(8):
                    rc = f"FVX-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"
                    conn.execute(
                        "INSERT INTO recovery_codes (id, owner_id, code_hash, created_at) VALUES (?, ?, ?, ?)",
                        (f"rcv_{uuid.uuid4().hex[:12]}", ch["owner_id"], hash_token(rc), now),
                    )
                    new_recovery_codes.append(rc)

            record_audit(
                conn,
                actor_type="owner",
                actor_id=str(ch["owner_id"]),
                action="passkey.registered",
                entity_type="webauthn_credential",
                entity_id=cred_pk_id,
                details={"purpose": ch["purpose"], "alg": verified.alg, "label": label.strip()[:80]},
            )
            return {
                "id": cred_pk_id,
                "credential_id": verified.credential_id,
                "alg": verified.alg,
                "label": label.strip()[:80] or "Passkey",
                "recovery_codes": new_recovery_codes,
            }

    def begin_passkey_authentication(
        self, *, username: str, purpose: str = "login", origin: str = ""
    ) -> dict[str, Any]:
        if purpose not in ("login", "step_up", "oauth_authorize"):
            raise HubError("Invalid passkey authentication purpose.")
        eff_origin = self._effective_origin(origin)
        challenge = generate_challenge()
        ch_id = f"wch_{uuid.uuid4().hex[:12]}"
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        expires = (now_dt + timedelta(minutes=5)).replace(microsecond=0).isoformat()
        # Sign-in challenges live five minutes: they are kept out of cloud snapshots (durable=False), and expired
        # ones are removed here, so anonymous sign-in attempts neither upload the database nor pile up rows.
        with self.db.write_tx(durable=(purpose != "login")) as conn:
            conn.execute("DELETE FROM webauthn_challenges WHERE expires_at < ? AND used_at IS NULL", (now,))
            if username.strip():
                owner = conn.execute("SELECT id FROM owners WHERE username = ?", (username.strip().lower(),)).fetchone()
            else:
                # Single-owner Hub: sign-in needs no username, so the page never reveals or asks for one.
                owner = conn.execute("SELECT id FROM owners ORDER BY created_at LIMIT 1").fetchone()
            if not owner:
                raise HubError("No passkey is set up for this Hub yet.", status_code=400, code="no_passkey_enrolled")
            creds = [
                str(r["credential_id"])
                for r in conn.execute(
                    "SELECT credential_id FROM webauthn_credentials WHERE owner_id = ? AND revoked_at IS NULL",
                    (owner["id"],),
                ).fetchall()
            ]
            if not creds:
                raise HubError("No passkey is set up for this Hub yet.", status_code=400, code="no_passkey_enrolled")
            conn.execute(
                """
                INSERT INTO webauthn_challenges (id, owner_id, purpose, challenge, rp_id, origin, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ch_id, owner["id"], purpose, challenge, self.config.webauthn_rp_id, eff_origin, expires, now),
            )
        options = build_authentication_options(
            rp_id=self.config.webauthn_rp_id,
            challenge=challenge,
            credential_ids=creds,
        )
        return {"challenge_id": ch_id, "purpose": purpose, "options": options, "expires_at": expires}

    def complete_passkey_authentication(
        self,
        *,
        challenge_id: str,
        credential_id: str,
        client_data_json_b64: str,
        authenticator_data_b64: str,
        signature_b64: str,
        existing_session_token: str = "",
    ) -> dict[str, Any]:
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            ch = conn.execute("SELECT * FROM webauthn_challenges WHERE id = ?", (challenge_id,)).fetchone()
            if not ch or ch["used_at"] is not None or str(ch["purpose"]) not in ("login", "step_up", "oauth_authorize"):
                raise HubError("Invalid or already-used WebAuthn challenge.", status_code=401, code="invalid_challenge")
            if now_dt >= _parse_iso_dt(str(ch["expires_at"])):
                raise HubError("WebAuthn challenge expired.", status_code=401, code="challenge_expired")
            cred = conn.execute(
                "SELECT * FROM webauthn_credentials WHERE owner_id = ? AND credential_id = ? AND revoked_at IS NULL",
                (ch["owner_id"], credential_id),
            ).fetchone()
            if not cred:
                raise HubError("Unknown or revoked passkey credential.", status_code=401, code="unknown_credential")
            try:
                assertion = verify_authentication_response(
                    credential_id=credential_id,
                    client_data_json_b64=client_data_json_b64,
                    authenticator_data_b64=authenticator_data_b64,
                    signature_b64=signature_b64,
                    stored_public_key_cose_b64=str(cred["public_key_cose_b64"]),
                    stored_sign_count=int(cred["sign_count"]),
                    expected_challenge=str(ch["challenge"]),
                    expected_rp_id=str(ch["rp_id"]),
                    expected_origin=str(ch["origin"]),
                )
            except WebAuthnError as exc:
                record_audit(
                    conn,
                    actor_type="owner",
                    actor_id=str(ch["owner_id"]),
                    action="passkey.auth_failed",
                    entity_type="webauthn_credential",
                    entity_id=str(cred["id"]),
                    details={"error": str(exc)},
                )
                raise HubError(str(exc), status_code=401, code="webauthn_failed") from exc

            conn.execute("UPDATE webauthn_challenges SET used_at = ? WHERE id = ?", (now, challenge_id))
            conn.execute(
                "UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ?",
                (assertion.new_sign_count, now, cred["id"]),
            )
            owner = conn.execute("SELECT id, username, display_name, mfa_enabled FROM owners WHERE id = ?", (ch["owner_id"],)).fetchone()

            if str(ch["purpose"]) in ("step_up", "oauth_authorize") and existing_session_token:
                sess_hash = hash_token(existing_session_token)
                res = conn.execute(
                    """
                    UPDATE sessions
                    SET passkey_verified_at = ?, step_up_verified_at = ?, auth_level = 'passkey'
                    WHERE token_hash = ? AND owner_id = ?
                    """,
                    (now, now, sess_hash, ch["owner_id"]),
                )
                if res.rowcount == 0:
                    raise HubError("Active session not found for step-up.", status_code=401, code="unauthorized")
                record_audit(
                    conn,
                    actor_type="owner",
                    actor_id=str(ch["owner_id"]),
                    action="passkey.step_up_succeeded",
                    entity_type="owner",
                    entity_id=str(ch["owner_id"]),
                    details={"purpose": ch["purpose"], "credential_id": cred["id"]},
                )
                return {"step_up_verified": True, "step_up_verified_at": now, "purpose": ch["purpose"]}

            # Issue fresh passkey-verified session
            raw_session = generate_token("fhs")
            csrf_token = secrets.token_urlsafe(24)
            expires = (now_dt + timedelta(seconds=self.config.session_ttl_seconds)).replace(microsecond=0).isoformat()
            conn.execute(
                """
                INSERT INTO sessions (
                    token_hash, owner_id, csrf_token, expires_at, passkey_verified_at,
                    step_up_verified_at, auth_level, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'passkey', ?)
                """,
                (hash_token(raw_session), owner["id"], csrf_token, expires, now, now, now),
            )
            record_audit(
                conn,
                actor_type="owner",
                actor_id=str(owner["id"]),
                action="passkey.login_succeeded",
                entity_type="owner",
                entity_id=str(owner["id"]),
                details={"credential_id": cred["id"], "sign_count": assertion.new_sign_count},
            )
            return {
                "session_token": raw_session,
                "csrf_token": csrf_token,
                "expires_at": expires,
                "passkey_verified": True,
                "owner": {
                    "id": str(owner["id"]),
                    "username": str(owner["username"]),
                    "display_name": str(owner["display_name"]),
                    "mfa_enabled": bool(owner["mfa_enabled"]),
                },
            }

    def begin_recovery_passkey_enrollment(
        self, *, username: str, password: str, recovery_code: str, origin: str = ""
    ) -> dict[str, Any]:
        """Secure recovery: verifies owner password + single-use recovery code ONLY to enroll a new passkey.

        Never issues a dashboard/API session directly (no weaker login bypass!).
        """
        eff_origin = self._effective_origin(origin)
        challenge = generate_challenge()
        ch_id = f"wch_{uuid.uuid4().hex[:12]}"
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        expires = (now_dt + timedelta(minutes=5)).replace(microsecond=0).isoformat()
        # One generic answer for every failure, so the endpoint never confirms which part was right.
        failed = HubError("Invalid credentials or recovery code.", status_code=401, code="unauthorized")
        locked = HubError("Too many failed attempts. Try again later.", status_code=429, code="rate_limited")
        pending_error: HubError | None = None
        rc_row: sqlite3.Row | None = None
        with self.db.write_tx() as conn:
            owner = conn.execute("SELECT * FROM owners WHERE username = ?", (username.strip().lower(),)).fetchone()
            if not owner:
                pending_error = failed
            elif owner["locked_until"] and now_dt < _parse_iso_dt(str(owner["locked_until"])):
                pending_error = locked
            else:
                if verify_password(password, str(owner["password_hash"])):
                    rc_row = conn.execute(
                        "SELECT * FROM recovery_codes WHERE owner_id = ? AND code_hash = ? AND used_at IS NULL",
                        (owner["id"], hash_token(recovery_code.strip().upper())),
                    ).fetchone()
                if not rc_row:
                    # Shares the password-login counter and lockout (committed before the error is raised).
                    attempts = int(owner["failed_login_attempts"]) + 1
                    new_locked = (
                        (now_dt + timedelta(seconds=self.config.login_lockout_seconds)).replace(microsecond=0).isoformat()
                        if attempts >= self.config.login_max_attempts
                        else None
                    )
                    conn.execute(
                        "UPDATE owners SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
                        (attempts, new_locked, owner["id"]),
                    )
                    record_audit(
                        conn,
                        actor_type="owner",
                        actor_id=str(owner["id"]),
                        action="passkey.recovery_failed",
                        entity_type="owner",
                        entity_id=str(owner["id"]),
                        details={"attempts": attempts, "locked": new_locked is not None},
                    )
                    pending_error = locked if new_locked else failed
        if pending_error is not None:
            raise pending_error
        assert owner is not None and rc_row is not None
        with self.db.write_tx() as conn:
            claimed = conn.execute(
                "UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL", (now, rc_row["id"])
            )
            if claimed.rowcount != 1:  # used by a concurrent request in between
                raise failed
            conn.execute("UPDATE owners SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?", (owner["id"],))
            conn.execute(
                """
                INSERT INTO webauthn_challenges (id, owner_id, purpose, challenge, rp_id, origin, expires_at, created_at)
                VALUES (?, ?, 'recovery', ?, ?, ?, ?, ?)
                """,
                (ch_id, owner["id"], challenge, self.config.webauthn_rp_id, eff_origin, expires, now),
            )
            record_audit(
                conn,
                actor_type="owner",
                actor_id=str(owner["id"]),
                action="passkey.recovery_enrollment_started",
                entity_type="owner",
                entity_id=str(owner["id"]),
                details={"recovery_code_id": rc_row["id"]},
            )
        options = build_registration_options(
            owner_id=str(owner["id"]),
            username=str(owner["username"]),
            display_name=str(owner["display_name"]),
            rp_id=self.config.webauthn_rp_id,
            rp_name=self.config.webauthn_rp_name,
            challenge=challenge,
            existing_credential_ids=[],
        )
        return {"challenge_id": ch_id, "purpose": "recovery", "options": options, "expires_at": expires}

    def list_passkeys(self, actor: Actor) -> list[dict[str, Any]]:
        if not actor.is_owner:
            raise HubError("Owner only.", status_code=403, code="forbidden")
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT id, credential_id, alg, sign_count, label, revoked_at, created_at, last_used_at "
                "FROM webauthn_credentials WHERE owner_id = ? ORDER BY created_at DESC",
                (actor.actor_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def revoke_passkey(self, actor: Actor, passkey_id: str) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Owner only.", status_code=403, code="forbidden")
        self.assert_passkey_step_up(actor)
        self._require_recent_passkey(actor, DELETE_PASSKEY_MAX_AGE_SECONDS, "Confirm with your passkey to remove one.")
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            active_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM webauthn_credentials WHERE owner_id = ? AND revoked_at IS NULL",
                    (actor.actor_id,),
                ).fetchone()[0]
            )
            if active_cnt <= 1:
                raise HubError("Cannot revoke the last active passkey; register a replacement passkey first.", status_code=409, code="last_passkey")
            res = conn.execute(
                "UPDATE webauthn_credentials SET revoked_at = ? WHERE id = ? AND owner_id = ? AND revoked_at IS NULL",
                (now, passkey_id, actor.actor_id),
            )
            if res.rowcount == 0:
                raise HubError("Passkey not found.", status_code=404, code="not_found")
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="passkey.revoked",
                entity_type="webauthn_credential",
                entity_id=passkey_id,
                details={},
            )
            # Sessions on other devices may have been opened with the removed passkey: end them.
            conn.execute(
                "DELETE FROM sessions WHERE owner_id = ? AND token_hash != ?",
                (actor.actor_id, actor.session_token_hash or ""),
            )
        return {"id": passkey_id, "revoked": True}

    def owner_has_any_passkey(self) -> bool:
        with self.db.read() as conn:
            return conn.execute("SELECT 1 FROM webauthn_credentials WHERE revoked_at IS NULL LIMIT 1").fetchone() is not None

    def logout_everywhere(self, actor: Actor) -> dict[str, Any]:
        """End every owner session on every device, including this one."""
        if not actor.is_owner:
            raise HubError("Owner only.", status_code=403, code="forbidden")
        with self.db.write_tx() as conn:
            ended = conn.execute("DELETE FROM sessions WHERE owner_id = ?", (actor.actor_id,)).rowcount
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="auth.signed_out_everywhere",
                entity_type="owner",
                entity_id=actor.actor_id,
                details={"sessions_ended": ended},
            )
        return {"sessions_ended": ended}

    def logout_session(self, raw_session: str) -> None:
        if not raw_session:
            return
        with self.db.write_tx() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw_session),))

    def authenticate_agent_token(self, raw_token: str) -> Actor | None:
        if not raw_token:
            return None
        with self.db.read() as conn:
            row = conn.execute(
                """
                SELECT id, name, display_name, disabled, revoked_at, token_expires_at, allowed_actions_json
                FROM agents WHERE token_hash = ?
                """,
                (hash_token(raw_token),),
            ).fetchone()
            if not row:
                return None
            if int(row["disabled"]) or row["revoked_at"] is not None:
                return None
            if row["token_expires_at"] and datetime.now(timezone.utc) >= _parse_iso_dt(str(row["token_expires_at"])):
                return None
            actions = tuple(_parse_json(row["allowed_actions_json"], ["create_assignment", "submit_report", "notify"]))
            return Actor(
                actor_type="agent",
                actor_id=str(row["id"]),
                display_name=str(row["display_name"]),
                allowed_actions=actions,
            )

    # ------------------------------------------------------------------
    # Projects
    # ------------------------------------------------------------------
    def create_project(
        self,
        actor: Actor,
        *,
        slug: str,
        name: str,
        description: str = "",
        repo_path: str = "",
        settings: dict[str, Any] | None = None,
        member_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can create projects.", status_code=403, code="forbidden")
        SecretGuard.assert_clean_value([slug, name, description, repo_path, settings])
        if not slug.strip():
            slug = _slugify(name)
        slug_clean = slug.strip().lower()
        if not slug_clean or not name.strip():
            raise HubError("Project slug and name are required.")
        # C2: a registered project directory must be an absolute path; existence and safety are
        # re-validated on the executing worker immediately before any real agent runs (fail closed).
        if repo_path.strip() and not Path(repo_path.strip()).is_absolute():
            raise HubError("repo_path must be an absolute, owner-approved project directory.")
        now = utc_now_iso()
        proj_id = f"prj_{uuid.uuid4().hex[:12]}"
        with self.db.write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO projects (
                        id, slug, name, description, repo_path, status, created_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)
                    """,
                    (
                        proj_id,
                        slug_clean,
                        name.strip(),
                        description.strip(),
                        repo_path.strip(),
                        actor.actor_id,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise HubError(f"Project slug '{slug_clean}' already exists.", status_code=409, code="conflict") from exc
            if settings is not None or member_ids:
                self._apply_project_settings(conn, proj_id, settings or {}, member_ids or [], now)
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="project.created",
                entity_type="project",
                entity_id=proj_id,
                details={"slug": slug_clean},
            )
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (proj_id,)).fetchone()
            return _row_to_project(row)

    def _apply_project_settings(
        self, conn: sqlite3.Connection, project_id: str, settings: dict[str, Any], member_ids: list[str], now: str
    ) -> dict[str, Any]:
        """Validate settings and make project_agents match the team (the lead is always a member)."""
        clean = _normalize_project_settings(settings)
        known = {str(r["id"]) for r in conn.execute("SELECT id FROM agents").fetchall()}
        members = [m for m in dict.fromkeys(str(x).strip() for x in member_ids) if m]
        lead = clean["lead_agent_id"]
        if lead and lead not in members:
            members.insert(0, lead)
        unknown = [m for m in members if m not in known]
        if unknown:
            raise HubError(f"Unknown agent(s): {', '.join(unknown)}.", status_code=400, code="unknown_agent")
        if not lead and members:
            raise HubError("Choose a responsible agent for the project.", status_code=400, code="lead_required")
        for st in clean["work_order"]:
            if st["agent_id"] and st["agent_id"] not in members:
                st["agent_id"] = lead
        conn.execute(
            "UPDATE projects SET settings_json = ?, updated_at = ? WHERE id = ?",
            (json.dumps(clean, sort_keys=True), now, project_id),
        )
        placeholders = ",".join("?" * len(members)) or "''"
        conn.execute(
            f"DELETE FROM project_agents WHERE project_id = ? AND agent_id NOT IN ({placeholders})",
            (project_id, *members),
        )
        for m in members:
            conn.execute(
                """
                INSERT INTO project_agents (project_id, agent_id, role, can_create_assignments, added_at)
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(project_id, agent_id) DO UPDATE SET role = excluded.role
                """,
                (project_id, m, "lead" if m == lead else "contributor", now),
            )
        return {"settings": clean, "members": members}

    def update_project(
        self,
        actor: Actor,
        project_id: str,
        *,
        name: str | None = None,
        status: str | None = None,
        repo_path: str | None = None,
        settings: dict[str, Any] | None = None,
        member_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Owner edits a project's name, status, folder, team, responsible agent and instructions."""
        if not actor.is_owner:
            raise HubError("Only the owner can change projects.", status_code=403, code="forbidden")
        SecretGuard.assert_clean_value([name, status, repo_path, settings])
        if status is not None and status not in PROJECT_STATUSES:
            raise HubError("status must be one of: active, paused, finished.")
        if name is not None and not name.strip():
            raise HubError("Project name is required.")
        if repo_path and repo_path.strip() and not Path(repo_path.strip()).expanduser().is_absolute():
            raise HubError("The project folder must be a full path, for example /Users/you/Project.")
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            if not row:
                raise HubError("Project not found.", status_code=404, code="not_found")
            changes: dict[str, Any] = {}
            for col, val in (("name", name), ("status", status), ("repo_path", repo_path)):
                if val is not None:
                    v = val.strip()
                    if col == "repo_path" and v:
                        v = str(Path(v).expanduser())
                    if v != str(row[col]):
                        conn.execute(f"UPDATE projects SET {col} = ?, updated_at = ? WHERE id = ?", (v, now, project_id))
                        changes[col] = v
            if settings is not None or member_ids is not None:
                if member_ids is None:
                    member_ids = [
                        str(r["agent_id"])
                        for r in conn.execute("SELECT agent_id FROM project_agents WHERE project_id = ?", (project_id,)).fetchall()
                    ]
                if settings is None:
                    settings = _normalize_project_settings(_parse_json(row["settings_json"], {}))
                applied = self._apply_project_settings(conn, project_id, settings, member_ids, now)
                changes["members"] = applied["members"]
                changes["lead_agent_id"] = applied["settings"]["lead_agent_id"]
                changes["approvals"] = applied["settings"]["approvals"]
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="project.updated",
                entity_type="project",
                entity_id=project_id,
                details=changes,
            )
        return self.get_project(actor, project_id)

    def delete_project(self, actor: Actor, project_id: str) -> dict[str, Any]:
        """Delete a project with its instructions and reports from the Hub (local files are kept)."""
        if not actor.is_owner:
            raise HubError("Only the owner can delete projects.", status_code=403, code="forbidden")
        self.assert_passkey_step_up(actor)
        self._require_recent_passkey(actor, DELETE_PASSKEY_MAX_AGE_SECONDS, "Confirm with your passkey to delete this project.")
        with self.db.write_tx() as conn:
            row = conn.execute("SELECT id, slug, name FROM projects WHERE id = ?", (project_id,)).fetchone()
            if not row:
                raise HubError("Project not found.", status_code=404, code="not_found")
            busy = conn.execute(
                "SELECT COUNT(*) AS n FROM assignments WHERE project_id = ? AND status IN ('claimed', 'running')",
                (project_id,),
            ).fetchone()["n"]
            if busy:
                raise HubError(
                    "An agent is still working in this project. Pause the project and wait for it to finish first.",
                    status_code=409,
                    code="project_busy",
                )
            counts = {
                t: conn.execute(f"SELECT COUNT(*) AS n FROM {t} WHERE project_id = ?", (project_id,)).fetchone()["n"]
                for t in ("assignments", "reports")
            }
            conn.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="project.deleted",
                entity_type="project",
                entity_id=project_id,
                details={"slug": str(row["slug"]), "name": str(row["name"]), **counts},
            )
        return {"deleted": True, "project_id": project_id, **counts}

    def get_project(self, actor: Actor, project_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            row = self._assert_project_access(conn, actor, project_id, require_create=False)
            proj = _redact_project_for(actor, _row_to_project(row))
            proj["members"] = [
                {"agent_id": str(r["agent_id"]), "role": str(r["role"])}
                for r in conn.execute(
                    "SELECT agent_id, role FROM project_agents WHERE project_id = ? ORDER BY added_at ASC", (project_id,)
                ).fetchall()
            ]
            return proj

    def list_projects(self, actor: Actor) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            if actor.is_owner:
                rows = conn.execute("SELECT * FROM projects ORDER BY created_at DESC").fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT p.* FROM projects p
                    JOIN project_agents pa ON pa.project_id = p.id
                    WHERE pa.agent_id = ?
                    ORDER BY p.created_at DESC
                    """,
                    (actor.actor_id,),
                ).fetchall()
            members: dict[str, list[dict[str, str]]] = {}
            for r in conn.execute("SELECT project_id, agent_id, role FROM project_agents ORDER BY added_at ASC").fetchall():
                members.setdefault(str(r["project_id"]), []).append({"agent_id": str(r["agent_id"]), "role": str(r["role"])})
            out = []
            for r in rows:
                p = _redact_project_for(actor, _row_to_project(r))
                p["members"] = members.get(p["id"], []) if actor.is_owner else []
                out.append(p)
            return out

    def get_project_repo_path(self, project_id: str) -> str:
        with self.db.read() as conn:
            row = conn.execute("SELECT repo_path FROM projects WHERE id = ?", (project_id,)).fetchone()
            return str(row["repo_path"]) if row else ""

    def grant_agent_to_project(
        self,
        actor: Actor,
        *,
        project_id: str,
        agent_id: str,
        role: str = "contributor",
        can_create_assignments: bool = True,
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can assign agents to projects.", status_code=403, code="forbidden")
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO project_agents (project_id, agent_id, role, can_create_assignments, added_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(project_id, agent_id) DO UPDATE SET
                    role = excluded.role,
                    can_create_assignments = excluded.can_create_assignments
                """,
                (project_id, agent_id, role, 1 if can_create_assignments else 0, now),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="project.agent_granted",
                entity_type="project",
                entity_id=project_id,
                details={"agent_id": agent_id, "role": role, "can_create_assignments": can_create_assignments},
            )
        return {"project_id": project_id, "agent_id": agent_id, "role": role, "can_create_assignments": can_create_assignments}

    # ------------------------------------------------------------------
    # Agents, Credential Lifecycle & Availability
    # ------------------------------------------------------------------
    def register_agent(
        self,
        actor: Actor,
        *,
        name: str,
        display_name: str,
        adapter_type: str,
        execution_mode: str = "simulated",
        verified_live: bool = False,
        capabilities: list[str] | None = None,
        can_create_assignments: bool = True,
        allowed_actions: list[str] | None = None,
        token_ttl_days: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can register agents.", status_code=403, code="forbidden")
        if execution_mode not in ("real", "simulated"):
            raise HubError("execution_mode must be 'real' or 'simulated'.")
        SecretGuard.assert_clean_value([name, display_name, adapter_type, capabilities, allowed_actions, metadata])
        name_clean = name.strip().lower()
        if not name_clean:
            raise HubError("Agent name is required.")
        if not _AGENT_NAME_RE.fullmatch(name_clean):
            raise HubError("Agent name may use only letters, digits, '_' and '-', and must start with a letter or digit.")
        ttl_days = token_ttl_days if token_ttl_days is not None else self.config.default_agent_token_ttl_days
        if ttl_days <= 0:
            raise HubError("token_ttl_days must be positive.")
        raw_token = generate_token("fha")
        agent_id = f"agt_{uuid.uuid4().hex[:12]}"
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        expires_at = (now_dt + timedelta(days=ttl_days)).replace(microsecond=0).isoformat()
        actions = allowed_actions if allowed_actions is not None else ["create_assignment", "submit_report", "notify"]
        unknown_actions = set(actions) - {"create_assignment", EXECUTION_ACTION, "notify"}
        if unknown_actions:
            raise HubError(f"Unknown allowed_actions: {', '.join(sorted(unknown_actions))}.")

        with self.db.write_tx() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO agents (
                        id, name, display_name, adapter_type, execution_mode, verified_live,
                        status, capabilities_json, can_create_assignments, allowed_actions_json,
                        token_hash, token_expires_at, disabled, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'offline', ?, ?, ?, ?, ?, 0, ?, ?, ?)
                    """,
                    (
                        agent_id,
                        name_clean,
                        display_name.strip() or name_clean,
                        adapter_type.strip(),
                        execution_mode,
                        1 if verified_live else 0,
                        json.dumps(capabilities or []),
                        1 if can_create_assignments else 0,
                        json.dumps(actions),
                        hash_token(raw_token),
                        expires_at,
                        json.dumps(metadata or {}),
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise HubError(f"Agent '{name_clean}' already exists.", status_code=409, code="conflict") from exc
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="agent.registered",
                entity_type="agent",
                entity_id=agent_id,
                details={
                    "name": name_clean,
                    "adapter_type": adapter_type,
                    "execution_mode": execution_mode,
                    "verified_live": verified_live,
                    "token_expires_at": expires_at,
                    "allowed_actions": actions,
                },
            )
            row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
            out = _row_to_agent(row)
            out["agent_token"] = raw_token  # Shown once; never retrievable again
            return out

    def rotate_agent_token(
        self, actor: Actor, agent_id: str, *, token_ttl_days: int | None = None
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can rotate agent tokens.", status_code=403, code="forbidden")
        self.assert_passkey_step_up(actor)
        # A new key is a new credential: it needs a passkey check from the last five minutes.
        self._require_recent_passkey(actor, 300, "Confirm with your passkey to create a new key.")
        ttl_days = token_ttl_days if token_ttl_days is not None else self.config.default_agent_token_ttl_days
        if ttl_days <= 0:
            raise HubError("token_ttl_days must be positive.")
        raw_token = generate_token("fha")
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        expires_at = (now_dt + timedelta(days=ttl_days)).replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            res = conn.execute(
                """
                UPDATE agents
                SET token_hash = ?, token_expires_at = ?, revoked_at = NULL, updated_at = ?
                WHERE id = ?
                """,
                (hash_token(raw_token), expires_at, now, agent_id),
            )
            if res.rowcount == 0:
                raise HubError("Agent not found.", status_code=404, code="not_found")
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="agent.token_rotated",
                entity_type="agent",
                entity_id=agent_id,
                details={"token_expires_at": expires_at},
            )
            row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
            out = _row_to_agent(row)
            out["agent_token"] = raw_token
            return out

    def revoke_agent_token(self, actor: Actor, agent_id: str, reason: str = "") -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can revoke agent tokens.", status_code=403, code="forbidden")
        self.assert_passkey_step_up(actor)
        # Removing an agent is permanent: it needs a passkey check from the last five minutes.
        self._require_recent_passkey(actor, 300, "Confirm with your passkey to remove this agent.")
        SecretGuard.assert_clean_value(reason)
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            res = conn.execute(
                "UPDATE agents SET revoked_at = ?, status = 'offline', updated_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now, now, agent_id),
            )
            if res.rowcount == 0:
                raise HubError("Agent not found.", status_code=404, code="not_found")
            # Its connections (such as a ChatGPT connector) stop working at once.
            conn.execute("UPDATE oauth_tokens SET revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL", (now, agent_id))
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="agent.token_revoked",
                entity_type="agent",
                entity_id=agent_id,
                details={"reason": reason.strip()},
            )
            row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
            return _row_to_agent(row)

    def set_agent_disabled(self, actor: Actor, agent_id: str, *, disabled: bool) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can disable or enable agents.", status_code=403, code="forbidden")
        self.assert_passkey_step_up(actor)
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            res = conn.execute(
                "UPDATE agents SET disabled = ?, status = CASE WHEN ? = 1 THEN 'offline' ELSE status END, updated_at = ? WHERE id = ?",
                (1 if disabled else 0, 1 if disabled else 0, now, agent_id),
            )
            if res.rowcount == 0:
                raise HubError("Agent not found.", status_code=404, code="not_found")
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="agent.disabled" if disabled else "agent.enabled",
                entity_type="agent",
                entity_id=agent_id,
                details={"disabled": disabled},
            )
            row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
            return _row_to_agent(row)

    def list_agents(self, actor: Actor) -> list[dict[str, Any]]:
        self._reap_stale_agents()
        with self.db.read() as conn:
            if actor.is_owner:
                rows = conn.execute("SELECT * FROM agents ORDER BY name ASC").fetchall()
                agents = []
                for r in rows:
                    a = _row_to_agent(r)
                    a["usage_status"] = UsageGuard.evaluate(conn, a["id"]).to_dict()
                    agents.append(a)
                return agents

            # Project isolation: non-owner agents only see themselves and peers sharing at least one project
            rows = conn.execute(
                """
                SELECT DISTINCT a.*
                FROM agents a
                WHERE a.id = ?
                   OR a.id IN (
                       SELECT pa2.agent_id
                       FROM project_agents pa1
                       JOIN project_agents pa2 ON pa2.project_id = pa1.project_id
                       WHERE pa1.agent_id = ?
                   )
                ORDER BY a.name ASC
                """,
                (actor.actor_id, actor.actor_id),
            ).fetchall()
            agents = []
            for r in rows:
                a = _row_to_agent(r)
                # Usage status of co-project agents is operational data a planner needs to plan; no content.
                a["usage_status"] = UsageGuard.evaluate(conn, a["id"]).to_dict()
                agents.append(a)
            return agents

    def get_agent_by_name(self, name: str) -> dict[str, Any] | None:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM agents WHERE name = ?", (name.strip().lower(),)).fetchone()
            return _row_to_agent(row) if row else None

    def heartbeat_agent(self, actor: Actor, agent_id: str, status: str = "online") -> dict[str, Any]:
        _require_execution_role(actor)
        if not actor.is_owner and actor.actor_id != agent_id:
            raise HubError("Cannot send heartbeat for another agent.", status_code=403, code="forbidden")
        if status not in ("online", "busy", "paused", "offline", "rate_limited"):
            raise HubError("Invalid agent status.")
        now = utc_now_iso()
        with self.db.write_tx(durable=False) as conn:
            res = conn.execute(
                "UPDATE agents SET status = ?, last_heartbeat_at = ?, updated_at = ? WHERE id = ?",
                (status, now, now, agent_id),
            )
            if res.rowcount == 0:
                raise HubError("Agent not found.", status_code=404, code="not_found")
            row = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
            return _row_to_agent(row)

    def _reap_stale_agents(self) -> None:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(seconds=self.config.heartbeat_timeout_seconds)
        ).replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            conn.execute(
                """
                UPDATE agents SET status = 'offline', updated_at = ?
                WHERE status IN ('online', 'busy')
                  AND last_heartbeat_at IS NOT NULL
                  AND last_heartbeat_at < ?
                """,
                (utc_now_iso(), cutoff),
            )

    # ------------------------------------------------------------------
    # Usage Policies & Trustworthy Telemetry (12% daily cap + fail-closed)
    # ------------------------------------------------------------------
    def configure_usage_policy(
        self,
        actor: Actor,
        *,
        agent_id: str,
        provider: str,
        metering_mode: str = "metered",
        weekly_quota_limit: float | None = None,
        daily_allocation_pct: float = 12.0,
        unit: str = "tokens",
        telemetry_source: str = "unknown",
        telemetry_stale_after_seconds: int = 3600,
        baseline_weekly_used: float = 0.0,
        baseline_daily_used: float = 0.0,
        mark_verified_now: bool = False,
        partial_daily_cap_pct: float = 6.0,
        unmeasured_run_charge_pct: float = 2.0,
        fallback_daily_task_cap: int = 2,
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can configure usage policies.", status_code=403, code="forbidden")
        if metering_mode not in ("metered", "local_unmetered", "fallback_task_cap"):
            raise HubError("metering_mode must be 'metered', 'local_unmetered' or 'fallback_task_cap'.")
        if daily_allocation_pct <= 0 or daily_allocation_pct > 100:
            raise HubError("daily_allocation_pct must be between 0 and 100.")
        # C4 conservative-limit parameters
        if partial_daily_cap_pct <= 0 or partial_daily_cap_pct > 100:
            raise HubError("partial_daily_cap_pct must be between 0 and 100.")
        if unmeasured_run_charge_pct <= 0 or unmeasured_run_charge_pct > 100:
            raise HubError("unmeasured_run_charge_pct must be between 0 and 100.")
        if fallback_daily_task_cap < 1 or fallback_daily_task_cap > 50:
            raise HubError("fallback_daily_task_cap must be between 1 and 50.")
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            existing = conn.execute(
                "SELECT telemetry_source, last_verified_at FROM usage_policies WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            # Never carry over an old verification timestamp when telemetry_source changes!
            if mark_verified_now:
                verified_at: str | None = now
            elif existing and str(existing["telemetry_source"]) == telemetry_source:
                verified_at = existing["last_verified_at"]
            else:
                verified_at = None

            conn.execute(
                """
                INSERT INTO usage_policies (
                    agent_id, provider, metering_mode, weekly_quota_limit, daily_allocation_pct,
                    unit, telemetry_source, telemetry_stale_after_seconds, last_verified_at,
                    baseline_weekly_used, baseline_daily_used, updated_at,
                    partial_daily_cap_pct, unmeasured_run_charge_pct, fallback_daily_task_cap
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    provider = excluded.provider,
                    metering_mode = excluded.metering_mode,
                    weekly_quota_limit = excluded.weekly_quota_limit,
                    daily_allocation_pct = excluded.daily_allocation_pct,
                    unit = excluded.unit,
                    telemetry_source = excluded.telemetry_source,
                    telemetry_stale_after_seconds = excluded.telemetry_stale_after_seconds,
                    last_verified_at = excluded.last_verified_at,
                    baseline_weekly_used = excluded.baseline_weekly_used,
                    baseline_daily_used = excluded.baseline_daily_used,
                    updated_at = excluded.updated_at,
                    partial_daily_cap_pct = excluded.partial_daily_cap_pct,
                    unmeasured_run_charge_pct = excluded.unmeasured_run_charge_pct,
                    fallback_daily_task_cap = excluded.fallback_daily_task_cap
                """,
                (
                    agent_id,
                    provider,
                    metering_mode,
                    weekly_quota_limit,
                    daily_allocation_pct,
                    unit,
                    telemetry_source,
                    telemetry_stale_after_seconds,
                    verified_at,
                    baseline_weekly_used,
                    baseline_daily_used,
                    now,
                    float(partial_daily_cap_pct),
                    float(unmeasured_run_charge_pct),
                    int(fallback_daily_task_cap),
                ),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="usage.policy_updated",
                entity_type="agent",
                entity_id=agent_id,
                details={
                    "provider": provider,
                    "metering_mode": metering_mode,
                    "weekly_quota_limit": weekly_quota_limit,
                    "daily_allocation_pct": daily_allocation_pct,
                    "telemetry_source": telemetry_source,
                    "verified_now": mark_verified_now,
                    "partial_daily_cap_pct": partial_daily_cap_pct,
                    "unmeasured_run_charge_pct": unmeasured_run_charge_pct,
                    "fallback_daily_task_cap": fallback_daily_task_cap,
                },
            )
            return UsageGuard.evaluate(conn, agent_id).to_dict()

    def record_usage_event(
        self,
        actor: Actor,
        *,
        agent_id: str,
        units_used: float,
        unit: str = "tokens",
        assignment_id: str | None = None,
        source: str = "worker",
    ) -> dict[str, Any]:
        _require_execution_role(actor)
        if not actor.is_owner and actor.actor_id != agent_id:
            raise HubError("Cannot record usage for another agent.", status_code=403, code="forbidden")
        if units_used < 0:
            raise HubError("units_used must be non-negative.")
        evt_id = f"use_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            conn.execute(
                "INSERT INTO usage_events (id, agent_id, assignment_id, units_used, unit, source, recorded_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (evt_id, agent_id, assignment_id, units_used, unit, source, now),
            )
            # CRITICAL: Only the owner (or owner-run local collector) may certify last_verified_at.
            # Agents can NEVER self-certify their own telemetry!
            if actor.is_owner:
                conn.execute(
                    "UPDATE usage_policies SET last_verified_at = ?, updated_at = ? WHERE agent_id = ?",
                    (now, now, agent_id),
                )
            decision = UsageGuard.evaluate(conn, agent_id)
            usage_dict = decision.to_dict()
        if not decision.allowed or decision.threshold_reached:
            self._publish_usage_threshold_events(
                agent_id=agent_id,
                usage_dict=usage_dict,
                assignment_id=assignment_id,
            )
        return {"event_id": evt_id, "usage_status": usage_dict}

    def _publish_usage_threshold_events(
        self,
        *,
        agent_id: str,
        usage_dict: dict[str, Any],
        assignment_id: str | None = None,
    ) -> None:
        reason = str(usage_dict.get("reason") or "")
        is_threshold = bool(usage_dict.get("threshold_reached")) or reason in (
            "informational_threshold_reached",
            "daily_allocation_exceeded",
            "weekly_quota_exceeded",
            "budget_reservation_insufficient",
            "fallback_task_cap_reached",
            "usage_limit_reached",
            "usage_decision_required",
        )
        if not is_threshold:
            return
        try:
            day_key = utc_now_iso()[:10]
            with self.db.write_tx() as conn:
                ag = conn.execute("SELECT name FROM agents WHERE id = ?", (agent_id,)).fetchone()
                agent_name = str(ag["name"]) if ag else agent_id
                detail = str(usage_dict.get("detail") or f"Verified daily usage reached 12% of weekly allowance for {agent_name}.")
                # Informational notification ONLY — agents continue working unless owner clicks Stop.
                emit_outbox_event(
                    conn,
                    dedup_key=f"usage_info_12pct:{agent_id}:{day_key}",
                    entity_type="agent",
                    entity_id=agent_id,
                    event_type="usage.threshold_reached",
                    title=f"Usage notice (12%): {agent_name}",
                    body_markdown=f"{detail} Choose **Stop** to pause or **Resume** to acknowledge.",
                    severity="info",
                    channels=["hub_inbox"],
                )
                if assignment_id:
                    projs = conn.execute(
                        """
                        SELECT p.id, p.slug FROM projects p
                        JOIN assignments a ON a.project_id = p.id
                        WHERE a.id = ?
                        """,
                        (assignment_id,),
                    ).fetchall()
                else:
                    projs = conn.execute(
                        """
                        SELECT p.id, p.slug FROM projects p
                        JOIN project_agents pa ON pa.project_id = p.id
                        WHERE pa.agent_id = ?
                        """,
                        (agent_id,),
                    ).fetchall()
            if self.mcp_events_manager is None:
                return
            total_enq = 0
            for p in projs:
                pid = str(p["id"])
                pslug = str(p["slug"])
                total_enq += self.mcp_events_manager.enqueue_usage_event(
                    agent_id=agent_id,
                    agent_name=agent_name,
                    title=f"Usage notice (12%) for {agent_name} ({pslug})",
                    summary=detail,
                    project_id=pid,
                    project_slug=pslug,
                    outbox_event_id=f"usage_threshold:{agent_id}:{pid}:{day_key}",
                )
            if total_enq > 0:
                import threading as _threading

                _threading.Thread(target=self.mcp_events_manager.flush_deliveries, daemon=True).start()
        except Exception:  # noqa: BLE001
            pass

    def get_usage_status(self, agent_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            return UsageGuard.evaluate(conn, agent_id).to_dict()

    # ------------------------------------------------------------------
    # Prompts
    # ------------------------------------------------------------------
    def create_prompt(
        self,
        actor: Actor,
        *,
        project_id: str,
        title: str,
        body_markdown: str,
        tags: list[str] | None = None,
    ) -> dict[str, Any]:
        SecretGuard.assert_clean_value([title, body_markdown, tags])
        with self.db.write_tx() as conn:
            self._assert_project_access(conn, actor, project_id, require_create=False)
            prompt_id = f"prm_{uuid.uuid4().hex[:12]}"
            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO prompts (
                    id, project_id, title, body_markdown, version, tags_json,
                    created_by_type, created_by_id, created_at
                ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)
                """,
                (
                    prompt_id,
                    project_id,
                    title.strip(),
                    body_markdown,
                    json.dumps(tags or []),
                    actor.actor_type,
                    actor.actor_id,
                    now,
                ),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="prompt.created",
                entity_type="prompt",
                entity_id=prompt_id,
                details={"project_id": project_id, "title": title.strip()},
            )
            row = conn.execute("SELECT * FROM prompts WHERE id = ?", (prompt_id,)).fetchone()
            out = dict(row)
            out["tags"] = _parse_json(out.pop("tags_json", "[]"), [])
            return out

    def list_prompts(self, actor: Actor, project_id: str | None = None) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            if project_id:
                self._assert_project_access(conn, actor, project_id, require_create=False)
                rows = conn.execute(
                    "SELECT * FROM prompts WHERE project_id = ? ORDER BY created_at DESC",
                    (project_id,),
                ).fetchall()
            elif actor.is_owner:
                rows = conn.execute("SELECT * FROM prompts ORDER BY created_at DESC").fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT p.* FROM prompts p
                    JOIN project_agents pa ON pa.project_id = p.project_id
                    WHERE pa.agent_id = ?
                    ORDER BY p.created_at DESC
                    """,
                    (actor.actor_id,),
                ).fetchall()
            res = []
            for r in rows:
                d = dict(r)
                d["tags"] = _parse_json(d.pop("tags_json", "[]"), [])
                res.append(d)
            return res

    # ------------------------------------------------------------------
    # Assignments (creation, dependencies, dedup, atomic claim, lease renewal, retries, cancel, approvals)
    # ------------------------------------------------------------------
    def _assert_project_access(
        self, conn: sqlite3.Connection, actor: Actor, project_id: str, *, require_create: bool
    ) -> sqlite3.Row:
        proj = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
        if not proj:
            raise HubError("Project not found.", status_code=404, code="not_found")
        if actor.is_owner or actor.actor_type == "system":
            return proj
        pa = conn.execute(
            "SELECT can_create_assignments FROM project_agents WHERE project_id = ? AND agent_id = ?",
            (project_id, actor.actor_id),
        ).fetchone()
        if not pa:
            raise HubError("Agent is not authorized for this project.", status_code=403, code="forbidden")
        if require_create:
            if not actor.can_action("create_assignment"):
                raise HubError("Agent role does not permit creating assignments.", status_code=403, code="forbidden")
            agent = conn.execute(
                "SELECT can_create_assignments, disabled, revoked_at FROM agents WHERE id = ?",
                (actor.actor_id,),
            ).fetchone()
            if (
                not agent
                or int(agent["disabled"])
                or agent["revoked_at"] is not None
                or not int(agent["can_create_assignments"])
                or not int(pa["can_create_assignments"])
            ):
                raise HubError("Agent is not authorized to create assignments.", status_code=403, code="forbidden")
        return proj

    def _block_dependent_assignments(
        self, conn: sqlite3.Connection, failed_assignment_id: str, reason: str
    ) -> list[str]:
        """Mark queued assignments depending on a failed/cancelled assignment as blocked and notify owner."""
        dependents = conn.execute(
            """
            SELECT a.id, a.project_id, a.title
            FROM assignments a
            JOIN assignment_dependencies d ON d.assignment_id = a.id
            WHERE d.depends_on_assignment_id = ? AND a.status IN ('queued', 'pending_approval')
            """,
            (failed_assignment_id,),
        ).fetchall()
        blocked_ids: list[str] = []
        now = utc_now_iso()
        for dep in dependents:
            dep_id = str(dep["id"])
            conn.execute(
                "UPDATE assignments SET status = 'blocked', cancellation_reason = ?, updated_at = ? WHERE id = ?",
                (f"dependency_{reason}:{failed_assignment_id}", now, dep_id),
            )
            record_audit(
                conn,
                actor_type="system",
                actor_id="dependency_guard",
                action="assignment.blocked_by_dependency",
                entity_type="assignment",
                entity_id=dep_id,
                details={"failed_dependency_id": failed_assignment_id, "reason": reason},
            )
            self._insert_notification(
                conn,
                project_id=str(dep["project_id"]),
                assignment_id=dep_id,
                report_id=None,
                title=f"Assignment blocked by failed dependency: {dep['title']}",
                body_markdown=(
                    f"Assignment `{dep_id}` was moved to `blocked` because dependency "
                    f"`{failed_assignment_id}` ended with `{reason}`."
                ),
                severity="warning",
                recipient_type="owner",
                recipient_agent_id=None,
                source_actor_type="system",
                source_actor_id="dependency_guard",
            )
            blocked_ids.append(dep_id)
        return blocked_ids

    def create_assignment(
        self,
        actor: Actor,
        *,
        project_id: str,
        target_agent_id: str,
        title: str,
        prompt_markdown: str,
        prompt_id: str | None = None,
        priority: int = 50,
        depends_on: list[str] | None = None,
        idempotency_key: str | None = None,
        parent_assignment_id: str | None = None,
        is_review_task: bool = False,
        risk_flags: list[str] | None = None,
        requires_owner_approval: bool = False,
        max_retries: int = 2,
        notify_on_complete: dict[str, Any] | None = None,
        source_bridge: str = "",
        source_event_ref: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        SecretGuard.assert_clean_value(
            [title, prompt_markdown, risk_flags, notify_on_complete, source_event_ref, metadata]
        )
        if not title.strip() or not prompt_markdown.strip():
            raise HubError("Assignment title and prompt_markdown are required.")

        # Strip security-sensitive execution overrides from untrusted metadata
        sanitized_meta = dict(metadata or {})
        sanitized_meta.pop("repo_path", None)
        if "timeout_seconds" in sanitized_meta:
            try:
                t_val = int(sanitized_meta["timeout_seconds"])
            except (TypeError, ValueError):
                t_val = 300
            sanitized_meta["timeout_seconds"] = max(10, min(t_val, self.config.max_agent_timeout_seconds))

        fingerprint = hashlib.sha256(
            f"{project_id}|{target_agent_id}|{title.strip()}|{prompt_markdown.strip()}".encode("utf-8")
        ).hexdigest()

        with self.db.write_tx() as conn:
            proj = self._assert_project_access(conn, actor, project_id, require_create=True)
            target_agent = conn.execute(
                "SELECT id, name, disabled FROM agents WHERE id = ?", (target_agent_id,)
            ).fetchone()
            if not target_agent:
                raise HubError("Target agent not found.", status_code=404, code="not_found")
            if int(target_agent["disabled"]):
                raise HubError("Target agent is disabled.", status_code=409, code="agent_disabled")
            target_member = conn.execute(
                "SELECT 1 FROM project_agents WHERE project_id = ? AND agent_id = ?",
                (project_id, target_agent_id),
            ).fetchone()
            if not target_member:
                raise HubError("Target agent is not authorized on this project.", status_code=403, code="forbidden")

            # Multi-conversation routing: a planner identity (one per ChatGPT conversation/project) that
            # does not name a recipient gets the completed report routed back to itself, not to others.
            if actor.actor_type == "agent" and actor.is_planner and not (notify_on_complete or {}).get("recipient_type"):
                notify_on_complete = {
                    **(notify_on_complete or {}),
                    "recipient_type": "agent",
                    "recipient_agent_id": actor.actor_id,
                }
            sanitized_notify = self._sanitize_notify_config(conn, project_id, notify_on_complete)

            # Duplicate prevention 1: idempotency_key
            if idempotency_key:
                existing = conn.execute(
                    "SELECT * FROM assignments WHERE project_id = ? AND idempotency_key = ?",
                    (project_id, idempotency_key),
                ).fetchone()
                if existing:
                    out = _row_to_assignment(conn, existing)
                    out["deduplicated"] = True
                    return out

            # Duplicate prevention 2: recent identical fingerprint on active assignment
            window_cutoff = (
                datetime.now(timezone.utc) - timedelta(seconds=self.config.dedup_window_seconds)
            ).replace(microsecond=0).isoformat()
            dup = conn.execute(
                """
                SELECT * FROM assignments
                WHERE project_id = ? AND content_fingerprint = ?
                  AND status IN ('pending_approval', 'queued', 'claimed', 'running')
                  AND created_at >= ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (project_id, fingerprint, window_cutoff),
            ).fetchone()
            if dup:
                out = _row_to_assignment(conn, dup)
                out["deduplicated"] = True
                return out

            # Validate dependencies
            dep_ids = list(dict.fromkeys(depends_on or []))
            for dep_id in dep_ids:
                dep_row = conn.execute(
                    "SELECT id, project_id, status FROM assignments WHERE id = ?", (dep_id,)
                ).fetchone()
                if not dep_row or str(dep_row["project_id"]) != project_id:
                    raise HubError(f"Dependency '{dep_id}' not found in project.", status_code=400)

            assignment_id = f"asg_{uuid.uuid4().hex[:12]}"

            # Evaluate ApprovalGate
            needs_approval, detected_flags = ApprovalGate.evaluate(
                title=title,
                prompt_markdown=prompt_markdown,
                explicit_risk_flags=risk_flags,
                explicit_requires_approval=requires_owner_approval,
            )

            # Evaluate LoopSafeguard (covers both parent chains and omitted-parent ping-pong)
            loop_dec = LoopSafeguard.evaluate(
                conn,
                config=self.config,
                project_id=project_id,
                new_assignment_id=assignment_id,
                parent_assignment_id=parent_assignment_id,
                created_by_type=actor.actor_type,
                created_by_id=actor.actor_id,
                target_agent_id=target_agent_id,
                is_review_task=is_review_task,
            )
            if loop_dec.triggered and not actor.is_owner:
                needs_approval = True
                if "loop_safeguard" not in detected_flags:
                    detected_flags.append("loop_safeguard")

            status = "pending_approval" if needs_approval else "queued"
            approval_status = "pending" if needs_approval else "not_required"
            now = utc_now_iso()

            conn.execute(
                """
                INSERT INTO assignments (
                    id, project_id, title, prompt_id, prompt_markdown,
                    created_by_type, created_by_id, target_agent_id,
                    status, priority, idempotency_key, content_fingerprint,
                    parent_assignment_id, chain_root_id, chain_depth, review_round, is_review_task,
                    risk_flags_json, requires_owner_approval, approval_status,
                    max_retries, retry_count, source_bridge, source_event_ref,
                    notify_on_complete_json, metadata_json, created_at, updated_at
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    assignment_id,
                    project_id,
                    title.strip(),
                    prompt_id,
                    prompt_markdown,
                    actor.actor_type,
                    actor.actor_id,
                    target_agent_id,
                    status,
                    int(priority),
                    idempotency_key,
                    fingerprint,
                    parent_assignment_id,
                    loop_dec.chain_root_id,
                    loop_dec.chain_depth,
                    loop_dec.review_round,
                    1 if is_review_task else 0,
                    json.dumps(detected_flags),
                    1 if needs_approval else 0,
                    approval_status,
                    max(0, int(max_retries)),
                    source_bridge,
                    source_event_ref,
                    json.dumps(sanitized_notify),
                    json.dumps(sanitized_meta),
                    now,
                    now,
                ),
            )
            for dep_id in dep_ids:
                conn.execute(
                    "INSERT INTO assignment_dependencies (assignment_id, depends_on_assignment_id) VALUES (?, ?)",
                    (assignment_id, dep_id),
                )

            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="assignment.created",
                entity_type="assignment",
                entity_id=assignment_id,
                details={
                    "project_id": project_id,
                    "target_agent_id": target_agent_id,
                    "status": status,
                    "risk_flags": detected_flags,
                    "chain_depth": loop_dec.chain_depth,
                    "review_round": loop_dec.review_round,
                    "loop_triggered": loop_dec.triggered,
                },
            )

            if loop_dec.triggered and not actor.is_owner:
                record_audit(
                    conn,
                    actor_type="system",
                    actor_id="loop_safeguard",
                    action="safeguard.loop_triggered",
                    entity_type="assignment",
                    entity_id=assignment_id,
                    details={"reason": loop_dec.reason, "detail": loop_dec.detail},
                )
                self._insert_notification(
                    conn,
                    project_id=project_id,
                    assignment_id=assignment_id,
                    report_id=None,
                    title=f"Loop safeguard triggered: {title.strip()}",
                    body_markdown=loop_dec.detail,
                    severity="warning",
                    recipient_type="owner",
                    recipient_agent_id=None,
                    source_actor_type="system",
                    source_actor_id="loop_safeguard",
                )
            elif needs_approval:
                self._insert_notification(
                    conn,
                    project_id=project_id,
                    assignment_id=assignment_id,
                    report_id=None,
                    title=f"Owner approval required: {title.strip()}",
                    body_markdown=(
                        f"Assignment `{assignment_id}` flagged with `{', '.join(detected_flags)}` "
                        "and is waiting for owner approval before any worker can claim it."
                    ),
                    severity="warning",
                    recipient_type="owner",
                    recipient_agent_id=None,
                    source_actor_type=actor.actor_type,
                    source_actor_id=actor.actor_id,
                )

            row = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            out = _row_to_assignment(conn, row)
            out["deduplicated"] = False
            out["loop_safeguard"] = {
                "triggered": loop_dec.triggered,
                "reason": loop_dec.reason,
                "detail": loop_dec.detail,
            }
            return out

    def _sanitize_notify_config(
        self,
        conn: sqlite3.Connection,
        project_id: str,
        notify_cfg: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Keep only an in-Hub recipient (owner, one project agent, or the whole project team)."""
        if not notify_cfg:
            return {}
        rec_type = str(notify_cfg.get("recipient_type", "owner"))
        if rec_type not in ("owner", "agent", "project_all"):
            rec_type = "owner"
        rec_agent_id = notify_cfg.get("recipient_agent_id")
        if rec_type == "agent" and rec_agent_id:
            member = conn.execute(
                "SELECT 1 FROM project_agents WHERE project_id = ? AND agent_id = ?",
                (project_id, str(rec_agent_id)),
            ).fetchone()
            if not member:
                raise HubError(
                    "Notification recipient agent is not authorized on this project.",
                    status_code=403,
                    code="forbidden",
                )
        return {
            "recipient_type": rec_type,
            "recipient_agent_id": rec_agent_id if rec_type == "agent" else None,
        }

    def list_assignments(
        self, actor: Actor, *, project_id: str | None = None, status: str | None = None
    ) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            if project_id:
                self._assert_project_access(conn, actor, project_id, require_create=False)
                if status:
                    rows = conn.execute(
                        "SELECT * FROM assignments WHERE project_id = ? AND status = ? ORDER BY created_at DESC",
                        (project_id, status),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM assignments WHERE project_id = ? ORDER BY created_at DESC",
                        (project_id,),
                    ).fetchall()
            elif actor.is_owner:
                if status:
                    rows = conn.execute(
                        "SELECT * FROM assignments WHERE status = ? ORDER BY created_at DESC",
                        (status,),
                    ).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM assignments ORDER BY created_at DESC").fetchall()
            else:
                if status:
                    rows = conn.execute(
                        "SELECT * FROM assignments WHERE project_id IN "
                        "(SELECT project_id FROM project_agents WHERE agent_id = ?) "
                        "AND status = ? ORDER BY created_at DESC",
                        (actor.actor_id, status),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM assignments WHERE project_id IN "
                        "(SELECT project_id FROM project_agents WHERE agent_id = ?) "
                        "ORDER BY created_at DESC",
                        (actor.actor_id,),
                    ).fetchall()
            return [_row_to_assignment(conn, r) for r in rows]

    def get_assignment(self, actor: Actor, assignment_id: str) -> dict[str, Any]:
        with self.db.read() as conn:
            row = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not row:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            self._assert_project_access(conn, actor, str(row["project_id"]), require_create=False)
            return _row_to_assignment(conn, row)

    def approve_assignment(
        self, actor: Actor, assignment_id: str, *, approved: bool, note: str = ""
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can approve or reject gated assignments.", status_code=403, code="forbidden")
        SecretGuard.assert_clean_value(note)
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            row = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not row:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            if row["status"] != "pending_approval":
                raise HubError("Assignment is not awaiting owner approval.", status_code=409, code="conflict")
            new_status = "queued" if approved else "rejected"
            app_status = "approved" if approved else "rejected"
            conn.execute(
                """
                UPDATE assignments
                SET status = ?, approval_status = ?, approved_by = ?, approved_at = ?,
                    approval_note = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_status, app_status, actor.actor_id, now, note.strip(), now, assignment_id),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="assignment.approved" if approved else "assignment.rejected",
                entity_type="assignment",
                entity_id=assignment_id,
                details={"note": note.strip()},
            )
            if not approved:
                self._block_dependent_assignments(conn, assignment_id, "rejected")
            updated = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            return _row_to_assignment(conn, updated)

    def cancel_assignment(self, actor: Actor, assignment_id: str, reason: str = "") -> dict[str, Any]:
        SecretGuard.assert_clean_value(reason)
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            row = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not row:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            self._assert_project_access(conn, actor, str(row["project_id"]), require_create=False)
            if not actor.is_owner and str(row["created_by_id"]) != actor.actor_id:
                raise HubError("Only the owner or assignment creator can cancel it.", status_code=403, code="forbidden")
            if row["status"] in ("completed", "cancelled", "rejected"):
                raise HubError(f"Cannot cancel assignment in status '{row['status']}'.", status_code=409, code="conflict")
            conn.execute(
                """
                UPDATE assignments
                SET status = 'cancelled', cancelled_at = ?, cancellation_reason = ?, updated_at = ?
                WHERE id = ?
                """,
                (now, reason.strip(), now, assignment_id),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="assignment.cancelled",
                entity_type="assignment",
                entity_id=assignment_id,
                details={"reason": reason.strip()},
            )
            self._block_dependent_assignments(conn, assignment_id, "cancelled")
            updated = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            return _row_to_assignment(conn, updated)

    def reap_expired_leases(self, conn: sqlite3.Connection, now_iso: str) -> int:
        """Reclaim expired leases across ALL agents, auditing & notifying on exhaustion."""
        expired = conn.execute(
            """
            SELECT id, project_id, title, retry_count, max_retries
            FROM assignments
            WHERE status IN ('claimed', 'running')
              AND claim_lease_expires_at IS NOT NULL AND claim_lease_expires_at < ?
            """,
            (now_iso,),
        ).fetchall()
        count = 0
        for exp_row in expired:
            count += 1
            asg_id = str(exp_row["id"])
            if int(exp_row["retry_count"]) < int(exp_row["max_retries"]):
                conn.execute(
                    """
                    UPDATE assignments
                    SET status = 'queued', retry_count = retry_count + 1,
                        claimed_by_worker_id = NULL, claim_lease_expires_at = NULL, updated_at = ?
                    WHERE id = ?
                    """,
                    (now_iso, asg_id),
                )
                record_audit(
                    conn,
                    actor_type="system",
                    actor_id="lease_reaper",
                    action="assignment.lease_requeued",
                    entity_type="assignment",
                    entity_id=asg_id,
                    details={"retry_count": int(exp_row["retry_count"]) + 1},
                )
            else:
                conn.execute(
                    "UPDATE assignments SET status = 'failed', updated_at = ? WHERE id = ?",
                    (now_iso, asg_id),
                )
                record_audit(
                    conn,
                    actor_type="system",
                    actor_id="lease_reaper",
                    action="assignment.lease_exhausted_failed",
                    entity_type="assignment",
                    entity_id=asg_id,
                    details={"max_retries": int(exp_row["max_retries"])},
                )
                self._insert_notification(
                    conn,
                    project_id=str(exp_row["project_id"]),
                    assignment_id=asg_id,
                    report_id=None,
                    title=f"Assignment failed after lease expiry: {exp_row['title']}",
                    body_markdown=f"Assignment `{asg_id}` exhausted max retries ({exp_row['max_retries']}) after worker lease expiry.",
                    severity="error",
                    recipient_type="owner",
                    recipient_agent_id=None,
                    source_actor_type="system",
                    source_actor_id="lease_reaper",
                )
                self._block_dependent_assignments(conn, asg_id, "failed")
        return count

    def claim_next_assignment(
        self, actor: Actor, *, agent_id: str, worker_id: str
    ) -> dict[str, Any]:
        res = self._claim_next_assignment_tx(actor, agent_id=agent_id, worker_id=worker_id)
        if not res.get("claimed") and isinstance(res.get("usage_status"), dict):
            self._publish_usage_threshold_events(agent_id=agent_id, usage_dict=res["usage_status"])
        return res

    def _claim_next_assignment_tx(
        self, actor: Actor, *, agent_id: str, worker_id: str
    ) -> dict[str, Any]:
        _require_execution_role(actor)
        if not actor.is_owner and actor.actor_id != agent_id:
            raise HubError("Cannot claim tasks for another agent.", status_code=403, code="forbidden")
        if not worker_id.strip():
            raise HubError("worker_id is required.")
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.replace(microsecond=0).isoformat()
        lease_until = (now_dt + timedelta(seconds=self.config.claim_lease_seconds)).replace(microsecond=0).isoformat()

        # Fast-path read-only check: avoid durable GCS sync on idle polls or global pauses!
        with self.db.read() as rconn:
            if is_emergency_stopped(rconn, self.config):
                return {"claimed": False, "reason": "emergency_stop", "assignment": None}
            g_pause = get_control_flag(rconn, "global:paused")
            if g_pause and g_pause.get("active"):
                with self.db.write_tx(durable=False) as wconn:
                    wconn.execute(
                        "UPDATE agents SET status = 'online', last_heartbeat_at = ?, updated_at = ? WHERE id = ? AND disabled = 0 AND revoked_at IS NULL",
                        (now_iso, now_iso, agent_id),
                    )
                return {"claimed": False, "reason": "global_paused", "assignment": None}
            g_drain = get_control_flag(rconn, "global:drain")
            if g_drain and g_drain.get("active"):
                return {"claimed": False, "reason": "global_draining", "assignment": None}
            has_work = rconn.execute(
                """
                SELECT 1 FROM assignments a
                WHERE a.target_agent_id = ?
                  AND (
                      (a.status = 'queued'
                       AND COALESCE(a.blocker_code, '') != 'manual_handover'
                       AND (a.next_eligible_at IS NULL OR a.next_eligible_at <= ?)
                       AND (a.not_before IS NULL OR a.not_before <= ?)
                       AND NOT EXISTS (
                           SELECT 1 FROM assignment_dependencies d
                           JOIN assignments dep ON dep.id = d.depends_on_assignment_id
                           WHERE d.assignment_id = a.id AND dep.status != 'completed'
                       ))
                      OR a.status = 'waiting_for_usage'
                  )
                LIMIT 1
                """,
                (agent_id, now_iso, now_iso),
            ).fetchone()
            has_expired = rconn.execute(
                "SELECT 1 FROM assignments WHERE status IN ('claimed', 'running') AND claim_lease_expires_at IS NOT NULL AND claim_lease_expires_at <= ? LIMIT 1",
                (now_iso,),
            ).fetchone()
            if not has_work and not has_expired:
                with self.db.write_tx(durable=False) as wconn:
                    wconn.execute(
                        "UPDATE agents SET status = 'online', last_heartbeat_at = ?, updated_at = ? WHERE id = ? AND disabled = 0 AND revoked_at IS NULL",
                        (now_iso, now_iso, agent_id),
                    )
                return {"claimed": False, "reason": "no_eligible_assignment", "assignment": None}

        with self.db.write_tx() as conn:
            # 0. Global emergency stop / pause / drain checks
            if is_emergency_stopped(conn, self.config):
                return {"claimed": False, "reason": "emergency_stop", "assignment": None}
            g_pause = get_control_flag(conn, "global:paused")
            if g_pause and g_pause.get("active"):
                return {"claimed": False, "reason": "global_paused", "assignment": None}
            g_drain = get_control_flag(conn, "global:drain")
            if g_drain and g_drain.get("active"):
                return {"claimed": False, "reason": "global_draining", "assignment": None}

            # 1. Reclaim expired leases across all agents
            self.reap_expired_leases(conn, now_iso)

            # 2. Check agent availability, enabled status, and circuit breaker
            agent = conn.execute(
                "SELECT id, name, status, disabled, revoked_at, circuit_open_until, last_claim_block_reason FROM agents WHERE id = ?",
                (agent_id,),
            ).fetchone()
            if not agent:
                raise HubError("Agent not found.", status_code=404, code="not_found")
            if int(agent["disabled"]) or agent["revoked_at"] is not None:
                return {"claimed": False, "reason": "agent_disabled_or_revoked", "assignment": None}
            if agent["status"] in ("paused", "rate_limited"):
                return {"claimed": False, "reason": f"agent_{agent['status']}", "assignment": None}
            if agent["circuit_open_until"] and str(agent["circuit_open_until"]) > now_iso:
                return {"claimed": False, "reason": "circuit_breaker_open", "assignment": None}

            # Refresh heartbeat on poll
            conn.execute(
                "UPDATE agents SET status = 'online', last_heartbeat_at = ?, updated_at = ? WHERE id = ?",
                (now_iso, now_iso, agent_id),
            )

            # 3. Enforce UsageGuard + transition-only audit (eliminates repetitive poll audit spam)
            usage = UsageGuard.evaluate(conn, agent_id, now_dt=now_dt)
            if not usage.allowed:
                if str(agent["last_claim_block_reason"] or "") != usage.reason:
                    conn.execute(
                        "UPDATE agents SET last_claim_block_reason = ?, updated_at = ? WHERE id = ?",
                        (usage.reason, now_iso, agent_id),
                    )
                    record_audit(
                        conn,
                        actor_type="system",
                        actor_id="usage_guard",
                        action="usage.claim_blocked",
                        entity_type="agent",
                        entity_id=agent_id,
                        details=usage.to_dict(),
                    )
                usage_blocked_dict = usage.to_dict()
                return {
                    "claimed": False,
                    "reason": usage.reason,
                    "usage_status": usage_blocked_dict,
                    "assignment": None,
                }
            if agent["last_claim_block_reason"]:
                conn.execute(
                    "UPDATE agents SET last_claim_block_reason = '', updated_at = ? WHERE id = ?",
                    (now_iso, agent_id),
                )

            # 3b. Usage is allowed again: release this agent's tasks parked in 'waiting_for_usage' through the
            #     same claimability evaluator the supervisor uses (usage, reservation, schedule, approval and
            #     dependency gates still apply). Release no longer depends on the supervisor process being alive.
            for parked in conn.execute(
                "SELECT * FROM assignments WHERE target_agent_id = ? AND status = 'waiting_for_usage'",
                (agent_id,),
            ).fetchall():
                verdict = evaluate_claimability(
                    conn, config=self.config, assignment_row=parked, now_dt=now_dt, check_reservation=True
                )
                if verdict.eligible:
                    apply_blocker_state(
                        conn,
                        assignment_id=str(parked["id"]),
                        new_status="queued",
                        blocker_code="",
                        blocker_detail="",
                        eta_at=None,
                        actor_id="claim_path",
                        notify_owner=False,
                    )

            # 4. Find highest-priority eligible queued assignment whose dependencies & schedule are satisfied
            candidates = conn.execute(
                """
                SELECT a.*, p.repo_path AS project_repo_path, p.name AS project_name,
                       p.settings_json AS project_settings_json
                FROM assignments a
                JOIN projects p ON p.id = a.project_id
                WHERE a.target_agent_id = ?
                  AND a.status = 'queued'
                  AND p.status = 'active'
                  AND (a.approval_status = 'approved'
                       OR (a.approval_status = 'not_required' AND a.requires_owner_approval = 0))
                  AND COALESCE(a.blocker_code, '') != 'manual_handover'
                  AND (a.next_eligible_at IS NULL OR a.next_eligible_at <= ?)
                  AND (a.not_before IS NULL OR a.not_before <= ?)
                  AND NOT EXISTS (
                      SELECT 1
                      FROM assignment_dependencies d
                      JOIN assignments dep ON dep.id = d.depends_on_assignment_id
                      WHERE d.assignment_id = a.id AND dep.status != 'completed'
                  )
                ORDER BY a.priority DESC, a.created_at ASC
                LIMIT 10
                """,
                (agent_id, now_iso, now_iso),
            ).fetchall()

            candidate = None
            for cand in candidates:
                in_hours, _eta, _detail = check_working_hours(conn, str(cand["project_id"]), agent_id, now_dt)
                if in_hours:
                    candidate = cand
                    break

            if not candidate:
                return {"claimed": False, "reason": "no_eligible_assignments", "usage_status": usage.to_dict(), "assignment": None}

            # 5. Atomic claim update with fencing epoch + execution row
            new_epoch = int(candidate["lease_epoch"] or 0) + 1
            exec_id = f"exe_{uuid.uuid4().hex[:12]}"
            attempt_no = int(
                conn.execute(
                    "SELECT COALESCE(MAX(attempt_no), 0) FROM executions WHERE assignment_id = ?",
                    (candidate["id"],),
                ).fetchone()[0]
            ) + 1
            res = conn.execute(
                """
                UPDATE assignments
                SET status = 'claimed', claimed_by_worker_id = ?, claim_lease_expires_at = ?,
                    lease_epoch = ?, current_execution_id = ?, current_stage = 'claimed',
                    blocker_code = '', blocker_detail = '', blocker_since = NULL, eta_at = NULL,
                    updated_at = ?
                WHERE id = ? AND status = 'queued'
                """,
                (worker_id, lease_until, new_epoch, exec_id, now_iso, candidate["id"]),
            )
            if res.rowcount != 1:
                return {"claimed": False, "reason": "claim_race_lost", "assignment": None}

            conn.execute(
                """
                INSERT INTO executions (
                    id, assignment_id, attempt_no, lease_epoch, worker_id, stage, status,
                    started_at, last_activity_at, deadline_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 'claimed', 'starting', ?, ?, ?, ?)
                """,
                (exec_id, candidate["id"], attempt_no, new_epoch, worker_id, now_iso, now_iso, lease_until, now_iso),
            )

            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="assignment.claimed",
                entity_type="assignment",
                entity_id=str(candidate["id"]),
                details={"worker_id": worker_id, "lease_until": lease_until, "lease_epoch": new_epoch, "execution_id": exec_id},
            )
            claimed_row = conn.execute("SELECT * FROM assignments WHERE id = ?", (candidate["id"],)).fetchone()
            out_asg = _row_to_assignment(conn, claimed_row)
            out_asg["approved_repo_path"] = str(candidate["project_repo_path"] or "")
            out_asg["project_preamble"] = build_project_preamble(
                {
                    "name": str(candidate["project_name"] or ""),
                    "settings": _normalize_project_settings(_parse_json(candidate["project_settings_json"], {})),
                },
                agent_id=agent_id,
            )
            return {
                "claimed": True,
                "reason": "claimed",
                "lease_epoch": new_epoch,
                "execution_id": exec_id,
                "usage_status": usage.to_dict(),
                "assignment": out_asg,
            }

    def start_assignment(
        self,
        actor: Actor,
        assignment_id: str,
        worker_id: str,
        *,
        lease_epoch: int | None = None,
        pid: int | None = None,
        pgid: int | None = None,
        proc_start_time: str = "",
        adapter: str = "",
    ) -> dict[str, Any]:
        _require_execution_role(actor)
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            row = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not row:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            if is_emergency_stopped(conn, self.config):
                raise HubError("Execution blocked: global emergency stop is active.", status_code=409, code="emergency_stop")
            if str(row["blocker_code"] or "") == "manual_handover":
                raise HubError("Assignment is under manual handover.", status_code=409, code="manual_handover")
            if not actor.is_owner and actor.actor_id != str(row["target_agent_id"]):
                raise HubError("Forbidden.", status_code=403, code="forbidden")
            if row["status"] == "cancelled":
                raise HubError("Assignment was cancelled.", status_code=409, code="cancelled")
            if not approval_allows_execution(row):
                raise HubError("Execution requires owner approval.", status_code=409, code="approval_required")
            if row["status"] != "claimed" or str(row["claimed_by_worker_id"]) != worker_id:
                raise HubError("Assignment is not claimed by this worker.", status_code=409, code="conflict")
            if lease_epoch is not None and int(lease_epoch) != int(row["lease_epoch"] or 0):
                raise HubError("Stale lease epoch.", status_code=409, code="stale_epoch")
            if row["claim_lease_expires_at"] and now_dt >= _parse_iso_dt(str(row["claim_lease_expires_at"])):
                raise HubError("Claim lease has expired.", status_code=409, code="lease_expired")
            conn.execute(
                "UPDATE assignments SET status = 'running', current_stage = 'running', started_at = ?, updated_at = ? WHERE id = ?",
                (now, now, assignment_id),
            )
            if row["current_execution_id"]:
                conn.execute(
                    """
                    UPDATE executions
                    SET status = 'running', stage = 'running', pid = COALESCE(?, pid),
                        pgid = COALESCE(?, pgid), proc_start_time = CASE WHEN ? != '' THEN ? ELSE proc_start_time END,
                        adapter = CASE WHEN ? != '' THEN ? ELSE adapter END, last_activity_at = ?
                    WHERE id = ?
                    """,
                    (pid, pgid, proc_start_time, proc_start_time, adapter, adapter, now, row["current_execution_id"]),
                )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="assignment.started",
                entity_type="assignment",
                entity_id=assignment_id,
                details={"worker_id": worker_id, "lease_epoch": int(row["lease_epoch"] or 0), "pid": pid, "pgid": pgid},
            )
            updated = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            return _row_to_assignment(conn, updated)

    def renew_assignment_lease(
        self, actor: Actor, assignment_id: str, worker_id: str, *, lease_epoch: int | None = None
    ) -> dict[str, Any]:
        _require_execution_role(actor)
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        new_lease = (now_dt + timedelta(seconds=self.config.claim_lease_seconds)).replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            row = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not row:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            if is_emergency_stopped(conn, self.config):
                raise HubError("Lease renewal blocked: global emergency stop is active.", status_code=409, code="emergency_stop")
            if str(row["blocker_code"] or "") == "manual_handover":
                raise HubError("Lease renewal blocked: assignment is under manual handover.", status_code=409, code="manual_handover")
            if not actor.is_owner and actor.actor_id != str(row["target_agent_id"]):
                raise HubError("Forbidden.", status_code=403, code="forbidden")
            if row["status"] not in ("claimed", "running"):
                raise HubError(f"Cannot renew lease in status '{row['status']}'.", status_code=409, code="conflict")
            if str(row["claimed_by_worker_id"]) != worker_id:
                raise HubError("Lease belongs to a different worker.", status_code=409, code="conflict")
            if lease_epoch is not None and int(lease_epoch) != int(row["lease_epoch"] or 0):
                raise HubError("Stale lease epoch.", status_code=409, code="stale_epoch")
            if row["claim_lease_expires_at"] and now_dt >= _parse_iso_dt(str(row["claim_lease_expires_at"])):
                raise HubError("Claim lease already expired.", status_code=409, code="lease_expired")
            conn.execute(
                "UPDATE assignments SET claim_lease_expires_at = ?, updated_at = ? WHERE id = ?",
                (new_lease, now, assignment_id),
            )
            if row["current_execution_id"]:
                conn.execute(
                    "UPDATE executions SET last_activity_at = ?, deadline_at = ? WHERE id = ?",
                    (now, new_lease, row["current_execution_id"]),
                )
            conn.execute(
                "UPDATE agents SET last_heartbeat_at = ?, updated_at = ? WHERE id = ?",
                (now, now, row["target_agent_id"]),
            )
            return {
                "assignment_id": assignment_id,
                "worker_id": worker_id,
                "lease_epoch": int(row["lease_epoch"] or 0),
                "claim_lease_expires_at": new_lease,
            }

    def fail_assignment(
        self,
        actor: Actor,
        assignment_id: str,
        *,
        worker_id: str,
        error_message: str,
        retryable: bool = True,
    ) -> dict[str, Any]:
        _require_execution_role(actor)
        SecretGuard.assert_clean_value(error_message)
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        with self.db.write_tx() as conn:
            row = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not row:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            if not actor.is_owner and actor.actor_id != str(row["target_agent_id"]):
                raise HubError("Forbidden.", status_code=403, code="forbidden")
            if row["status"] not in ("claimed", "running"):
                raise HubError(f"Cannot fail assignment in status '{row['status']}'.", status_code=409, code="conflict")
            if str(row["claimed_by_worker_id"] or "") != worker_id and not actor.is_owner:
                raise HubError("Assignment is not owned by this worker.", status_code=409, code="conflict")
            retry_count = int(row["retry_count"])
            max_retries = int(row["max_retries"])
            if retryable and retry_count < max_retries:
                backoff_secs = min(300, 15 * (2**retry_count))
                next_at = (now_dt + timedelta(seconds=backoff_secs)).replace(microsecond=0).isoformat()
                conn.execute(
                    """
                    UPDATE assignments
                    SET status = 'queued', retry_count = retry_count + 1, next_eligible_at = ?,
                        claimed_by_worker_id = NULL, claim_lease_expires_at = NULL, updated_at = ?
                    WHERE id = ?
                    """,
                    (next_at, now, assignment_id),
                )
                action = "assignment.retry_scheduled"
            else:
                conn.execute(
                    "UPDATE assignments SET status = 'failed', updated_at = ? WHERE id = ?",
                    (now, assignment_id),
                )
                action = "assignment.failed"
                self._insert_notification(
                    conn,
                    project_id=str(row["project_id"]),
                    assignment_id=assignment_id,
                    report_id=None,
                    title=f"Assignment failed: {row['title']}",
                    body_markdown=f"Worker `{worker_id}` reported failure:\n\n{error_message}",
                    severity="error",
                    recipient_type="owner",
                    recipient_agent_id=None,
                    source_actor_type=actor.actor_type,
                    source_actor_id=actor.actor_id,
                )
                self._block_dependent_assignments(conn, assignment_id, "failed")
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action=action,
                entity_type="assignment",
                entity_id=assignment_id,
                details={"worker_id": worker_id, "error": error_message[:500], "retryable": retryable},
            )
            # Settle active reservations and update execution + circuit breaker (3 consecutive failures -> pause)
            conn.execute(
                "UPDATE budget_reservations SET status = 'settled', settled_at = ? WHERE assignment_id = ? AND status = 'active'",
                (now, assignment_id),
            )
            if row["current_execution_id"]:
                conn.execute(
                    "UPDATE executions SET status = 'failed', ended_at = ?, end_reason = ? WHERE id = ?",
                    (now, error_message[:200], row["current_execution_id"]),
                )
            ag_row = conn.execute(
                "SELECT consecutive_failures, name FROM agents WHERE id = ?", (row["target_agent_id"],)
            ).fetchone()
            if ag_row:
                fails = int(ag_row["consecutive_failures"] or 0) + 1
                if fails >= 3:
                    open_until = (now_dt + timedelta(minutes=15)).replace(microsecond=0).isoformat()
                    conn.execute(
                        "UPDATE agents SET consecutive_failures = ?, status = 'paused', circuit_open_until = ?, updated_at = ? WHERE id = ?",
                        (fails, open_until, now, row["target_agent_id"]),
                    )
                    emit_outbox_event(
                        conn,
                        dedup_key=f"circuit:{row['target_agent_id']}:{open_until}",
                        entity_type="agent",
                        entity_id=str(row["target_agent_id"]),
                        event_type="agent.circuit_opened",
                        title=f"Circuit breaker opened for {ag_row['name']}",
                        body_markdown=f"Agent `{ag_row['name']}` hit {fails} consecutive failures and was paused until `{open_until}`.",
                        severity="warning",
                    )
                else:
                    conn.execute(
                        "UPDATE agents SET consecutive_failures = ?, updated_at = ? WHERE id = ?",
                        (fails, now, row["target_agent_id"]),
                    )
            updated = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            return _row_to_assignment(conn, updated)

    # ------------------------------------------------------------------
    # Reports & Report File Uploads (Strict Lifecycle + Fencing + Untrusted Content Handling)
    # ------------------------------------------------------------------
    def submit_report(
        self,
        actor: Actor,
        *,
        assignment_id: str,
        worker_id: str = "",
        lease_epoch: int | None = None,
        status: str = "completed",
        summary: str,
        markdown_body: str,
        git_ref: dict[str, Any] | None = None,
        structured_result: dict[str, Any] | None = None,
        usage_units: float = 0.0,
        usage_unit: str = "tokens",
        notify_override: dict[str, Any] | None = None,
        usage_measured: bool | None = None,
        cli_session_id: str = "",
    ) -> dict[str, Any]:
        if status not in REPORT_STATUSES:
            raise HubError(f"Report status must be one of: {', '.join(REPORT_STATUSES)}.")
        if not actor.can_action("submit_report"):
            raise HubError("Agent role does not permit submitting reports.", status_code=403, code="forbidden")
        SecretGuard.assert_clean_value([summary, markdown_body, git_ref, structured_result, notify_override])
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        report_id = f"rep_{uuid.uuid4().hex[:12]}"

        with self.db.write_tx() as conn:
            asg = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not asg:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            if is_emergency_stopped(conn, self.config) and not actor.is_owner:
                raise HubError("Report rejected: global emergency stop is active.", status_code=409, code="emergency_stop")
            if str(asg["blocker_code"] or "") == "manual_handover" and not actor.is_owner:
                raise HubError("Report rejected: assignment is under manual handover.", status_code=409, code="manual_handover")
            if not actor.is_owner and actor.actor_id != str(asg["target_agent_id"]):
                raise HubError("Only the target agent or owner can submit a report.", status_code=403, code="forbidden")

            # Strict lifecycle + epoch fencing: never accept reports on cancelled, completed, failed, unclaimed, stale epoch, or expired lease!
            if asg["status"] != "running":
                raise HubError(
                    f"Cannot submit report for assignment in status '{asg['status']}' (must be 'running').",
                    status_code=409,
                    code="invalid_lifecycle_state",
                )
            if lease_epoch is not None and int(lease_epoch) != int(asg["lease_epoch"] or 0):
                raise HubError("Stale lease epoch.", status_code=409, code="stale_epoch")
            if not actor.is_owner:
                if not worker_id or str(asg["claimed_by_worker_id"] or "") != worker_id:
                    raise HubError(
                        "Report worker_id does not match the active lease holder.",
                        status_code=409,
                        code="worker_mismatch",
                    )
                if asg["claim_lease_expires_at"] and now_dt >= _parse_iso_dt(str(asg["claim_lease_expires_at"])):
                    raise HubError(
                        "Cannot submit report after execution lease expired.",
                        status_code=409,
                        code="lease_expired",
                    )

            conn.execute(
                """
                INSERT INTO reports (
                    id, assignment_id, project_id, author_type, author_id, status,
                    summary, markdown_body, git_ref_json, structured_result_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    assignment_id,
                    asg["project_id"],
                    actor.actor_type,
                    actor.actor_id,
                    status,
                    summary.strip(),
                    markdown_body,
                    json.dumps(git_ref or {}),
                    json.dumps(structured_result or {}),
                    now,
                ),
            )

            # The assignment state and stage follow the classified outcome, never the bare exit code.
            outcome = (structured_result or {}).get("outcome") if isinstance(structured_result, dict) else None
            outcome = outcome if isinstance(outcome, dict) else {}
            reason_code = str(outcome.get("reason_code") or ("" if status == "completed" else f"agent_{status}"))[:64]
            reason_detail = str(outcome.get("detail") or summary)[:500]
            if status == "completed":
                conn.execute(
                    "UPDATE assignments SET status = 'completed', current_stage = 'completed', completed_at = ?, "
                    "blocker_code = '', blocker_detail = '', blocker_since = NULL, updated_at = ? WHERE id = ?",
                    (now, now, assignment_id),
                )
            else:
                conn.execute(
                    "UPDATE assignments SET status = ?, current_stage = ?, blocker_code = ?, blocker_detail = ?, "
                    "blocker_since = ?, updated_at = ? WHERE id = ?",
                    (status, status, reason_code, reason_detail, now, now, assignment_id),
                )
                if status == "failed":
                    self._block_dependent_assignments(conn, assignment_id, "failed")
            needs_owner = status in ("blocked", "waiting_for_permission", "partial", "interrupted")
            emit_outbox_event(
                conn,
                dedup_key=f"report:{report_id}",
                entity_type="assignment",
                entity_id=assignment_id,
                event_type=f"assignment.report_{status}",
                title=f"{status.replace('_', ' ').capitalize()}: {asg['title']}",
                body_markdown=(
                    f"Report `{report_id}` for `{assignment_id}`: **{status}**"
                    + (f" (`{reason_code}`)" if reason_code else "")
                    + f".\n\n{reason_detail[:400]}"
                    + ("\n\n**Owner intervention required.**" if needs_owner else "")
                ),
                severity="info" if status == "completed" else "warning",
                channels=["hub_inbox", "macos"] if status != "completed" else ["hub_inbox"],
            )

            # Record usage in ledger only — NEVER refresh last_verified_at from an agent report!
            measured = (usage_units > 0) if usage_measured is None else (bool(usage_measured) and usage_units > 0)
            usage_accounting = {"measured": measured, "units": usage_units if measured else 0.0, "charged": 0.0}
            if measured and actor.actor_type == "agent":
                conn.execute(
                    "INSERT INTO usage_events (id, agent_id, assignment_id, units_used, unit, source, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?, 'report', ?)",
                    (f"use_{uuid.uuid4().hex[:12]}", actor.actor_id, assignment_id, usage_units, usage_unit, now),
                )
            elif actor.actor_type == "agent":
                # C4: a Hub-run task without a recognised usage record is charged a conservative fixed
                # amount when the agent's measurements are Hub-only (partial). Reliable account-level
                # sources (ccusage, owner-verified) already include it; fallback_task_cap counts tasks.
                pol = conn.execute(
                    "SELECT metering_mode, telemetry_source, weekly_quota_limit, unmeasured_run_charge_pct, unit "
                    "FROM usage_policies WHERE agent_id = ?",
                    (actor.actor_id,),
                ).fetchone()
                if (
                    pol
                    and str(pol["metering_mode"]) == "metered"
                    and str(pol["telemetry_source"]) in HUB_ONLY_TELEMETRY_SOURCES
                    and pol["weekly_quota_limit"]
                ):
                    charge = float(pol["weekly_quota_limit"]) * float(pol["unmeasured_run_charge_pct"]) / 100.0
                    conn.execute(
                        "INSERT INTO usage_events (id, agent_id, assignment_id, units_used, unit, source, recorded_at) "
                        "VALUES (?, ?, ?, ?, ?, 'unmeasured_fallback_charge', ?)",
                        (f"use_{uuid.uuid4().hex[:12]}", actor.actor_id, assignment_id, charge, str(pol["unit"]), now),
                    )
                    usage_accounting["charged"] = charge
                usage_accounting["disclosure"] = (
                    "Usage for this run was not measured (no recognised provider usage record)."
                    + (f" Conservative fallback charge applied: {usage_accounting['charged']:.1f}." if usage_accounting["charged"] else "")
                )

            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="report.submitted",
                entity_type="report",
                entity_id=report_id,
                details={
                    "assignment_id": assignment_id,
                    "worker_id": worker_id,
                    "usage_accounting": usage_accounting,
                    "status": status,
                    "usage_units": usage_units,
                },
            )

            # Trigger completion notification (bound to the assignment's notify config; only the owner may override)
            asg_notify = _parse_json(asg["notify_on_complete_json"], {})
            if notify_override and actor.is_owner:
                notify_cfg = self._sanitize_notify_config(conn, str(asg["project_id"]), notify_override)
            else:
                notify_cfg = asg_notify

            created_notification: dict[str, Any] | None = None
            if notify_cfg:
                rec_type = str(notify_cfg.get("recipient_type", "owner"))
                rec_agent_id = notify_cfg.get("recipient_agent_id")
                safe_report_body = wrap_untrusted_report_for_display(markdown_body)
                created_notification = self._insert_notification(
                    conn,
                    project_id=str(asg["project_id"]),
                    assignment_id=assignment_id,
                    report_id=report_id,
                    title=f"Report submitted ({status}): {asg['title']}",
                    body_markdown=f"**Summary:** {summary.strip()}\n\n{safe_report_body}",
                    severity="info" if status == "completed" else "warning",
                    recipient_type=rec_type,
                    recipient_agent_id=rec_agent_id,
                    source_actor_type=actor.actor_type,
                    source_actor_id=actor.actor_id,
                )

            rep_row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
            # Settle active budget reservations, finalize execution row, reset consecutive_failures on success
            conn.execute(
                "UPDATE budget_reservations SET status = 'settled', settled_at = ? WHERE assignment_id = ? AND status = 'active'",
                (now, assignment_id),
            )
            if asg["current_execution_id"]:
                conn.execute(
                    """
                    UPDATE executions
                    SET status = ?, stage = ?, ended_at = ?, usage_units = ?, usage_measured = ?,
                        cli_session_id = CASE WHEN ? != '' THEN ? ELSE cli_session_id END,
                        end_reason = ?, blocker_code = ?, blocker_detail = ?
                    WHERE id = ?
                    """,
                    (
                        status,
                        status,
                        now,
                        usage_units,
                        1 if measured else 0,
                        cli_session_id,
                        cli_session_id,
                        reason_code,
                        "" if status == "completed" else reason_code,
                        "" if status == "completed" else reason_detail,
                        asg["current_execution_id"],
                    ),
                )
            if status == "completed":
                conn.execute(
                    "UPDATE agents SET consecutive_failures = 0, circuit_open_until = NULL, updated_at = ? WHERE id = ?",
                    (now, asg["target_agent_id"]),
                )
            proj_row = conn.execute("SELECT slug FROM projects WHERE id = ?", (asg["project_id"],)).fetchone()
            ag_name_row = conn.execute("SELECT name FROM agents WHERE id = ?", (asg["target_agent_id"],)).fetchone()
            proj_slug = str(proj_row["slug"]) if proj_row else ""
            ag_name = str(ag_name_row["name"]) if ag_name_row else ""
            out = _row_to_report(conn, rep_row)
            out["notification"] = created_notification
            out["usage_accounting"] = usage_accounting
            asg_snapshot = _row_to_assignment(conn, asg)

        # Autonomous event-driven orchestration (advances workflow_steps / verify_with / next_agent)
        try:
            from .orchestrator import handle_report_submitted_event

            out["orchestration"] = handle_report_submitted_event(
                self,
                assignment=asg_snapshot,
                report=out,
            )
        except Exception:  # noqa: BLE001
            pass

        # Dispatch official OpenAI MCP Events webhooks (deduplicated, project-isolated, signed)
        if self.mcp_events_manager is not None:
            mcp_evt_name = (
                "assignment.completed"
                if status == "completed"
                else ("assignment.failed" if status in ("failed", "cancelled") else "assignment.needs_attention")
            )
            try:
                enq = self.mcp_events_manager.enqueue_assignment_event(
                    event_name=mcp_evt_name,
                    assignment_id=assignment_id,
                    project_id=str(asg["project_id"]),
                    project_slug=proj_slug,
                    agent_name=ag_name,
                    status=status,
                    title=str(asg["title"]),
                    summary=summary.strip(),
                    report_id=report_id,
                    owner_intervention_required=needs_owner,
                    outbox_event_id=report_id,
                )
                if enq > 0:
                    import threading as _threading

                    _threading.Thread(
                        target=self.mcp_events_manager.flush_deliveries,
                        daemon=True,
                    ).start()
            except Exception:  # noqa: BLE001 - never fail report persistence on webhook error
                pass
        return out

    def upload_report_file(
        self,
        actor: Actor,
        *,
        report_id: str,
        filename: str,
        content: bytes,
        content_type: str = "application/octet-stream",
    ) -> dict[str, Any]:
        if len(content) > self.config.max_upload_bytes:
            raise HubError(
                f"File exceeds max size of {self.config.max_upload_bytes} bytes.",
                status_code=413,
                code="payload_too_large",
            )
        SecretGuard.assert_clean_value(content)
        safe_name = sanitize_filename(filename)
        digest = hashlib.sha256(content).hexdigest()
        file_id = f"fil_{uuid.uuid4().hex[:12]}"

        with self.db.write_tx() as conn:
            rep = conn.execute("SELECT id, project_id, author_id FROM reports WHERE id = ?", (report_id,)).fetchone()
            if not rep:
                raise HubError("Report not found.", status_code=404, code="not_found")
            if not actor.is_owner and actor.actor_id != str(rep["author_id"]):
                raise HubError("Forbidden.", status_code=403, code="forbidden")

            rel_path = Path(report_id) / f"{file_id}_{safe_name}"
            full_path = ensure_within_dir(self.config.uploads_dir, self.config.uploads_dir / rel_path)
            full_path.parent.mkdir(parents=True, exist_ok=True)
            full_path.write_bytes(content)

            now = utc_now_iso()
            conn.execute(
                """
                INSERT INTO report_files (
                    id, report_id, original_filename, stored_relpath,
                    content_type, size_bytes, sha256_hex, uploaded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (file_id, report_id, safe_name, str(rel_path), content_type, len(content), digest, now),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="report.file_uploaded",
                entity_type="report_file",
                entity_id=file_id,
                details={"report_id": report_id, "filename": safe_name, "size_bytes": len(content), "sha256": digest},
            )
            return {
                "id": file_id,
                "report_id": report_id,
                "original_filename": safe_name,
                "content_type": content_type,
                "size_bytes": len(content),
                "sha256_hex": digest,
                "uploaded_at": now,
            }

    def list_reports(self, actor: Actor, project_id: str | None = None, assignment_id: str | None = None) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            if project_id:
                self._assert_project_access(conn, actor, project_id, require_create=False)
                if assignment_id:
                    rows = conn.execute(
                        "SELECT * FROM reports WHERE project_id = ? AND assignment_id = ? ORDER BY created_at DESC",
                        (project_id, assignment_id),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM reports WHERE project_id = ? ORDER BY created_at DESC",
                        (project_id,),
                    ).fetchall()
            elif actor.is_owner:
                if assignment_id:
                    rows = conn.execute(
                        "SELECT * FROM reports WHERE assignment_id = ? ORDER BY created_at DESC",
                        (assignment_id,),
                    ).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
            else:
                if assignment_id:
                    rows = conn.execute(
                        "SELECT * FROM reports WHERE project_id IN "
                        "(SELECT project_id FROM project_agents WHERE agent_id = ?) "
                        "AND assignment_id = ? ORDER BY created_at DESC",
                        (actor.actor_id, assignment_id),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM reports WHERE project_id IN "
                        "(SELECT project_id FROM project_agents WHERE agent_id = ?) "
                        "ORDER BY created_at DESC",
                        (actor.actor_id,),
                    ).fetchall()
            return [_row_to_report(conn, r) for r in rows]

    # ------------------------------------------------------------------
    # Notifications & Reliable Deduplicated Outbound Deliveries
    # ------------------------------------------------------------------
    def _insert_notification(
        self,
        conn: sqlite3.Connection,
        *,
        project_id: str,
        assignment_id: str | None,
        report_id: str | None,
        title: str,
        body_markdown: str,
        severity: str,
        recipient_type: str,
        recipient_agent_id: str | None,
        source_actor_type: str,
        source_actor_id: str,
    ) -> dict[str, Any]:
        if recipient_type not in ("agent", "owner", "project_all"):
            raise HubError("recipient_type must be 'agent', 'owner', or 'project_all'.")
        if recipient_type == "agent":
            if not recipient_agent_id:
                raise HubError("recipient_agent_id is required when recipient_type='agent'.")
            member = conn.execute(
                "SELECT 1 FROM project_agents WHERE project_id = ? AND agent_id = ?",
                (project_id, recipient_agent_id),
            ).fetchone()
            if not member:
                raise HubError(
                    "Target notification agent is not authorized on this project.",
                    status_code=403,
                    code="forbidden",
                )

        notif_id = f"ntf_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO notifications (
                id, project_id, assignment_id, report_id, title, body_markdown,
                severity, recipient_type, recipient_agent_id, source_actor_type,
                source_actor_id, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                notif_id,
                project_id,
                assignment_id,
                report_id,
                title,
                body_markdown,
                severity,
                recipient_type,
                recipient_agent_id,
                source_actor_type,
                source_actor_id,
                now,
            ),
        )

        recipients: list[str] = []
        if recipient_type == "owner":
            recipients.append("owner")
        elif recipient_type == "agent" and recipient_agent_id:
            recipients.append(f"agent:{recipient_agent_id}")
        elif recipient_type == "project_all":
            recipients.append("owner")
            members = conn.execute(
                "SELECT agent_id FROM project_agents WHERE project_id = ?", (project_id,)
            ).fetchall()
            for m in members:
                recipients.append(f"agent:{m['agent_id']}")

        deliveries: list[dict[str, Any]] = []
        for rkey in recipients:
            del_id = f"dlv_{uuid.uuid4().hex[:12]}"
            idem = f"hub_inbox:{notif_id}:{rkey}"
            conn.execute(
                """
                INSERT OR IGNORE INTO notification_deliveries (
                    id, notification_id, channel, recipient_key, status,
                    attempt_count, idempotency_key, delivered_at, created_at
                ) VALUES (?, ?, 'hub_inbox', ?, 'delivered', 1, ?, ?, ?)
                """,
                (del_id, notif_id, rkey, idem, now, now),
            )
            deliveries.append({"id": del_id, "channel": "hub_inbox", "recipient_key": rkey, "status": "delivered"})

        record_audit(
            conn,
            actor_type=source_actor_type,
            actor_id=source_actor_id,
            action="notification.created",
            entity_type="notification",
            entity_id=notif_id,
            details={"recipient_type": recipient_type, "delivery_count": len(deliveries)},
        )
        return {
            "id": notif_id,
            "project_id": project_id,
            "assignment_id": assignment_id,
            "report_id": report_id,
            "title": title,
            "body_markdown": body_markdown,
            "severity": severity,
            "recipient_type": recipient_type,
            "recipient_agent_id": recipient_agent_id,
            "deliveries": deliveries,
            "created_at": now,
        }

    def create_notification(
        self,
        actor: Actor,
        *,
        project_id: str,
        title: str,
        body_markdown: str,
        recipient_type: str = "owner",
        recipient_agent_id: str | None = None,
        assignment_id: str | None = None,
        report_id: str | None = None,
        severity: str = "info",
    ) -> dict[str, Any]:
        if not actor.can_action("notify"):
            raise HubError("Agent role does not permit sending notifications.", status_code=403, code="forbidden")
        SecretGuard.assert_clean_value([title, body_markdown])
        with self.db.write_tx() as conn:
            self._assert_project_access(conn, actor, project_id, require_create=False)
            safe_cfg = self._sanitize_notify_config(
                conn, project_id, {"recipient_type": recipient_type, "recipient_agent_id": recipient_agent_id}
            )
            return self._insert_notification(
                conn,
                project_id=project_id,
                assignment_id=assignment_id,
                report_id=report_id,
                title=title.strip(),
                body_markdown=body_markdown,
                severity=severity,
                recipient_type=safe_cfg["recipient_type"],
                recipient_agent_id=safe_cfg["recipient_agent_id"],
                source_actor_type=actor.actor_type,
                source_actor_id=actor.actor_id,
            )

    def list_notifications(self, actor: Actor, project_id: str | None = None) -> list[dict[str, Any]]:
        with self.db.read() as conn:
            if actor.is_owner:
                if project_id:
                    rows = conn.execute(
                        "SELECT * FROM notifications WHERE project_id = ? ORDER BY created_at DESC",
                        (project_id,),
                    ).fetchall()
                else:
                    rows = conn.execute("SELECT * FROM notifications ORDER BY created_at DESC").fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT DISTINCT n.*
                    FROM notifications n
                    JOIN notification_deliveries d ON d.notification_id = n.id
                    WHERE d.recipient_key = ?
                    ORDER BY n.created_at DESC
                    """,
                    (f"agent:{actor.actor_id}",),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d.pop("bridge_targets_json", None)
                dels = conn.execute(
                    "SELECT * FROM notification_deliveries WHERE notification_id = ?", (d["id"],)
                ).fetchall()
                d["deliveries"] = [dict(x) for x in dels]
                out.append(d)
            return out

    # ------------------------------------------------------------------
    # Audit Logs
    # ------------------------------------------------------------------
    def list_audit_logs(self, actor: Actor, limit: int = 100) -> list[dict[str, Any]]:
        if not actor.is_owner:
            raise HubError("Only the owner can view full audit logs.", status_code=403, code="forbidden")
        with self.db.read() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY seq DESC LIMIT ?", (min(max(limit, 1), 500),)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["details"] = _parse_json(d.pop("details_json", "{}"), {})
                out.append(d)
            return out

    def verify_audit(self) -> dict[str, Any]:
        with self.db.read() as conn:
            ok, count, err = verify_audit_chain(conn)
            return {"valid": ok, "entries_checked": count, "error": err}

    # ------------------------------------------------------------------
    # Owner Usage Decisions, Lifecycle Controls, Schedules & Supervisor Status
    # ------------------------------------------------------------------
    def record_usage_decision(
        self,
        actor: Actor,
        *,
        agent_id: str,
        decision_type: str,
        authorized_daily_pct: float | None = None,
        bonus_units: float = 0.0,
        window_hours: int = 24,
        note: str = "",
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can record usage decisions.", status_code=403, code="forbidden")
        self.assert_passkey_step_up(actor)
        if decision_type not in ("authorize_pct", "safe_stop", "provider_reset", "promo_allowance"):
            raise HubError("Invalid decision_type.")
        if decision_type == "authorize_pct":
            if authorized_daily_pct is None or authorized_daily_pct <= 0 or authorized_daily_pct > 100:
                raise HubError("authorized_daily_pct must be between 0 and 100.")
        SecretGuard.assert_clean_value(note)
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        expires = (now_dt + timedelta(hours=max(1, min(window_hours, 168)))).replace(microsecond=0).isoformat()
        dec_id = f"udc_{uuid.uuid4().hex[:12]}"
        with self.db.write_tx() as conn:
            ag = conn.execute("SELECT id FROM agents WHERE id = ?", (agent_id,)).fetchone()
            if not ag:
                raise HubError("Agent not found.", status_code=404, code="not_found")
            # Clear prior opposing safe_stop if authorizing further execution
            if decision_type in ("authorize_pct", "provider_reset", "promo_allowance"):
                conn.execute(
                    "UPDATE usage_decisions SET active = 0 WHERE agent_id = ? AND decision_type = 'safe_stop'",
                    (agent_id,),
                )
            conn.execute(
                """
                INSERT INTO usage_decisions (
                    id, agent_id, decision_type, authorized_daily_pct, bonus_units,
                    window_expires_at, note, decided_by, active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (dec_id, agent_id, decision_type, authorized_daily_pct, float(bonus_units), expires, note.strip(), actor.actor_id, now),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="usage.owner_decision",
                entity_type="agent",
                entity_id=agent_id,
                details={
                    "decision_id": dec_id,
                    "decision_type": decision_type,
                    "authorized_daily_pct": authorized_daily_pct,
                    "bonus_units": bonus_units,
                    "window_expires_at": expires,
                    "note": note.strip(),
                },
            )
            usage = UsageGuard.evaluate(conn, agent_id, now_dt=now_dt).to_dict()
            return {
                "id": dec_id,
                "agent_id": agent_id,
                "decision_type": decision_type,
                "authorized_daily_pct": authorized_daily_pct,
                "bonus_units": bonus_units,
                "window_expires_at": expires,
                "usage_status": usage,
            }

    def set_control_flag(
        self, actor: Actor, *, scope_key: str, flag_name: str, active: bool, note: str = ""
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can change lifecycle control flags.", status_code=403, code="forbidden")
        self.assert_passkey_step_up(actor)
        SecretGuard.assert_clean_value([scope_key, flag_name, note])
        now = utc_now_iso()
        is_estop = (scope_key == "global:emergency_stop") or (scope_key == "global" and flag_name == "emergency_stop")
        effective_scope_key = "global:emergency_stop" if is_estop else scope_key
        val = {"active": bool(active), "note": note.strip(), "updated_at": now}
        with self.db.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO control_flags (scope_key, flag_name, value_json, updated_by, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scope_key) DO UPDATE SET
                    flag_name = excluded.flag_name,
                    value_json = excluded.value_json,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (effective_scope_key, flag_name, json.dumps(val), actor.actor_id, now),
            )
            if is_estop and active:
                # Immediately revoke execution authority of all claimed/running tasks & fence leases
                conn.execute(
                    """
                    UPDATE assignments
                    SET status = 'interrupted',
                        claimed_by_worker_id = NULL,
                        claim_lease_expires_at = NULL,
                        lease_epoch = COALESCE(lease_epoch, 0) + 1,
                        blocker_code = 'emergency_stop',
                        blocker_detail = ?,
                        blocker_since = COALESCE(blocker_since, ?),
                        updated_at = ?
                    WHERE status IN ('claimed', 'running')
                    """,
                    (note.strip() or "Global emergency stop active.", now, now),
                )
                conn.execute(
                    """
                    UPDATE executions
                    SET status = 'interrupted', stage = 'emergency_stop', ended_at = ?,
                        end_reason = 'emergency_stop', blocker_code = 'emergency_stop',
                        blocker_detail = ?
                    WHERE status IN ('starting', 'running')
                    """,
                    (now, note.strip() or "Global emergency stop active."),
                )
                conn.execute(
                    "UPDATE budget_reservations SET status = 'released', settled_at = ? WHERE status = 'active'",
                    (now,),
                )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action=f"control.{flag_name}",
                entity_type="control",
                entity_id=effective_scope_key,
                details=val,
            )
        # Keep physical kill-switch file in sync for emergency_stop
        if is_estop:
            kill_file = self.config.data_dir / "EMERGENCY_STOP"
            if active:
                kill_file.write_text(f"{now}\n{note.strip()}\n")
            elif kill_file.exists():
                kill_file.unlink()
        return {"scope_key": effective_scope_key, "flag_name": flag_name, **val}

    def control_assignment(
        self,
        actor: Actor,
        assignment_id: str,
        *,
        action: str,
        not_before: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can run assignment lifecycle controls.", status_code=403, code="forbidden")
        if action not in ("pause", "resume", "schedule", "run_now", "requeue", "handback"):
            raise HubError("Invalid lifecycle control action.")
        SecretGuard.assert_clean_value(note)
        if action == "schedule":
            if not not_before:
                raise HubError("not_before ISO timestamp is required for schedule.")
            try:
                nb_dt = datetime.fromisoformat(str(not_before).replace("Z", "+00:00"))
            except ValueError as exc:
                raise HubError("not_before must be an ISO-8601 timestamp.") from exc
            if nb_dt.tzinfo is None:
                raise HubError("not_before must include a timezone offset (e.g. +00:00).")
            not_before = nb_dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            if action == "handback":
                self._assert_handover_access(conn, actor)
            row = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not row:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            # A manual handover ends only by an explicit owner handback; resume/schedule/run_now/requeue/pause
            # cannot release or overwrite it, and handback applies to nothing else.
            in_handover = str(row["status"]) == "paused" and str(row["blocker_code"] or "") == "manual_handover"
            if in_handover and action != "handback":
                raise HubError(
                    "Assignment is under manual handover: use handback to return it to automated execution.",
                    status_code=409,
                    code="manual_handover",
                )
            if action == "handback" and not in_handover:
                raise HubError("Handback applies only to an assignment under manual handover.",
                               status_code=409, code="invalid_lifecycle_transition")
            # Lifecycle controls never touch claimed/running work (no duplicate execution), never touch
            # terminal work (no silent re-run of costly tasks) and never bypass the owner approval gate.
            current = str(row["status"])
            allowed_from = CONTROL_ALLOWED_FROM[action]
            if current == "paused" and action == "pause":
                # Already owner-held: nothing to do. A system pause (e.g. global_paused) may be pinned as an
                # owner pause, so lifting the global pause cannot release it.
                allowed_from = () if str(row["blocker_code"] or "") in OWNER_PAUSE_CODES else ("paused",)
            if current not in allowed_from:
                raise HubError(
                    f"Cannot {action} an assignment in status '{current}'.",
                    status_code=409,
                    code="invalid_lifecycle_transition",
                )
            if action == "pause":
                conn.execute(
                    "UPDATE assignments SET status = 'paused', blocker_code = 'owner_paused', blocker_detail = ?, updated_at = ? WHERE id = ?",
                    (note or "Paused by owner.", now, assignment_id),
                )
            elif action in ("resume", "handback"):
                # Restore the approval gate even for a hold created by an older version.
                status = "queued" if approval_allows_execution(row) else "pending_approval"
                if row["approval_status"] == "rejected":
                    status = "rejected"
                conn.execute(
                    "UPDATE assignments SET status = ?, blocker_code = '', blocker_detail = '', blocker_since = NULL, updated_at = ? WHERE id = ?",
                    (status, now, assignment_id),
                )
            elif action == "schedule":
                conn.execute(
                    "UPDATE assignments SET status = 'scheduled', not_before = ?, blocker_code = 'scheduled_future', blocker_detail = ?, eta_at = ?, updated_at = ? WHERE id = ?",
                    (not_before, f"Scheduled for {not_before}", not_before, now, assignment_id),
                )
            elif action in ("run_now", "requeue"):
                conn.execute(
                    """
                    UPDATE assignments
                    SET status = 'queued', not_before = NULL, next_eligible_at = NULL,
                        priority = CASE WHEN ? = 'run_now' THEN MAX(priority, 90) ELSE priority END,
                        blocker_code = '', blocker_detail = '', blocker_since = NULL, eta_at = NULL,
                        claimed_by_worker_id = NULL, claim_lease_expires_at = NULL, updated_at = ?
                    WHERE id = ?
                    """,
                    (action, now, assignment_id),
                )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action=f"assignment.{action}",
                entity_type="assignment",
                entity_id=assignment_id,
                details={"not_before": not_before, "note": note.strip()},
            )
            updated = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            return _row_to_assignment(conn, updated)

    def upsert_schedule(
        self,
        actor: Actor,
        *,
        scope_type: str,
        scope_id: str,
        timezone_name: str = "Europe/Berlin",
        start_hour: int = 8,
        end_hour: int = 22,
        days: list[int] | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can manage schedules.", status_code=403, code="forbidden")
        if scope_type not in ("global", "project", "agent"):
            raise HubError("scope_type must be 'global', 'project', or 'agent'.")
        if not (0 <= start_hour < end_hour <= 24):
            raise HubError("start_hour and end_hour must satisfy 0 <= start_hour < end_hour <= 24.")
        sched_id = f"sch_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        days_clean = sorted({int(d) for d in (days if days is not None else [0, 1, 2, 3, 4, 5, 6]) if 0 <= int(d) <= 6})
        with self.db.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO schedules (id, scope_type, scope_id, timezone, start_hour, end_hour, days_json, enabled, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope_type, scope_id) DO UPDATE SET
                    timezone = excluded.timezone,
                    start_hour = excluded.start_hour,
                    end_hour = excluded.end_hour,
                    days_json = excluded.days_json,
                    enabled = excluded.enabled,
                    updated_at = excluded.updated_at
                """,
                (sched_id, scope_type, scope_id, timezone_name, start_hour, end_hour, json.dumps(days_clean), 1 if enabled else 0, now),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="schedule.updated",
                entity_type="schedule",
                entity_id=f"{scope_type}:{scope_id}",
                details={"timezone": timezone_name, "start_hour": start_hour, "end_hour": end_hour, "days": days_clean, "enabled": enabled},
            )
            row = conn.execute(
                "SELECT * FROM schedules WHERE scope_type = ? AND scope_id = ?", (scope_type, scope_id)
            ).fetchone()
            out = dict(row)
            out["days"] = _parse_json(out.pop("days_json", "[]"), [])
            out["enabled"] = bool(out["enabled"])
            return out

    def record_progress_event(
        self,
        actor: Actor,
        *,
        assignment_id: str,
        execution_id: str,
        source: str = "observed",
        stage: str = "",
        message: str = "",
        metrics: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if source not in ("observed", "reported_by_agent"):
            raise HubError("source must be 'observed' or 'reported_by_agent'.")
        SecretGuard.assert_clean_value([stage, message, metrics])
        msg_bounded = message[:500]
        evt_id = f"prg_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            cnt = int(
                conn.execute("SELECT COUNT(*) FROM progress_events WHERE execution_id = ?", (execution_id,)).fetchone()[0]
            )
            if cnt >= 200:
                raise HubError("Maximum progress events (200) reached for execution.", status_code=429, code="limit_reached")
            conn.execute(
                """
                INSERT INTO progress_events (id, execution_id, assignment_id, source, stage, message, metrics_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (evt_id, execution_id, assignment_id, source, stage[:64], msg_bounded, json.dumps(metrics or {}), now),
            )
            if stage:
                conn.execute("UPDATE assignments SET current_stage = ?, updated_at = ? WHERE id = ?", (stage[:64], now, assignment_id))
                conn.execute("UPDATE executions SET stage = ?, last_activity_at = ? WHERE id = ?", (stage[:64], now, execution_id))
            return {
                "id": evt_id,
                "execution_id": execution_id,
                "assignment_id": assignment_id,
                "source": source,
                "stage": stage[:64],
                "message": msg_bounded,
                "metrics": metrics or {},
                "created_at": now,
            }

    def acknowledge_outbox_event(self, actor: Actor, event_id: str) -> dict[str, Any]:
        if not actor.is_owner:
            raise HubError("Only the owner can acknowledge outbox alerts.", status_code=403, code="forbidden")
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            res = conn.execute(
                "UPDATE outbox_events SET status = 'acknowledged', acknowledged_by = ?, acknowledged_at = ? WHERE id = ?",
                (actor.actor_id, now, event_id),
            )
            if res.rowcount == 0:
                raise HubError("Outbox event not found.", status_code=404, code="not_found")
            row = conn.execute("SELECT * FROM outbox_events WHERE id = ?", (event_id,)).fetchone()
            return dict(row)

    def get_supervisor_status(self, actor: Actor) -> dict[str, Any]:
        """Unified owner/planner observability endpoint: active work, blockers, ETAs, usage, controls, heartbeats."""
        self._reap_stale_agents()
        with self.db.read() as conn:
            heartbeats = {
                str(r["component"]): {
                    "host": r["host"],
                    "pid": r["pid"],
                    "status": r["status"],
                    "details": _parse_json(r["details_json"], {}),
                    "last_heartbeat_at": r["last_heartbeat_at"],
                }
                for r in conn.execute("SELECT * FROM supervisor_heartbeats").fetchall()
            }
            controls = {
                str(r["scope_key"]): _parse_json(r["value_json"], {})
                for r in conn.execute("SELECT scope_key, value_json FROM control_flags").fetchall()
            }
            controls["emergency_stop_file"] = (self.config.data_dir / "EMERGENCY_STOP").exists()

            schedules = []
            for s in conn.execute("SELECT * FROM schedules ORDER BY scope_type, scope_id").fetchall():
                d = dict(s)
                d["days"] = _parse_json(d.pop("days_json", "[]"), [])
                d["enabled"] = bool(d["enabled"])
                schedules.append(d)

            outbox = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, dedup_key, entity_type, entity_id, event_type, title, body_markdown, severity, status, created_at, delivered_at, acknowledged_at "
                    "FROM outbox_events ORDER BY created_at DESC LIMIT 40"
                ).fetchall()
            ] if actor.is_owner else []

            # Non-owner identities (e.g. one ChatGPT planner per project) only see their own projects.
            # Literal SQL: owner flag 1 sees all projects, otherwise only granted projects.
            scope_args = (1 if actor.is_owner else 0, actor.actor_id)
            if not actor.is_owner:
                for hb in heartbeats.values():
                    hb.pop("host", None)
                    hb.pop("pid", None)

            active_execs = [
                dict(r)
                for r in conn.execute(
                    "SELECT e.* FROM executions e JOIN assignments a ON a.id = e.assignment_id "
                    "WHERE e.status IN ('starting', 'running') AND (? = 1 OR a.project_id IN (SELECT project_id FROM project_agents WHERE agent_id = ?)) "
                    "ORDER BY e.started_at DESC LIMIT 20",
                    scope_args,
                ).fetchall()
            ]

            recent_progress = [
                {**dict(r), "metrics": _parse_json(r["metrics_json"], {})}
                for r in conn.execute(
                    "SELECT p.id, p.execution_id, p.assignment_id, p.source, p.stage, p.message, p.metrics_json, p.created_at "
                    "FROM progress_events p JOIN assignments a ON a.id = p.assignment_id "
                    "WHERE (? = 1 OR a.project_id IN (SELECT project_id FROM project_agents WHERE agent_id = ?)) ORDER BY p.created_at DESC LIMIT 30",
                    scope_args,
                ).fetchall()
            ]

            # Latest execution per assignment and latest difficulty per agent (observed evidence only).
            latest_exec: dict[str, dict[str, Any]] = {}
            for r in conn.execute(
                "SELECT e.* FROM executions e JOIN assignments a ON a.id = e.assignment_id "
                "WHERE (? = 1 OR a.project_id IN (SELECT project_id FROM project_agents WHERE agent_id = ?)) ORDER BY e.created_at DESC LIMIT 200",
                scope_args,
            ).fetchall():
                latest_exec.setdefault(str(r["assignment_id"]), dict(r))
            last_difficulty: dict[str, dict[str, Any]] = {}
            for r in conn.execute(
                "SELECT a.target_agent_id, a.title, e.assignment_id, e.status, e.end_reason, e.blocker_code, "
                "e.blocker_detail, e.exit_code, COALESCE(e.ended_at, e.last_activity_at) AS at "
                "FROM executions e JOIN assignments a ON a.id = e.assignment_id "
                "WHERE (e.status IN ('failed', 'interrupted') OR e.blocker_code != '') AND (? = 1 OR a.project_id IN (SELECT project_id FROM project_agents WHERE agent_id = ?)) "
                "ORDER BY at DESC LIMIT 100",
                scope_args,
            ).fetchall():
                last_difficulty.setdefault(str(r["target_agent_id"]), dict(r))

            timeline_audit: list[dict[str, Any]] = []
            if actor.is_owner:
                timeline_audit = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT seq, timestamp, actor_type, actor_id, action, entity_type, entity_id FROM audit_logs "
                        "WHERE action LIKE 'assignment.%' OR action LIKE 'execution.%' OR action LIKE 'report.%' "
                        "OR action LIKE 'agent.%' OR action LIKE 'control.%' "
                        "ORDER BY seq DESC LIMIT 40"
                    ).fetchall()
                ]

            agents = self.list_agents(actor)
            assignments = self.list_assignments(actor)
            projects = self.list_projects(actor)
            now_dt = datetime.now(timezone.utc)
            project_names = {str(p["id"]): str(p["name"]) for p in projects}
            agent_monitor = [
                self._build_agent_monitor(
                    a, assignments, latest_exec, last_difficulty.get(str(a["id"])), now_dt, project_names
                )
                for a in agents
            ]
            return {
                "timestamp": utc_now_iso(),
                "api_level": API_LEVEL,
                "controls": controls,
                "heartbeats": heartbeats,
                "supervisor_health": _component_health(heartbeats, now_dt),
                "schedules": schedules,
                "agents": agents,
                "agent_monitor": agent_monitor,
                "projects": _summarize_projects(projects, assignments, agent_monitor),
                "assignments": assignments,
                "active_executions": active_execs,
                "recent_progress": recent_progress,
                "outbox_events": outbox,
                "timeline": _build_timeline(recent_progress, outbox, timeline_audit, assignments),
            }

    def _build_agent_monitor(
        self,
        agent: dict[str, Any],
        assignments: list[dict[str, Any]],
        latest_exec: dict[str, dict[str, Any]],
        difficulty: dict[str, Any] | None,
        now_dt: datetime,
        project_names: dict[str, str],
    ) -> dict[str, Any]:
        """Derive one agent's live state from heartbeats, lifecycle rows and process telemetry.

        Everything here is observed or recorded by the Hub; no progress percentage is estimated."""
        agent_id = str(agent["id"])
        is_planner_agent = (
            agent.get("adapter_type") in ("planner_interface", "mcp_oauth_client", "chatgpt_mcp")
            or EXECUTION_ACTION not in (agent.get("allowed_actions") or [])
        )
        if is_planner_agent:
            # Planner identities (ChatGPT MCP / OAuth) plan work; they never appear as offline execution workers.
            is_active_planner = not (agent.get("revoked_at") or agent.get("disabled"))
            return {
                "agent_id": agent_id, "name": agent.get("name"), "display_name": agent.get("display_name"),
                "role": "planner", "agent_category": "planning_client",
                "connection": "connected" if is_active_planner else "disabled",
                "state": "planner" if is_active_planner else "disabled",
                "last_heartbeat_at": agent.get("last_heartbeat_at"), "heartbeat_age_seconds": None,
                "current_assignment": None, "current_project": "", "stage": "", "stage_source": "lifecycle",
                "last_activity_at": agent.get("last_seen_at") or agent.get("updated_at"), "elapsed_seconds": None,
                "process": None, "blocker_code": "", "blocker_detail": "", "latest_difficulty": None,
                "next_action": "Connected planning client (ChatGPT MCP): creates tasks and receives events.",
                "scheduled_restart_at": None, "queued_count": 0, "usage": {"measurement_quality": "not_applicable"},
            }
        mine = [t for t in assignments if t.get("target_agent_id") == agent_id]
        usage = agent.get("usage_status") or {}
        hb_age = _age_seconds(agent.get("last_heartbeat_at"), now_dt)
        if agent.get("revoked_at") or agent.get("disabled"):
            connection = "disabled"
        elif hb_age is not None and hb_age <= self.config.heartbeat_timeout_seconds:
            connection = "online"
        else:
            connection = "offline"

        active = next((t for t in mine if t.get("status") in ("claimed", "starting", "running")), None)
        interrupted = next((t for t in mine if t.get("status") == "interrupted"), None)
        waiting = [
            t for t in mine
            if t.get("status") in (
                "queued", "waiting_for_usage", "scheduled", "retrying", "blocked", "paused", "pending_approval",
                "waiting_for_permission", "partial",
            )
        ]
        blocked_task = next(
            (
                t for t in waiting
                if t.get("status") in ("waiting_for_usage", "blocked", "paused", "waiting_for_permission", "partial")
                or t.get("blocker_code")
            ),
            None,
        )
        focus = active or interrupted or blocked_task or (waiting[0] if waiting else None)
        # Only the current or interrupted attempt describes the agent's stage; older attempts do not.
        execution = latest_exec.get(str(focus["id"])) if focus and (active or interrupted) else None

        process: dict[str, Any] | None = None
        if active and execution and execution.get("pid") and str(execution.get("host") or "") in ("", socket.gethostname()):
            from .supervisor import inspect_process  # lazy: ps helper only needed for live runs

            proc = inspect_process(int(execution["pid"]))
            process = {
                "alive": bool(proc.get("alive")),
                "state": proc.get("stat", ""),
                "cpu_pct": proc.get("cpu", 0.0),
                "rss_mb": round(int(proc.get("rss_kb", 0) or 0) / 1024, 1),
            }

        last_activity = _latest_iso(
            execution.get("last_activity_at") if execution else None,
            focus.get("updated_at") if focus else None,
        )
        activity_age = _age_seconds(last_activity, now_dt)
        stalled = bool(
            active
            and ((process is not None and not process["alive"]) or (activity_age is not None and activity_age > 900 and connection != "online"))
        )

        if active:
            state = "stalled" if stalled else "running"
        elif interrupted:
            state = "interrupted"
        elif connection == "disabled":
            state = "disabled"
        elif connection == "offline":
            state = "offline"
        elif blocked_task or agent.get("status") in ("paused", "rate_limited") or (waiting and not usage.get("allowed", True)):
            state = "blocked"
        else:
            state = "idle"

        blocker_code = ""
        blocker_detail = ""
        if blocked_task:
            blocker_code = str(blocked_task.get("blocker_code") or blocked_task.get("status"))
            blocker_detail = str(blocked_task.get("blocker_detail") or "")
        elif agent.get("status") in ("paused", "rate_limited"):
            blocker_code = f"agent_{agent['status']}"
        if not blocker_code and waiting and not usage.get("allowed", True):
            blocker_code = str(usage.get("reason") or "usage_blocked")
            blocker_detail = str(usage.get("detail") or "")

        eta = None
        if focus:
            eta = focus.get("eta_at") or focus.get("next_eligible_at") or focus.get("not_before")
        restart_at = eta or agent.get("circuit_open_until")

        if state == "offline":
            next_action = (
                f"Not connected yet: {len(waiting)} instruction(s) wait until its desktop app checks in."
                if waiting
                else "Not connected yet. It connects through the FERAVYX connector in its desktop app and checks in every few minutes."
            )
        elif state == "running":
            next_action = f"Running; the Hub waits for the report (lease until {(active or {}).get('claim_lease_expires_at') or 'n/a'})."
        elif state == "stalled":
            next_action = "No observed activity: the supervisor will mark it interrupted when the lease expires. Never auto-restarted."
        elif state == "interrupted":
            next_action = "Interrupted attempt kept with its checkpoint. Owner decides: Run Now to retry, or Cancel."
        elif state == "blocked":
            if blocker_code == "daily_allocation_exceeded" or (blocker_code == "waiting_for_usage" and "allocation" in blocker_detail):
                next_action = f"Daily allowance reached; resumes automatically at {restart_at or 'window reset'} or after an owner usage decision."
            elif blocker_code == "usage_telemetry_stale":
                next_action = "Usage telemetry is stale: refresh telemetry or record an owner usage decision."
            elif blocked_task and blocked_task.get("status") == "waiting_for_permission":
                next_action = "The agent was refused a tool permission: grant it or adjust the task, then Retry Now."
            elif blocked_task and blocked_task.get("status") == "partial":
                next_action = "Only partly completed: review the report, then send feedback or Retry Now."
            elif blocked_task and blocked_task.get("status") == "blocked" and blocker_code.startswith("agent_"):
                next_action = "The agent reported it is blocked: read its report and resolve the blocker."
            elif blocker_code == "manual_handover":
                next_action = "Under manual handover: Hand back to resume automated execution."
            elif blocker_code in ("owner_paused", "assignment_paused"):
                next_action = "Paused by owner: Resume to continue."
            elif blocker_code in ("pending_approval", "waiting_for_approval"):
                next_action = "Awaiting owner approval."
            elif restart_at:
                next_action = f"Waiting; next eligible at {restart_at}."
            else:
                next_action = "Blocked: see the blocker detail."
        elif waiting:
            next_action = "Queued work will be claimed on the worker's next poll."
        else:
            next_action = "Idle: no queued work."

        started_at = (execution or {}).get("started_at") or (active or {}).get("started_at")
        elapsed = _age_seconds(started_at, now_dt) if active else None
        project_name = ""
        if focus:
            project_name = project_names.get(str(focus.get("project_id")), str(focus.get("project_id") or ""))

        return {
            "agent_id": agent_id,
            "name": agent.get("name"),
            "display_name": agent.get("display_name"),
            "role": "worker",
            "connection": connection,
            "state": state,
            "last_heartbeat_at": agent.get("last_heartbeat_at"),
            "heartbeat_age_seconds": hb_age,
            "current_assignment": (
                {
                    "id": focus["id"],
                    "title": focus.get("title"),
                    "status": focus.get("status"),
                    "project_id": focus.get("project_id"),
                }
                if focus
                else None
            ),
            "current_project": project_name,
            "stage": (execution or {}).get("stage") or (focus or {}).get("current_stage") or ((focus or {}).get("status") if focus else ""),
            "stage_source": "observed" if execution else "lifecycle",
            "last_activity_at": last_activity,
            "elapsed_seconds": elapsed,
            "process": process,
            "blocker_code": blocker_code,
            "blocker_detail": blocker_detail[:300],
            "latest_difficulty": (
                {
                    "assignment_title": difficulty.get("title"),
                    "status": difficulty.get("status"),
                    "code": difficulty.get("blocker_code") or difficulty.get("end_reason"),
                    "detail": str(difficulty.get("blocker_detail") or "")[:300],
                    "exit_code": difficulty.get("exit_code"),
                    "at": difficulty.get("at"),
                }
                if difficulty
                else None
            ),
            "next_action": next_action,
            "scheduled_restart_at": restart_at,
            "queued_count": len(waiting),
            "usage": {
                "allowed": usage.get("allowed"),
                "reason": usage.get("reason"),
                "measurement_quality": usage.get("measurement_quality", "unavailable"),
                "telemetry_source": usage.get("telemetry_source"),
                "daily_used": usage.get("daily_used"),
                "daily_limit": usage.get("daily_limit"),
                "daily_allocation_pct": usage.get("daily_allocation_pct"),
                "effective_daily_pct": usage.get("effective_daily_pct"),
                "unit": usage.get("unit", "tokens"),
            },
        }

    # ------------------------------------------------------------------
    # Desktop Session Integration, Structured Events & Safe Handover
    # ------------------------------------------------------------------
    def record_execution_events(
        self,
        actor: Actor,
        *,
        assignment_id: str,
        events: list[dict[str, Any]],
        session_id: str = "",
        execution_id: str | None = None,
    ) -> dict[str, Any]:
        from .desktop_sessions import sanitize_session_id

        clean_sid = sanitize_session_id(session_id)
        now = utc_now_iso()
        inserted = 0
        with self.db.write_tx() as conn:
            asg = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not asg:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            if not actor.is_owner and str(asg["target_agent_id"]) != actor.actor_id:
                raise HubError("Only the assigned agent or owner can record execution events.", status_code=403, code="forbidden")
            exec_id = execution_id or asg["current_execution_id"]
            if clean_sid and exec_id:
                conn.execute(
                    "UPDATE executions SET cli_session_id = ? WHERE id = ?",
                    (clean_sid, exec_id),
                )
            for ev in events[:100]:
                if not isinstance(ev, dict):
                    continue
                kind = str(ev.get("event_kind") or "progress")[:64]
                summary = str(ev.get("summary") or "")[:400]
                details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
                SecretGuard.assert_clean_value([kind, summary])
                ev_id = f"xev_{uuid.uuid4().hex[:14]}"
                conn.execute(
                    """
                    INSERT INTO execution_events (
                        id, assignment_id, execution_id, agent_id, session_id,
                        event_kind, summary, details_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev_id,
                        assignment_id,
                        exec_id,
                        str(asg["target_agent_id"]),
                        clean_sid,
                        kind,
                        summary,
                        json.dumps(details, ensure_ascii=False),
                        now,
                    ),
                )
                inserted += 1
        return {"assignment_id": assignment_id, "session_id": clean_sid, "recorded": inserted}

    def get_assignment_session_activity(
        self, actor: Actor, assignment_id: str, *, limit: int = 40
    ) -> dict[str, Any]:
        from .desktop_sessions import build_handover_descriptor, inspect_desktop_capabilities

        with self.db.read() as conn:
            asg = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not asg:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            if not actor.is_owner:
                self._assert_project_access(conn, actor, str(asg["project_id"]), require_create=False)
            proj = conn.execute("SELECT slug, repo_path FROM projects WHERE id = ?", (asg["project_id"],)).fetchone()
            ag = conn.execute("SELECT name, display_name, adapter_type FROM agents WHERE id = ?", (asg["target_agent_id"],)).fetchone()
            exec_row = conn.execute(
                """
                SELECT id, cli_session_id, stage, status, started_at, ended_at
                FROM executions
                WHERE assignment_id = ?
                ORDER BY started_at DESC
                LIMIT 1
                """,
                (assignment_id,),
            ).fetchone()
            ev_rows = conn.execute(
                """
                SELECT id, execution_id, session_id, event_kind, summary, details_json, created_at
                FROM execution_events
                WHERE assignment_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (assignment_id, max(1, min(int(limit), 100))),
            ).fetchall()

        events = [
            {
                "id": r["id"],
                "execution_id": r["execution_id"],
                "session_id": r["session_id"],
                "event_kind": r["event_kind"],
                "summary": r["summary"],
                "details": _parse_json(r["details_json"], {}),
                "created_at": r["created_at"],
            }
            for r in reversed(ev_rows)
        ]
        session_id = str(exec_row["cli_session_id"] or "") if exec_row else ""
        if not session_id:
            for ev in reversed(events):
                if ev.get("session_id"):
                    session_id = str(ev["session_id"])
                    break
        permission_requests = [ev for ev in events if ev["event_kind"] == "permission_request"]
        adapter_type = str(ag["adapter_type"]) if ag else "simulated"
        workdir = str(proj["repo_path"]) if proj else ""
        caps = inspect_desktop_capabilities()
        handover = build_handover_descriptor(adapter_type, session_id, workdir, capabilities=caps)
        return {
            "assignment_id": assignment_id,
            "project_slug": str(proj["slug"]) if proj else "",
            "agent_name": str(ag["name"]) if ag else "",
            "adapter_type": adapter_type,
            "status": str(asg["status"]),
            "session_id": session_id,
            "execution": dict(exec_row) if exec_row else None,
            "events": events,
            "permission_requests": permission_requests,
            "handover": handover,
        }

    def request_manual_handover(
        self, actor: Actor, *, assignment_id: str, note: str = ""
    ) -> dict[str, Any]:
        """Pause automated retries on an assignment and return verified desktop/CLI manual handover info."""
        if not actor.is_owner:
            raise HubError("Only the owner can initiate manual handover.", status_code=403, code="forbidden")
        SecretGuard.assert_clean_value([note])
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            self._assert_handover_access(conn, actor)
            asg = conn.execute("SELECT * FROM assignments WHERE id = ?", (assignment_id,)).fetchone()
            if not asg:
                raise HubError("Assignment not found.", status_code=404, code="not_found")
            is_terminal = str(asg["status"]) in TERMINAL_STATUSES or asg["approval_status"] == "rejected"
            # A legacy pending task may lack the matching approval metadata. Keep it gated when paused.
            if asg["status"] in ("pending_approval", "waiting_for_approval") and not is_terminal:
                conn.execute(
                    "UPDATE assignments SET requires_owner_approval = 1, approval_status = 'pending' WHERE id = ?",
                    (assignment_id,),
                )
            conn.execute(
                """
                UPDATE assignments
                SET status = CASE WHEN ? THEN status ELSE 'paused' END,
                    claimed_by_worker_id = CASE WHEN ? THEN claimed_by_worker_id ELSE NULL END,
                    claim_lease_expires_at = CASE WHEN ? THEN claim_lease_expires_at ELSE NULL END,
                    lease_epoch = COALESCE(lease_epoch, 0) + 1,
                    blocker_code = 'manual_handover',
                    blocker_detail = ?,
                    blocker_since = COALESCE(blocker_since, ?),
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    1 if is_terminal else 0,
                    1 if is_terminal else 0,
                    1 if is_terminal else 0,
                    note.strip() or "Owner took manual desktop/CLI handover.",
                    now,
                    now,
                    assignment_id,
                ),
            )
            if not is_terminal:
                conn.execute(
                    """
                    UPDATE executions
                    SET status = 'interrupted', stage = 'manual_handover', ended_at = ?,
                        end_reason = 'manual_handover', blocker_code = 'manual_handover',
                        blocker_detail = ?
                    WHERE assignment_id = ? AND status IN ('starting', 'running')
                    """,
                    (now, note.strip() or "Owner took manual desktop/CLI handover.", assignment_id),
                )
                conn.execute(
                    "UPDATE budget_reservations SET status = 'released', settled_at = ? WHERE assignment_id = ? AND status = 'active'",
                    (now, assignment_id),
                )
            conn.execute(
                """
                INSERT INTO execution_events (
                    id, assignment_id, execution_id, agent_id, session_id,
                    event_kind, summary, details_json, created_at
                ) VALUES (?, ?, ?, ?, '', 'handover_requested', ?, ?, ?)
                """,
                (
                    f"xev_{uuid.uuid4().hex[:14]}",
                    assignment_id,
                    asg["current_execution_id"],
                    str(asg["target_agent_id"]),
                    note.strip() or "Owner requested safe manual handover.",
                    json.dumps({"actor_id": actor.actor_id}, ensure_ascii=False),
                    now,
                ),
            )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action="assignment.manual_handover",
                entity_type="assignment",
                entity_id=assignment_id,
                details={"note": note.strip()},
            )
        return self.get_assignment_session_activity(actor, assignment_id)

    def record_remote_supervisor_heartbeat(
        self,
        actor: Actor,
        *,
        component: str = "supervisor",
        host: str = "",
        pid: int = 0,
        status: str = "running",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Accept authenticated supervisor/watchdog heartbeat from the local Mac worker host."""
        _require_execution_role(actor)
        comp = "watchdog" if component == "watchdog" else "supervisor"
        now = utc_now_iso()
        det = details if isinstance(details, dict) else {}
        with self.db.write_tx(durable=False) as conn:
            conn.execute(
                """
                INSERT INTO supervisor_heartbeats (component, host, pid, status, details_json, last_heartbeat_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(component) DO UPDATE SET
                    host = excluded.host,
                    pid = excluded.pid,
                    status = excluded.status,
                    details_json = excluded.details_json,
                    last_heartbeat_at = excluded.last_heartbeat_at
                """,
                (comp, str(host)[:120], int(pid), str(status)[:32], json.dumps(det, ensure_ascii=False), now),
            )
        if self.mcp_events_manager is not None:
            try:
                self.mcp_events_manager.flush_deliveries(limit=10)
            except Exception:  # noqa: BLE001
                pass
        return {"component": comp, "status": status, "last_heartbeat_at": now}

    def get_supervisor_health_summary(self) -> dict[str, Any]:
        """Lightweight read-only supervisor heartbeat freshness summary for /api/v1/health."""
        now_dt = datetime.now(timezone.utc)
        with self.db.read() as conn:
            row = conn.execute(
                "SELECT last_heartbeat_at, status FROM supervisor_heartbeats WHERE component = 'supervisor'"
            ).fetchone()
        if not row or not row["last_heartbeat_at"]:
            return {
                "supervisor_stale": True,
                "supervisor_heartbeat_age_seconds": None,
                "supervisor_last_heartbeat_at": None,
            }
        age = _age_seconds(row["last_heartbeat_at"], now_dt)
        stale = age is None or age > SUPERVISOR_STALE_AFTER_SECONDS
        return {
            "supervisor_stale": stale,
            "supervisor_heartbeat_age_seconds": age,
            "supervisor_last_heartbeat_at": str(row["last_heartbeat_at"]),
        }

    # ------------------------------------------------------------------
    # Direct Agent Controls & Rich Project / Agent Detail Views
    # ------------------------------------------------------------------
    def control_agent(
        self, actor: Actor, agent_id: str, *, action: str, note: str = ""
    ) -> dict[str, Any]:
        """Real backend Start / Stop / Resume / Restart / Unblock controls for an agent."""
        if not actor.is_owner:
            raise HubError("Only the owner can control agents.", status_code=403, code="forbidden")
        self.assert_passkey_step_up(actor)
        act = str(action or "").strip().lower()
        if act not in ("start", "stop", "resume", "restart", "unblock"):
            raise HubError("action must be one of: start, stop, resume, restart, unblock.")
        SecretGuard.assert_clean_value([note])
        now = utc_now_iso()
        requeued = 0
        with self.db.write_tx() as conn:
            ag = conn.execute("SELECT * FROM agents WHERE id = ?", (agent_id,)).fetchone()
            if not ag:
                raise HubError("Agent not found.", status_code=404, code="not_found")
            if act == "stop":
                conn.execute(
                    "UPDATE agents SET status = 'paused', updated_at = ? WHERE id = ?",
                    (now, agent_id),
                )
                conn.execute(
                    """
                    INSERT INTO control_flags (scope_key, flag_name, value_json, updated_by, updated_at)
                    VALUES (?, 'paused', ?, ?, ?)
                    ON CONFLICT(scope_key) DO UPDATE SET value_json = excluded.value_json, updated_by = excluded.updated_by, updated_at = excluded.updated_at
                    """,
                    (f"agent:{agent_id}:paused", json.dumps({"active": True, "note": note.strip() or "Stopped by owner", "updated_at": now}), actor.actor_id, now),
                )
            else:
                # start / resume / restart / unblock: clear blocks, circuit breakers, safe_stop decisions & requeue held tasks
                new_status = "online" if ag["last_heartbeat_at"] else "idle"
                conn.execute(
                    """
                    UPDATE agents
                    SET status = ?, disabled = 0, consecutive_failures = 0,
                        circuit_open_until = NULL, last_claim_block_reason = '', updated_at = ?
                    WHERE id = ?
                    """,
                    (new_status, now, agent_id),
                )
                conn.execute("DELETE FROM control_flags WHERE scope_key = ?", (f"agent:{agent_id}:paused",))
                conn.execute(
                    "UPDATE usage_decisions SET active = 0 WHERE agent_id = ? AND decision_type = 'safe_stop' AND active = 1",
                    (agent_id,),
                )
                if act in ("unblock", "resume", "start"):
                    cur = conn.execute(
                        """
                        UPDATE assignments
                        SET status = 'queued', blocker_code = '', blocker_detail = '',
                            blocker_since = NULL, next_eligible_at = NULL, updated_at = ?
                        WHERE target_agent_id = ?
                          AND status IN ('paused', 'blocked', 'waiting_for_usage', 'interrupted', 'retrying')
                          AND (COALESCE(blocker_code, '') != 'manual_handover' OR ? = 1)
                        """,
                        (now, agent_id, 1 if act == "unblock" else 0),
                    )
                    requeued = cur.rowcount
                    if act == "unblock":
                        conn.execute(
                            "DELETE FROM control_flags WHERE scope_key LIKE 'assignment:%:paused' AND EXISTS ("
                            "SELECT 1 FROM assignments a WHERE a.target_agent_id = ? AND scope_key = 'assignment:' || a.id || ':paused')",
                            (agent_id,),
                        )
            record_audit(
                conn,
                actor_type=actor.actor_type,
                actor_id=actor.actor_id,
                action=f"agent.{act}",
                entity_type="agent",
                entity_id=agent_id,
                details={"note": note.strip(), "requeued_tasks": requeued},
            )
        return self.get_agent_details(actor, agent_id)

    def get_project_details(self, actor: Actor, project_id: str) -> dict[str, Any]:
        """Complete live project details: assigned agents, active & completed tasks, blockers, reports, activity."""
        with self.db.read() as conn:
            proj_row = self._assert_project_access(conn, actor, project_id, require_create=False)
            proj = _redact_project_for(actor, _row_to_project(proj_row))
            assigned_ids = {
                str(r["agent_id"])
                for r in conn.execute("SELECT agent_id FROM project_agents WHERE project_id = ?", (project_id,)).fetchall()
            }
        st = self.get_supervisor_status(actor)
        monitor = [m for m in st.get("agent_monitor", []) if str(m.get("agent_id")) in assigned_ids]
        tasks = self.list_assignments(actor, project_id=project_id)
        active_tasks = [t for t in tasks if t["status"] not in ("completed", "cancelled", "failed")]
        completed_tasks = [t for t in tasks if t["status"] in ("completed", "cancelled", "failed")]
        blockers = [t for t in active_tasks if t.get("blocker_code") or t["status"] in ("blocked", "paused", "interrupted", "waiting_for_permission")]
        reports = [r for r in self.list_reports(actor) if any(t["id"] == r.get("assignment_id") for t in tasks)][:25]
        timeline = [ev for ev in st.get("timeline", []) if not ev.get("assignment_id") or any(t["id"] == ev.get("assignment_id") for t in tasks)][:30]
        return {
            "project": proj,
            "agents": monitor,
            "active_tasks": active_tasks,
            "completed_tasks": completed_tasks[:25],
            "blockers": blockers,
            "reports": reports,
            "recent_activity": timeline,
        }

    def get_agent_details(self, actor: Actor, agent_id: str) -> dict[str, Any]:
        """Complete live agent details: connection, current task, project, activity, blocker, heartbeat, usage, desktop."""
        from .desktop_sessions import inspect_desktop_capabilities

        st = self.get_supervisor_status(actor)
        mon = next((m for m in st.get("agent_monitor", []) if str(m.get("agent_id")) == agent_id), None)
        ag = next((a for a in st.get("agents", []) if str(a.get("id")) == agent_id), None)
        if not ag:
            raise HubError("Agent not found.", status_code=404, code="not_found")
        with self.db.read() as conn:
            proj_rows = conn.execute(
                "SELECT p.id, p.slug, p.name FROM projects p JOIN project_agents pa ON pa.project_id = p.id WHERE pa.agent_id = ?",
                (agent_id,),
            ).fetchall()
        tasks = [t for t in st.get("assignments", []) if t.get("target_agent_id") == agent_id]
        caps = inspect_desktop_capabilities()
        return {
            "agent": ag,
            "monitor": mon,
            "projects": [dict(r) for r in proj_rows],
            "tasks": tasks[:20],
            "usage": ag.get("usage_status", {}),
            "desktop": caps.get(str(ag.get("adapter_type") or ""), None),
        }
