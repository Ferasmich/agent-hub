"""SQLite storage layer with WAL mode, foreign keys, migrations, and atomic transaction helpers."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS owners (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    totp_secret TEXT NOT NULL DEFAULT '',
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    repo_path TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    adapter_type TEXT NOT NULL,
    execution_mode TEXT NOT NULL DEFAULT 'simulated',
    verified_live INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'offline',
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    can_create_assignments INTEGER NOT NULL DEFAULT 1,
    allowed_actions_json TEXT NOT NULL DEFAULT '["create_assignment","submit_report","notify"]',
    token_hash TEXT NOT NULL UNIQUE,
    token_expires_at TEXT,
    disabled INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    last_heartbeat_at TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project_agents (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'contributor',
    can_create_assignments INTEGER NOT NULL DEFAULT 1,
    added_at TEXT NOT NULL,
    PRIMARY KEY (project_id, agent_id)
);

CREATE TABLE IF NOT EXISTS prompts (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    body_markdown TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    tags_json TEXT NOT NULL DEFAULT '[]',
    created_by_type TEXT NOT NULL,
    created_by_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assignments (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    prompt_id TEXT REFERENCES prompts(id) ON DELETE SET NULL,
    prompt_markdown TEXT NOT NULL,
    created_by_type TEXT NOT NULL,
    created_by_id TEXT NOT NULL,
    target_agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
    status TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 50,
    idempotency_key TEXT,
    content_fingerprint TEXT NOT NULL,
    parent_assignment_id TEXT REFERENCES assignments(id) ON DELETE SET NULL,
    chain_root_id TEXT NOT NULL,
    chain_depth INTEGER NOT NULL DEFAULT 0,
    review_round INTEGER NOT NULL DEFAULT 0,
    is_review_task INTEGER NOT NULL DEFAULT 0,
    risk_flags_json TEXT NOT NULL DEFAULT '[]',
    requires_owner_approval INTEGER NOT NULL DEFAULT 0,
    approval_status TEXT NOT NULL DEFAULT 'not_required',
    approved_by TEXT,
    approved_at TEXT,
    approval_note TEXT NOT NULL DEFAULT '',
    max_retries INTEGER NOT NULL DEFAULT 2,
    retry_count INTEGER NOT NULL DEFAULT 0,
    next_eligible_at TEXT,
    claimed_by_worker_id TEXT,
    claim_lease_expires_at TEXT,
    started_at TEXT,
    completed_at TEXT,
    cancelled_at TEXT,
    cancellation_reason TEXT NOT NULL DEFAULT '',
    source_bridge TEXT NOT NULL DEFAULT '',
    source_event_ref TEXT NOT NULL DEFAULT '',
    notify_on_complete_json TEXT NOT NULL DEFAULT '{}',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_assignments_project_idem
    ON assignments(project_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_assignments_target_status
    ON assignments(target_agent_id, status, priority DESC, created_at ASC);

CREATE TABLE IF NOT EXISTS assignment_dependencies (
    assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    depends_on_assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    PRIMARY KEY (assignment_id, depends_on_assignment_id)
);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    author_type TEXT NOT NULL,
    author_id TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    markdown_body TEXT NOT NULL,
    git_ref_json TEXT NOT NULL DEFAULT '{}',
    structured_result_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_files (
    id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    original_filename TEXT NOT NULL,
    stored_relpath TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256_hex TEXT NOT NULL,
    uploaded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    assignment_id TEXT REFERENCES assignments(id) ON DELETE SET NULL,
    report_id TEXT REFERENCES reports(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    body_markdown TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    recipient_type TEXT NOT NULL,
    recipient_agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
    source_actor_type TEXT NOT NULL,
    source_actor_id TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id TEXT PRIMARY KEY,
    notification_id TEXT NOT NULL REFERENCES notifications(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    recipient_key TEXT NOT NULL,
    status TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_retry_at TEXT,
    idempotency_key TEXT,
    external_ref TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    delivered_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usage_policies (
    agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    metering_mode TEXT NOT NULL DEFAULT 'metered',
    weekly_quota_limit REAL,
    daily_allocation_pct REAL NOT NULL DEFAULT 12.0,
    unit TEXT NOT NULL DEFAULT 'tokens',
    telemetry_source TEXT NOT NULL DEFAULT 'unknown',
    telemetry_stale_after_seconds INTEGER NOT NULL DEFAULT 3600,
    last_verified_at TEXT,
    baseline_weekly_used REAL NOT NULL DEFAULT 0.0,
    baseline_daily_used REAL NOT NULL DEFAULT 0.0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS usage_events (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    assignment_id TEXT REFERENCES assignments(id) ON DELETE SET NULL,
    units_used REAL NOT NULL,
    unit TEXT NOT NULL DEFAULT 'tokens',
    source TEXT NOT NULL DEFAULT 'worker',
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    timestamp TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS executions (
    id TEXT PRIMARY KEY,
    assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    attempt_no INTEGER NOT NULL DEFAULT 1,
    lease_epoch INTEGER NOT NULL DEFAULT 1,
    worker_id TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    pid INTEGER,
    pgid INTEGER,
    proc_start_time TEXT NOT NULL DEFAULT '',
    adapter TEXT NOT NULL DEFAULT '',
    cli_session_id TEXT NOT NULL DEFAULT '',
    stage TEXT NOT NULL DEFAULT 'starting',
    status TEXT NOT NULL DEFAULT 'starting',
    started_at TEXT NOT NULL,
    last_activity_at TEXT NOT NULL,
    deadline_at TEXT,
    ended_at TEXT,
    exit_code INTEGER,
    end_reason TEXT NOT NULL DEFAULT '',
    reserved_units REAL NOT NULL DEFAULT 0.0,
    usage_units REAL NOT NULL DEFAULT 0.0,
    usage_measured INTEGER NOT NULL DEFAULT 0,
    blocker_code TEXT NOT NULL DEFAULT '',
    blocker_detail TEXT NOT NULL DEFAULT '',
    checkpoint_ref TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_executions_assignment ON executions(assignment_id, attempt_no DESC);
CREATE INDEX IF NOT EXISTS idx_executions_status ON executions(status, started_at DESC);

CREATE TABLE IF NOT EXISTS progress_events (
    id TEXT PRIMARY KEY,
    execution_id TEXT NOT NULL REFERENCES executions(id) ON DELETE CASCADE,
    assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    source TEXT NOT NULL DEFAULT 'observed',
    stage TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    metrics_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_progress_execution ON progress_events(execution_id, created_at DESC);

CREATE TABLE IF NOT EXISTS budget_reservations (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    execution_id TEXT,
    reserved_units REAL NOT NULL DEFAULT 0.0,
    unit TEXT NOT NULL DEFAULT 'tokens',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    settled_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_reservations_agent_status ON budget_reservations(agent_id, status);

CREATE TABLE IF NOT EXISTS usage_decisions (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    decision_type TEXT NOT NULL,
    authorized_daily_pct REAL,
    bonus_units REAL NOT NULL DEFAULT 0.0,
    window_expires_at TEXT,
    note TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_usage_decisions_agent ON usage_decisions(agent_id, active, created_at DESC);

CREATE TABLE IF NOT EXISTS outbox_events (
    id TEXT PRIMARY KEY,
    dedup_key TEXT NOT NULL UNIQUE,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    title TEXT NOT NULL,
    body_markdown TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    channels_json TEXT NOT NULL DEFAULT '["hub_inbox","macos"]',
    status TEXT NOT NULL DEFAULT 'pending',
    acknowledged_by TEXT,
    acknowledged_at TEXT,
    created_at TEXT NOT NULL,
    delivered_at TEXT
);

CREATE TABLE IF NOT EXISTS control_flags (
    scope_key TEXT PRIMARY KEY,
    flag_name TEXT NOT NULL,
    value_json TEXT NOT NULL DEFAULT '{}',
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    scope_type TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    timezone TEXT NOT NULL DEFAULT 'Europe/Berlin',
    start_hour INTEGER NOT NULL DEFAULT 0,
    end_hour INTEGER NOT NULL DEFAULT 24,
    days_json TEXT NOT NULL DEFAULT '[0,1,2,3,4,5,6]',
    enabled INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL,
    UNIQUE(scope_type, scope_id)
);

CREATE TABLE IF NOT EXISTS supervisor_heartbeats (
    component TEXT PRIMARY KEY,
    host TEXT NOT NULL DEFAULT '',
    pid INTEGER,
    status TEXT NOT NULL DEFAULT 'running',
    details_json TEXT NOT NULL DEFAULT '{}',
    last_heartbeat_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    public_key_cose_b64 TEXT NOT NULL,
    alg INTEGER NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    label TEXT NOT NULL DEFAULT 'Passkey',
    transports_json TEXT NOT NULL DEFAULT '[]',
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL,
    challenge TEXT NOT NULL UNIQUE,
    rp_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL UNIQUE,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL,
    redirect_uris_json TEXT NOT NULL DEFAULT '[]',
    grant_types_json TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]',
    scope TEXT NOT NULL DEFAULT 'mcp:read mcp:write',
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL REFERENCES owners(id) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL DEFAULT 'S256',
    scope TEXT NOT NULL,
    project_ids_json TEXT NOT NULL DEFAULT '[]',
    label TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    token_type TEXT NOT NULL DEFAULT 'access',
    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    scope TEXT NOT NULL,
    project_ids_json TEXT NOT NULL DEFAULT '[]',
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_event_subscriptions (
    id TEXT PRIMARY KEY,
    principal_type TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    event_name TEXT NOT NULL,
    arguments_json TEXT NOT NULL DEFAULT '{}',
    project_id TEXT,
    callback_url TEXT NOT NULL,
    signing_secret TEXT NOT NULL,
    prev_signing_secret TEXT,
    secret_rotated_at TEXT,
    cursor_val INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mcp_evt_sub_event_status
    ON mcp_event_subscriptions(event_name, status);

CREATE TABLE IF NOT EXISTS mcp_event_callback_verifications (
    principal_id TEXT NOT NULL,
    callback_url TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (principal_id, callback_url)
);

CREATE TABLE IF NOT EXISTS mcp_event_deliveries (
    id TEXT PRIMARY KEY,
    subscription_id TEXT NOT NULL REFERENCES mcp_event_subscriptions(id) ON DELETE CASCADE,
    event_id TEXT NOT NULL,
    outbox_event_id TEXT,
    event_name TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TEXT NOT NULL,
    last_http_status INTEGER,
    last_error TEXT NOT NULL DEFAULT '',
    delivered_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(subscription_id, event_id)
);

CREATE INDEX IF NOT EXISTS idx_mcp_evt_deliv_pending
    ON mcp_event_deliveries(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS execution_events (
    id TEXT PRIMARY KEY,
    assignment_id TEXT NOT NULL REFERENCES assignments(id) ON DELETE CASCADE,
    execution_id TEXT,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL DEFAULT '',
    event_kind TEXT NOT NULL,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exec_events_asg
    ON execution_events(assignment_id, created_at);
"""

# Idempotent column upgrades for existing local SQLite databases
_MIGRATIONS: tuple[tuple[str, str, str], ...] = (
    ("owners", "totp_secret", "TEXT NOT NULL DEFAULT ''"),
    ("owners", "mfa_enabled", "INTEGER NOT NULL DEFAULT 0"),
    ("owners", "failed_login_attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("owners", "locked_until", "TEXT"),
    # Project settings: responsible agent, owner/lead instructions, work order, approvals.
    ("projects", "settings_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("agents", "allowed_actions_json", "TEXT NOT NULL DEFAULT '[\"create_assignment\",\"submit_report\",\"notify\"]'"),
    ("agents", "token_expires_at", "TEXT"),
    ("agents", "disabled", "INTEGER NOT NULL DEFAULT 0"),
    ("agents", "revoked_at", "TEXT"),
    ("notification_deliveries", "attempt_count", "INTEGER NOT NULL DEFAULT 0"),
    ("notification_deliveries", "next_retry_at", "TEXT"),
    ("notification_deliveries", "idempotency_key", "TEXT"),
    # C4: conservative limits where provider telemetry is partial or unavailable
    ("usage_policies", "partial_daily_cap_pct", "REAL NOT NULL DEFAULT 6.0"),
    ("usage_policies", "unmeasured_run_charge_pct", "REAL NOT NULL DEFAULT 2.0"),
    ("usage_policies", "fallback_daily_task_cap", "INTEGER NOT NULL DEFAULT 2"),
    ("assignments", "lease_epoch", "INTEGER NOT NULL DEFAULT 0"),
    ("assignments", "not_before", "TEXT"),
    ("assignments", "blocker_code", "TEXT NOT NULL DEFAULT ''"),
    ("assignments", "blocker_detail", "TEXT NOT NULL DEFAULT ''"),
    ("assignments", "blocker_since", "TEXT"),
    ("assignments", "eta_at", "TEXT"),
    ("assignments", "current_execution_id", "TEXT"),
    ("assignments", "current_stage", "TEXT NOT NULL DEFAULT ''"),
    ("agents", "consecutive_failures", "INTEGER NOT NULL DEFAULT 0"),
    ("agents", "circuit_open_until", "TEXT"),
    ("agents", "last_claim_block_reason", "TEXT NOT NULL DEFAULT ''"),
    ("sessions", "passkey_verified_at", "TEXT"),
    ("sessions", "step_up_verified_at", "TEXT"),
    ("sessions", "auth_level", "TEXT NOT NULL DEFAULT 'password_only'"),
)


class Database:
    """Thin SQLite wrapper providing WAL connections, immediate write locks, and optional durable sync hook."""

    def __init__(self, db_path: Path, *, on_commit: Any = None, on_sync_failure: Any = None) -> None:
        self.db_path = db_path
        self.on_commit = on_commit
        self.on_sync_failure = on_sync_failure
        self._sync_lock = threading.RLock()
        self._sync_dirty = False
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _remove_wal_sidecars(self) -> None:
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{self.db_path}{suffix}")
            try:
                if sidecar.exists():
                    sidecar.unlink()
            except OSError:
                pass

    def _snapshot_to(self, target_path: Path) -> None:
        src = sqlite3.connect(str(self.db_path), timeout=10.0)
        dst = sqlite3.connect(str(target_path), timeout=10.0)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()

    def _restore_snapshot(self, backup_path: Path) -> None:
        self._remove_wal_sidecars()
        backup_path.replace(self.db_path)
        self._remove_wal_sidecars()

    def _ensure_reconciled_locked(self) -> None:
        if not self._sync_dirty:
            return
        if self.on_sync_failure is None:
            raise RuntimeError("Database state is unverified after sync failure; refusing stale read.")
        try:
            self._remove_wal_sidecars()
            self.on_sync_failure(self.db_path)
            self._remove_wal_sidecars()
            self._sync_dirty = False
        except Exception as exc:
            raise RuntimeError("Failed to reconcile database state after sync failure; refusing stale read.") from exc

    def init_schema(self) -> None:
        conn = self.connect()
        try:
            conn.executescript(SCHEMA_SQL)
            for table, col, col_def in _MIGRATIONS:
                existing_cols = {
                    str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()
                }
                if col not in existing_cols:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_deliveries_idem "
                "ON notification_deliveries(idempotency_key) WHERE idempotency_key IS NOT NULL"
            )
        finally:
            conn.close()

    @contextmanager
    def read(self) -> Iterator[sqlite3.Connection]:
        # Only serialize reads on _sync_lock when a previous durable sync failed and requires reconciliation.
        # Under SQLite WAL, normal reads run lock-free concurrently with writers (~1ms, never blocked by GCS).
        if self._sync_dirty:
            with self._sync_lock:
                self._ensure_reconciled_locked()
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def write_tx(self, *, durable: bool = True) -> Iterator[sqlite3.Connection]:
        if (not durable or self.on_commit is None) and not self._sync_dirty:
            conn = self.connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            return

        with self._sync_lock:
            self._ensure_reconciled_locked()
            precommit_path = self.db_path.with_suffix(".db.precommit")
            self._snapshot_to(precommit_path)
            conn = self.connect()
            committed = False
            changed = False
            try:
                conn.execute("BEGIN IMMEDIATE")
                before = conn.total_changes
                yield conn
                changed = conn.total_changes != before
                conn.execute("COMMIT")
                committed = True
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
                if not committed and precommit_path.exists():
                    try:
                        precommit_path.unlink()
                    except OSError:
                        pass

            # Nothing changed (for example a status check that found nothing stale): skip the cloud upload,
            # which is slow and rate-limited per object.
            if committed and changed and self.on_commit is not None:
                try:
                    self.on_commit(self.db_path)
                except Exception:
                    # Roll back unpublished local mutation immediately
                    if precommit_path.exists():
                        self._restore_snapshot(precommit_path)
                    # Attempt authoritative reconciliation if configured; otherwise mark dirty to block stale reads
                    if self.on_sync_failure is not None:
                        try:
                            self._remove_wal_sidecars()
                            self.on_sync_failure(self.db_path)
                            self._remove_wal_sidecars()
                            self._sync_dirty = False
                        except Exception:
                            self._sync_dirty = True
                    else:
                        self._sync_dirty = True
                    raise
                finally:
                    if precommit_path.exists():
                        try:
                            precommit_path.unlink()
                        except OSError:
                            pass
            elif precommit_path.exists():
                try:
                    precommit_path.unlink()
                except OSError:
                    pass
