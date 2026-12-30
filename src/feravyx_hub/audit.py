"""Append-only hash-chained audit log for tamper-evident history."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from typing import Any

from .db import utc_now_iso

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    timestamp: str,
    actor_type: str,
    actor_id: str,
    action: str,
    entity_type: str,
    entity_id: str,
    details_json: str,
) -> str:
    material = "|".join(
        [prev_hash, timestamp, actor_type, actor_id, action, entity_type, entity_id, details_json]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def record_audit(
    conn: sqlite3.Connection,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    entity_type: str,
    entity_id: str,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    row = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1").fetchone()
    prev_hash = str(row["entry_hash"]) if row else GENESIS_HASH
    ts = utc_now_iso()
    entry_id = f"aud_{uuid.uuid4().hex[:16]}"
    details_json = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
    entry_hash = _compute_entry_hash(
        prev_hash, ts, actor_type, actor_id, action, entity_type, entity_id, details_json
    )
    conn.execute(
        """
        INSERT INTO audit_logs (
            id, timestamp, actor_type, actor_id, action, entity_type, entity_id,
            details_json, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry_id,
            ts,
            actor_type,
            actor_id,
            action,
            entity_type,
            entity_id,
            details_json,
            prev_hash,
            entry_hash,
        ),
    )
    return {
        "id": entry_id,
        "timestamp": ts,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "entity_type": entity_type,
        "entity_id": entity_id,
        "details": details or {},
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def verify_audit_chain(conn: sqlite3.Connection) -> tuple[bool, int, str | None]:
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq ASC").fetchall()
    expected_prev = GENESIS_HASH
    for idx, row in enumerate(rows, start=1):
        if row["prev_hash"] != expected_prev:
            return False, idx - 1, f"Broken prev_hash link at seq={row['seq']}"
        recomputed = _compute_entry_hash(
            row["prev_hash"],
            row["timestamp"],
            row["actor_type"],
            row["actor_id"],
            row["action"],
            row["entity_type"],
            row["entity_id"],
            row["details_json"],
        )
        if recomputed != row["entry_hash"]:
            return False, idx - 1, f"Tampered entry_hash at seq={row['seq']}"
        expected_prev = row["entry_hash"]
    return True, len(rows), None
