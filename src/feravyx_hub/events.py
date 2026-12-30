"""Durable, scoped event feed, read by MCP clients via a cursor.

Every lifecycle transition the owner should know about is already written once to `outbox_events`
(deduplicated). This module exposes that table:

* as a per-identity feed with a monotonically increasing integer cursor (SQLite rowid), so each ChatGPT
  conversation/planner identity reads only events of its own projects and never misses or repeats one.
"""

from __future__ import annotations

from typing import Any

from .services import Actor, HubService


def list_events(svc: HubService, actor: Actor, *, after_cursor: int = 0, limit: int = 50) -> dict[str, Any]:
    """Return events newer than `after_cursor` that this identity may see, oldest first."""
    limit = max(1, min(int(limit), 200))
    after_cursor = max(0, int(after_cursor))
    with svc.db.read() as conn:
        rows = conn.execute(
            """
            SELECT o.rowid AS cursor, o.id, o.entity_type, o.entity_id, o.event_type, o.title, o.body_markdown,
                   o.severity, o.created_at, a.project_id AS project_id
            FROM outbox_events o
            LEFT JOIN assignments a ON o.entity_type = 'assignment' AND a.id = o.entity_id
            WHERE o.rowid > ?
              AND (
                ? = 1
                OR (o.entity_type = 'assignment' AND a.project_id IN
                      (SELECT project_id FROM project_agents WHERE agent_id = ?))
                OR (o.entity_type = 'agent' AND o.entity_id IN
                      (SELECT pa2.agent_id FROM project_agents pa2 WHERE pa2.project_id IN
                          (SELECT project_id FROM project_agents WHERE agent_id = ?)))
              )
            ORDER BY o.rowid ASC
            LIMIT ?
            """,
            (after_cursor, 1 if actor.is_owner else 0, actor.actor_id, actor.actor_id, limit),
        ).fetchall()
        latest = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM outbox_events").fetchone()[0]
    events = [
        {
            "cursor": int(r["cursor"]),
            "event_id": r["id"],
            "event_type": r["event_type"],
            "severity": r["severity"],
            "entity_type": r["entity_type"],
            "entity_id": r["entity_id"],
            "project_id": r["project_id"],
            "title": r["title"],
            "detail": str(r["body_markdown"] or "")[:600],
            "owner_intervention_required": _needs_owner(str(r["event_type"])),
            "created_at": r["created_at"],
        }
        for r in rows
    ]
    next_cursor = events[-1]["cursor"] if events else after_cursor
    return {
        "events": events,
        "next_cursor": next_cursor,
        # When fewer than `limit` events came back, the caller is up to date at `next_cursor`.
        "more_available": len(events) == limit and next_cursor < int(latest),
    }


def _needs_owner(event_type: str) -> bool:
    return any(
        k in event_type
        for k in (
            "blocked", "waiting_for_permission", "partial", "interrupted", "pending_approval",
            "usage.", "circuit", "stale", "disk_low",
        )
    )
