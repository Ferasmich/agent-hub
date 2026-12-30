"""Durable, deduplicated transition notifier (Hub inbox, optional macOS local notification, ack tracking)."""

from __future__ import annotations

import json
import platform
import subprocess
from typing import Any, Callable

from .db import Database, utc_now_iso
from .security import SecretGuard


def _default_macos_notify(title: str, body: str) -> bool:
    if platform.system() != "Darwin":
        return False
    safe_title = title.replace('"', "'")[:120]
    safe_body = body.replace('"', "'").replace("\n", " ")[:240]
    script = f'display notification "{safe_body}" with title "FERAVYX Hub" subtitle "{safe_title}"'
    try:
        subprocess.run(["osascript", "-e", script], check=False, timeout=5, capture_output=True)
        return True
    except OSError:
        return False


class OutboxNotifier:
    """Consumes pending outbox_events with dedup and acknowledgement tracking."""

    def __init__(
        self,
        db: Database,
        *,
        enable_macos: bool = False,
        macos_notify_fn: Callable[[str, str], bool] | None = None,
    ) -> None:
        self.db = db
        self.enable_macos = enable_macos
        self.macos_notify_fn = macos_notify_fn or _default_macos_notify

    def flush_pending(self, limit: int = 50) -> list[dict[str, Any]]:
        delivered: list[dict[str, Any]] = []
        with self.db.write_tx() as conn:
            rows = conn.execute(
                "SELECT * FROM outbox_events WHERE status = 'pending' ORDER BY created_at ASC LIMIT ?",
                (limit,),
            ).fetchall()
            now = utc_now_iso()
            for r in rows:
                title = str(r["title"])
                body = str(r["body_markdown"])
                SecretGuard.assert_clean_value([title, body])
                channels = json.loads(str(r["channels_json"] or '["hub_inbox"]'))
                if self.enable_macos and "macos" in channels:
                    self.macos_notify_fn(title, body)
                conn.execute(
                    "UPDATE outbox_events SET status = 'delivered', delivered_at = ? WHERE id = ?",
                    (now, r["id"]),
                )
                delivered.append(
                    {
                        "id": str(r["id"]),
                        "dedup_key": str(r["dedup_key"]),
                        "event_type": str(r["event_type"]),
                        "title": title,
                        "status": "delivered",
                    }
                )
        return delivered

    def acknowledge(self, event_id: str, owner_id: str) -> dict[str, Any] | None:
        now = utc_now_iso()
        with self.db.write_tx() as conn:
            res = conn.execute(
                "UPDATE outbox_events SET status = 'acknowledged', acknowledged_by = ?, acknowledged_at = ? WHERE id = ?",
                (owner_id, now, event_id),
            )
            if res.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM outbox_events WHERE id = ?", (event_id,)).fetchone()
            return dict(row) if row else None
