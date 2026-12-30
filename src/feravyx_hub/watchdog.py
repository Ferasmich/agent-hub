"""Independent stateless watchdog checking Hub health and Supervisor heartbeat."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from .config import HubConfig
from .db import Database, utc_now_iso
from .lifecycle import emit_outbox_event
from .notifier import OutboxNotifier


def _fetch_hub_health(hub_url: str) -> tuple[bool, dict[str, Any]]:
    try:
        with urllib.request.urlopen(f"{hub_url.rstrip('/')}/api/v1/health", timeout=5) as resp:
            if int(resp.status) != 200:
                return False, {}
            raw = resp.read(8192).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {}
            return True, (parsed if isinstance(parsed, dict) else {})
    except (urllib.error.URLError, OSError):
        return False, {}


def _default_health_check(hub_url: str) -> bool:
    ok, _ = _fetch_hub_health(hub_url)
    return ok


def _default_kickstart(label: str) -> bool:
    uid = os.getuid()
    try:
        res = subprocess.run(
            ["launchctl", "kickstart", "-k", f"gui/{uid}/{label}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode == 0:
            return True
        # If the service is unloaded, bootstrap it directly from ~/Library/LaunchAgents/<label>.plist
        from pathlib import Path

        plist = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
        if plist.is_file():
            boot = subprocess.run(
                ["launchctl", "bootstrap", f"gui/{uid}", str(plist)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return boot.returncode == 0
        return False
    except OSError:
        return False


@dataclass
class WatchdogReport:
    hub_healthy: bool
    supervisor_healthy: bool
    actions_taken: list[str]


def run_watchdog_check(
    config: HubConfig,
    *,
    hub_url: str = "http://127.0.0.1:8765",
    max_heartbeat_age_seconds: int = 60,
    health_check_fn: Callable[[str], bool] | None = None,
    kickstart_fn: Callable[[str], bool] | None = None,
    enable_macos_notifications: bool = False,
) -> WatchdogReport:
    db = Database(config.db_path)
    kickstart = kickstart_fn or _default_kickstart
    actions: list[str] = []

    hub_health_payload: dict[str, Any] = {}
    if health_check_fn is not None:
        hub_ok = health_check_fn(hub_url)
    else:
        hub_ok, hub_health_payload = _fetch_hub_health(hub_url)
    is_local_hub = hub_url.startswith(("http://127.0.0.1", "http://localhost"))
    if not hub_ok:
        if is_local_hub:
            if kickstart("com.feravyx.hub"):
                actions.append("kickstart:com.feravyx.hub")
            else:
                actions.append("kickstart_failed:com.feravyx.hub")
        else:
            actions.append("remote_hub_unreachable")

    alive_file = config.data_dir / "supervisor.alive"
    sup_ok = False
    if alive_file.exists():
        age = time.time() - alive_file.stat().st_mtime
        sup_ok = age <= max_heartbeat_age_seconds
    if hub_ok and not is_local_hub and hub_health_payload.get("supervisor_stale") is True:
        sup_ok = False
        actions.append("remote_supervisor_stale")
    if not sup_ok:
        if kickstart("com.feravyx.supervisor"):
            actions.append("kickstart:com.feravyx.supervisor")
        else:
            actions.append("kickstart_failed:com.feravyx.supervisor")

    # In cloud mode, also verify com.feravyx.workers LaunchAgent is loaded/running and recover if crashed
    if not is_local_hub and kickstart_fn is None:
        try:
            uid = os.getuid()
            chk = subprocess.run(
                ["launchctl", "print", f"gui/{uid}/com.feravyx.workers"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if chk.returncode == 0 and "state = running" not in chk.stdout:
                if kickstart("com.feravyx.workers"):
                    actions.append("kickstart:com.feravyx.workers")
        except OSError:
            pass

    now_iso = utc_now_iso()
    with db.write_tx() as conn:
        conn.execute(
            """
            INSERT INTO supervisor_heartbeats (component, host, pid, status, details_json, last_heartbeat_at)
            VALUES ('watchdog', ?, ?, 'ok', ?, ?)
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
                json.dumps({"hub_healthy": hub_ok, "supervisor_healthy": sup_ok, "actions": actions}),
                now_iso,
            ),
        )
        if actions:
            emit_outbox_event(
                conn,
                dedup_key=f"watchdog:repair:{now_iso[:16]}:{','.join(actions)}",
                entity_type="system",
                entity_id="watchdog",
                event_type="watchdog.repair",
                title="FERAVYX Watchdog triggered recovery",
                body_markdown=f"Hub healthy: `{hub_ok}`, Supervisor healthy: `{sup_ok}`. Actions: `{', '.join(actions)}`.",
                severity="warning",
            )
    OutboxNotifier(db, enable_macos=enable_macos_notifications).flush_pending()
    return WatchdogReport(hub_healthy=hub_ok, supervisor_healthy=sup_ok, actions_taken=actions)
