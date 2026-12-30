"""macOS LaunchAgent plist generator and manager (zero secrets in plist files)."""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from pathlib import Path
from typing import Any

LABELS = ("com.feravyx.hub", "com.feravyx.supervisor", "com.feravyx.watchdog")


def build_launchd_plists(
    *,
    project_root: Path,
    data_dir: Path,
    python_bin: str | None = None,
) -> dict[str, dict[str, Any]]:
    py = python_bin or sys.executable
    logs_dir = data_dir / "logs"
    src_dir = str((project_root / "src").resolve())
    path_env = f"{Path.home()}/.local/bin:{Path.home()}/.gemini/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"

    # Never place tokens or secrets in plist EnvironmentVariables (plists are world-readable).
    base_env = {
        "PYTHONPATH": src_dir,
        "PATH": path_env,
        "FERAVYX_HUB_DATA_DIR": str(data_dir.resolve()),
        "PYTHONUNBUFFERED": "1",
    }

    hub_plist: dict[str, Any] = {
        "Label": "com.feravyx.hub",
        "ProgramArguments": [py, "-m", "feravyx_hub.cli", "serve", "--host", "127.0.0.1", "--port", "8765"],
        "WorkingDirectory": str(project_root.resolve()),
        "EnvironmentVariables": dict(base_env),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 10,
        "ProcessType": "Standard",
        "StandardOutPath": str((logs_dir / "hub.out.log").resolve()),
        "StandardErrorPath": str((logs_dir / "hub.err.log").resolve()),
    }

    sup_plist: dict[str, Any] = {
        "Label": "com.feravyx.supervisor",
        "ProgramArguments": [py, "-m", "feravyx_hub.cli", "supervise", "--interval", "10"],
        "WorkingDirectory": str(project_root.resolve()),
        "EnvironmentVariables": dict(base_env),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 10,
        "ProcessType": "Standard",
        "StandardOutPath": str((logs_dir / "supervisor.out.log").resolve()),
        "StandardErrorPath": str((logs_dir / "supervisor.err.log").resolve()),
    }

    wd_plist: dict[str, Any] = {
        "Label": "com.feravyx.watchdog",
        "ProgramArguments": [py, "-m", "feravyx_hub.cli", "watchdog"],
        "WorkingDirectory": str(project_root.resolve()),
        "EnvironmentVariables": dict(base_env),
        "RunAtLoad": True,
        "StartInterval": 300,
        "ProcessType": "Standard",
        "StandardOutPath": str((logs_dir / "watchdog.out.log").resolve()),
        "StandardErrorPath": str((logs_dir / "watchdog.err.log").resolve()),
    }

    return {
        "com.feravyx.hub": hub_plist,
        "com.feravyx.supervisor": sup_plist,
        "com.feravyx.watchdog": wd_plist,
    }


def build_cloud_launchd_plists(
    *,
    project_root: Path,
    data_dir: Path,
    hub_url: str = "https://feravyx.com/agenthub",
    tokens_file: Path | None = None,
    poll_interval: float = 30.0,
    python_bin: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Build macOS LaunchAgents for Cloud Hub mode (workers + local supervisor + watchdog, zero secrets in plists)."""
    py = python_bin or sys.executable
    logs_dir = data_dir / "logs"
    src_dir = str((project_root / "src").resolve())
    tok_path = str((tokens_file or (project_root / ".hub_state" / "worker_tokens.json")).resolve())
    path_env = f"{Path.home()}/.local/bin:{Path.home()}/.gemini/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
    base_env = {
        "PYTHONPATH": src_dir,
        "PATH": path_env,
        "FERAVYX_HUB_DATA_DIR": str(data_dir.resolve()),
        "PYTHONUNBUFFERED": "1",
    }

    workers_plist: dict[str, Any] = {
        "Label": "com.feravyx.workers",
        "ProgramArguments": [
            py, "-m", "feravyx_hub.cli", "workers-run",
            "--hub-url", hub_url.rstrip("/"),
            "--tokens-file", tok_path,
            "--poll-interval", str(poll_interval),
            "--repo-path", str(project_root.resolve()),
        ],
        "WorkingDirectory": str(project_root.resolve()),
        "EnvironmentVariables": dict(base_env),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 10,
        "ProcessType": "Standard",
        "StandardOutPath": str((logs_dir / "workers.out.log").resolve()),
        "StandardErrorPath": str((logs_dir / "workers.err.log").resolve()),
    }
    sup_plist: dict[str, Any] = {
        "Label": "com.feravyx.supervisor",
        "ProgramArguments": [
            py, "-m", "feravyx_hub.cli", "supervise",
            "--interval", "30",
            "--hub-url", hub_url.rstrip("/"),
            "--tokens-file", tok_path,
        ],
        "WorkingDirectory": str(project_root.resolve()),
        "EnvironmentVariables": dict(base_env),
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 10,
        "ProcessType": "Standard",
        "StandardOutPath": str((logs_dir / "supervisor.out.log").resolve()),
        "StandardErrorPath": str((logs_dir / "supervisor.err.log").resolve()),
    }
    wd_plist: dict[str, Any] = {
        "Label": "com.feravyx.watchdog",
        "ProgramArguments": [
            py, "-m", "feravyx_hub.cli", "watchdog", "--hub-url", hub_url.rstrip("/")
        ],
        "WorkingDirectory": str(project_root.resolve()),
        "EnvironmentVariables": dict(base_env),
        "RunAtLoad": True,
        "StartInterval": 300,
        "ProcessType": "Standard",
        "StandardOutPath": str((logs_dir / "watchdog.out.log").resolve()),
        "StandardErrorPath": str((logs_dir / "watchdog.err.log").resolve()),
    }
    return {
        "com.feravyx.workers": workers_plist,
        "com.feravyx.supervisor": sup_plist,
        "com.feravyx.watchdog": wd_plist,
    }


def render_plists_xml(
    project_root: Path,
    data_dir: Path,
    *,
    mode: str = "local",
    hub_url: str = "https://feravyx.com/agenthub",
    tokens_file: Path | None = None,
) -> dict[str, bytes]:
    if mode == "cloud":
        plists = build_cloud_launchd_plists(
            project_root=project_root, data_dir=data_dir, hub_url=hub_url, tokens_file=tokens_file
        )
    else:
        plists = build_launchd_plists(project_root=project_root, data_dir=data_dir)
    return {label: plistlib.dumps(data, fmt=plistlib.FMT_XML) for label, data in plists.items()}


def install_launchd_plists(
    *,
    project_root: Path,
    data_dir: Path,
    target_dir: Path | None = None,
    dry_run: bool = True,
    mode: str = "local",
    hub_url: str = "https://feravyx.com/agenthub",
    tokens_file: Path | None = None,
) -> dict[str, Any]:
    rendered = render_plists_xml(
        project_root, data_dir, mode=mode, hub_url=hub_url, tokens_file=tokens_file
    )
    out_dir = target_dir or (Path.home() / "Library" / "LaunchAgents")
    result: dict[str, Any] = {"dry_run": dry_run, "mode": mode, "target_dir": str(out_dir), "files": {}}
    if dry_run:
        for label, xml_bytes in rendered.items():
            result["files"][label] = xml_bytes.decode("utf-8")
        return result

    (data_dir / "logs").mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    for label, xml_bytes in rendered.items():
        path = out_dir / f"{label}.plist"
        path.write_bytes(xml_bytes)
        os.chmod(path, 0o644)
        subprocess.run(["plutil", "-lint", str(path)], check=True, capture_output=True)
        result["files"][label] = str(path)
    return result
