"""Durable Google Cloud Storage persistence for SQLite with single-writer generation fencing and backups.

Ensures zero persistent data is stored on ephemeral Cloud Run container filesystems:
- Restores SQLite DB from GCS on startup and records the GCS object generation.
- Uses SQLite's online backup API (`conn.backup`) to create a consistent point-in-time snapshot.
- Uploads snapshots using `ifGenerationMatch=<expected_generation>` so concurrent writers fail closed
  (`ConcurrentWriterError`) instead of silently overwriting each other's state.
- Supports dated versioned backups under `backups/hub-YYYYMMDD-HHMMSS.db`.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .security import open_bearer_request


class ConcurrentWriterError(RuntimeError):
    """Raised when GCS object generation changed (another instance wrote concurrently)."""


@dataclass
class SyncResult:
    generation: int
    bytes_written: int
    object_path: str


def _fetch_gce_metadata_token() -> str:
    req = urllib.request.Request(
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return str(json.loads(resp.read().decode("utf-8"))["access_token"])


def snapshot_sqlite_file(db_path: Path) -> bytes:
    """Create a consistent SQLite snapshot using the built-in online backup API."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=True) as tmp:
        src = sqlite3.connect(str(db_path))
        dst = sqlite3.connect(tmp.name)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        return Path(tmp.name).read_bytes()


class GCSStateStore:
    """Fenced GCS-backed durable state store for single-instance Cloud Run deployments."""

    def __init__(
        self,
        *,
        bucket: str,
        object_name: str = "agenthub/hub.db",
        token_provider: Callable[[], str] | None = None,
        http_request_fn: Callable[[str, str, bytes | None, dict[str, str]], tuple[int, bytes]] | None = None,
    ) -> None:
        self.bucket = bucket.strip()
        self.object_name = object_name.strip().lstrip("/")
        self._get_token = token_provider or _fetch_gce_metadata_token
        self._http = http_request_fn or self._default_http
        self.current_generation: int = 0

    @staticmethod
    def _default_http(
        method: str, url: str, body: bytes | None, headers: dict[str, str]
    ) -> tuple[int, bytes]:
        if not url.startswith("https://storage.googleapis.com/"):
            raise ValueError("Disallowed storage endpoint.")
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with open_bearer_request(req, timeout=30) as resp:
                return int(resp.status), resp.read()
        except urllib.error.HTTPError as exc:
            return int(exc.code), exc.read()

    def restore_to(self, db_path: Path) -> bool:
        """Download durable SQLite DB from GCS on startup. Returns False if object does not exist yet."""
        token = self._get_token()
        enc_obj = urllib.parse.quote(self.object_name, safe="")
        meta_url = f"https://storage.googleapis.com/storage/v1/b/{self.bucket}/o/{enc_obj}"
        status, meta_raw = self._http("GET", meta_url, None, {"Authorization": f"Bearer {token}"})
        if status == 404:
            self.current_generation = 0
            return False
        if status != 200:
            raise RuntimeError(f"GCS metadata fetch failed ({status}): {meta_raw[:200]!r}")
        meta = json.loads(meta_raw.decode("utf-8"))
        gen = int(meta["generation"])

        media_url = f"{meta_url}?alt=media"
        m_status, db_bytes = self._http("GET", media_url, None, {"Authorization": f"Bearer {token}"})
        if m_status != 200:
            raise RuntimeError(f"GCS media download failed ({m_status}).")
        db_path.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{db_path}{suffix}")
            if sidecar.exists():
                sidecar.unlink()
        tmp_path = db_path.with_suffix(".db.restore")
        tmp_path.write_bytes(db_bytes)
        tmp_path.replace(db_path)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{db_path}{suffix}")
            if sidecar.exists():
                sidecar.unlink()
        self.current_generation = gen
        return True

    def sync_from(self, db_path: Path) -> SyncResult:
        """Atomically upload a consistent SQLite snapshot with `ifGenerationMatch` fencing."""
        payload = snapshot_sqlite_file(db_path)
        token = self._get_token()
        enc_obj = urllib.parse.quote(self.object_name, safe="")
        url = (
            f"https://storage.googleapis.com/upload/storage/v1/b/{self.bucket}/o"
            f"?uploadType=media&name={enc_obj}&ifGenerationMatch={self.current_generation}"
        )
        status, raw = self._http(
            "POST",
            url,
            payload,
            {"Authorization": f"Bearer {token}", "Content-Type": "application/x-sqlite3"},
        )
        if status == 412:
            raise ConcurrentWriterError(
                f"GCS generation mismatch (expected {self.current_generation}); concurrent writer detected."
            )
        if status not in (200, 201):
            raise RuntimeError(f"GCS upload failed ({status}): {raw[:200]!r}")
        resp_obj = json.loads(raw.decode("utf-8"))
        self.current_generation = int(resp_obj["generation"])
        return SyncResult(
            generation=self.current_generation,
            bytes_written=len(payload),
            object_path=f"gs://{self.bucket}/{self.object_name}",
        )

    def create_backup(self, db_path: Path) -> SyncResult:
        """Write an immutable dated backup object under `backups/`."""
        payload = snapshot_sqlite_file(db_path)
        token = self._get_token()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        backup_obj = f"agenthub/backups/hub-{stamp}.db"
        enc_obj = urllib.parse.quote(backup_obj, safe="")
        url = (
            f"https://storage.googleapis.com/upload/storage/v1/b/{self.bucket}/o"
            f"?uploadType=media&name={enc_obj}&ifGenerationMatch=0"
        )
        status, raw = self._http(
            "POST",
            url,
            payload,
            {"Authorization": f"Bearer {token}", "Content-Type": "application/x-sqlite3"},
        )
        if status not in (200, 201):
            raise RuntimeError(f"GCS backup failed ({status}): {raw[:200]!r}")
        resp_obj = json.loads(raw.decode("utf-8"))
        return SyncResult(
            generation=int(resp_obj["generation"]),
            bytes_written=len(payload),
            object_path=f"gs://{self.bucket}/{backup_obj}",
        )
