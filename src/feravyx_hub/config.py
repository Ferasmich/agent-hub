"""Local-first configuration for FERAVYX Agent Hub."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class HubConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    allow_non_loopback: bool = False
    base_path: str = ""  # e.g. "/agenthub" when hosted at https://feravyx.com/agenthub
    public_origin: str = ""  # e.g. "https://feravyx.com"
    webauthn_rp_id: str = "localhost"
    webauthn_rp_name: str = "FERAVYX Agent Hub"
    require_passkey_auth: bool = False  # Always True in cloud deployment or once passkey enrolled
    step_up_ttl_seconds: int = 7 * 24 * 3600  # 7-day authenticated passkey session (no short-lived step-up friction)
    gcs_state_bucket: str = ""
    gcs_state_object: str = "agenthub/hub.db"
    data_dir: Path = field(default_factory=lambda: Path("./data"))
    session_ttl_seconds: int = 7 * 24 * 3600  # 7-day secure passkey session
    claim_lease_seconds: int = 300
    lease_renew_interval_seconds: int = 60
    heartbeat_timeout_seconds: int = 120
    max_upload_bytes: int = 10 * 1024 * 1024  # 10 MB per report file
    max_agent_timeout_seconds: int = 600
    default_agent_token_ttl_days: int = 30
    login_max_attempts: int = 5
    login_lockout_seconds: int = 300
    max_chain_depth: int = 6
    max_review_rounds: int = 2
    max_ping_pong_hops: int = 3
    max_project_agent_hops_window: int = 4
    project_loop_window_seconds: int = 1800
    default_daily_allocation_pct: float = 12.0
    dedup_window_seconds: int = 300
    extra_adapters: tuple[str, ...] = ()

    @property
    def db_path(self) -> Path:
        return self.data_dir / "hub.db"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @classmethod
    def from_env(cls, data_dir: Path | None = None) -> HubConfig:
        base_dir = data_dir or Path(os.environ.get("FERAVYX_HUB_DATA_DIR", "./data"))
        extra_raw = os.environ.get("FERAVYX_EXTRA_ADAPTERS", "").strip()
        extra = tuple(x.strip() for x in extra_raw.split(",") if x.strip())
        base_path = os.environ.get("FERAVYX_BASE_PATH", "").strip().rstrip("/")
        public_origin = os.environ.get("FERAVYX_PUBLIC_ORIGIN", "").strip().rstrip("/")
        rp_id = os.environ.get("FERAVYX_WEBAUTHN_RP_ID", "").strip()
        if not rp_id:
            if public_origin.startswith("https://"):
                rp_id = public_origin.removeprefix("https://").split("/")[0].split(":")[0]
            else:
                rp_id = "localhost"
        req_pk = os.environ.get("FERAVYX_REQUIRE_PASSKEY", "").strip().lower() in ("1", "true", "yes")
        if public_origin or base_path:
            req_pk = True
        return cls(
            host=os.environ.get("FERAVYX_HUB_HOST", "127.0.0.1"),
            port=int(os.environ.get("FERAVYX_HUB_PORT", os.environ.get("PORT", "8765"))),
            allow_non_loopback=os.environ.get("FERAVYX_ALLOW_NON_LOOPBACK", "").strip().lower() in ("1", "true", "yes") or bool(os.environ.get("K_SERVICE")),
            base_path=base_path,
            public_origin=public_origin,
            webauthn_rp_id=rp_id,
            require_passkey_auth=req_pk,
            gcs_state_bucket=os.environ.get("FERAVYX_GCS_STATE_BUCKET", "").strip(),
            gcs_state_object=os.environ.get("FERAVYX_GCS_STATE_OBJECT", "agenthub/hub.db").strip(),
            data_dir=base_dir,
            extra_adapters=extra,
        )
