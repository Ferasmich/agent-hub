"""Official OpenAI MCP Events implementation (https://developers.openai.com/plugins/build/mcp-events).

Supports:
- Event discovery (`events/list`) with strict `inputSchema` and `payloadSchema`
- Durable, deterministic subscriptions (`events/subscribe`) with canonical JSON args,
  bounded TTL/refresh, secret rotation window, and project-level authorization
- Idempotent unsubscription (`events/unsubscribe`)
- Callback challenge verification (`type: "verification"`) with constant-time compare,
  bounded verification cache, and JSON-RPC error `-32015` (`CallbackEndpointError`)
- SSRF-safe HTTPS delivery: DNS resolution + public-IP validation at connection time,
  pinned IP dialing with preserved TLS SNI/hostname verification, zero redirects, 256 KiB cap
- Standard Webhooks HMAC-SHA256 signing (`webhook-id`, `webhook-timestamp`,
  `webhook-signature`, `X-MCP-Subscription-Id`) with space-separated dual signatures during rotation
- Deduplicated outbound delivery with exponential backoff retry (no retry on 410 / 413)
  and live authorization recheck on every delivery.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import secrets
import socket
import sqlite3
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

from .db import utc_now_iso
from .services import Actor, HubService

MAX_EVENT_PAYLOAD_BYTES = 256 * 1024
DEFAULT_SUBSCRIPTION_TTL_MS = 24 * 60 * 60 * 1000  # 24 hours
MIN_SUBSCRIPTION_TTL_MS = 5 * 60 * 1000  # 5 minutes
MAX_SUBSCRIPTION_TTL_MS = 7 * 24 * 60 * 60 * 1000  # 7 days
CALLBACK_CACHE_TTL_SECONDS = 15 * 60
SECRET_ROTATION_WINDOW_SECONDS = 5 * 60
MAX_RESPONSE_BODY_BYTES = 64 * 1024

TransportFn = Callable[[str, bytes, dict[str, str], float], tuple[int, bytes]]

_BLOCKED_CIDRS = tuple(
    ipaddress.ip_network(c)
    for c in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
    )
)


class MCPEventError(Exception):
    """Structured JSON-RPC error for MCP Events methods."""

    def __init__(self, code: int, message: str, data: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


_PROJECT_AGENT_FILTER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "project": {
            "type": "string",
            "description": "Optional project slug or ID to monitor (must be authorized for this connection).",
        },
        "agent": {
            "type": "string",
            "description": "Optional agent name (e.g. antigravity, codex, claude_01, claude_02) to filter events.",
        },
    },
    "additionalProperties": False,
}

_ASSIGNMENT_PAYLOAD_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "assignment_id": {"type": "string"},
        "project_id": {"type": "string"},
        "project_slug": {"type": "string"},
        "agent_name": {"type": "string"},
        "status": {"type": "string"},
        "title": {"type": "string"},
        "summary": {"type": "string"},
        "report_id": {"type": "string"},
        "owner_intervention_required": {"type": "boolean"},
    },
    "required": [
        "assignment_id",
        "project_id",
        "project_slug",
        "agent_name",
        "status",
        "title",
        "summary",
        "report_id",
        "owner_intervention_required",
    ],
    "additionalProperties": False,
}

_USAGE_PAYLOAD_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "agent_id": {"type": "string"},
        "agent_name": {"type": "string"},
        "project_id": {"type": "string"},
        "project_slug": {"type": "string"},
        "title": {"type": "string"},
        "summary": {"type": "string"},
        "owner_intervention_required": {"type": "boolean"},
    },
    "required": [
        "agent_id",
        "agent_name",
        "project_id",
        "project_slug",
        "title",
        "summary",
        "owner_intervention_required",
    ],
    "additionalProperties": False,
}

MCP_EVENT_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "assignment.completed",
        "description": "Fired when a local coding agent completes an assignment and submits its report.",
        "delivery": ["webhook"],
        "inputSchema": _PROJECT_AGENT_FILTER_SCHEMA,
        "payloadSchema": _ASSIGNMENT_PAYLOAD_SCHEMA,
    },
    {
        "name": "assignment.failed",
        "description": "Fired when an agent assignment fails or is cancelled.",
        "delivery": ["webhook"],
        "inputSchema": _PROJECT_AGENT_FILTER_SCHEMA,
        "payloadSchema": _ASSIGNMENT_PAYLOAD_SCHEMA,
    },
    {
        "name": "assignment.needs_attention",
        "description": "Fired when an assignment is blocked, partial, waiting for permission, or requires owner approval.",
        "delivery": ["webhook"],
        "inputSchema": _PROJECT_AGENT_FILTER_SCHEMA,
        "payloadSchema": _ASSIGNMENT_PAYLOAD_SCHEMA,
    },
    {
        "name": "usage.threshold_reached",
        "description": "Fired when an agent reaches the configured daily usage decision threshold (default 12%).",
        "delivery": ["webhook"],
        "inputSchema": _PROJECT_AGENT_FILTER_SCHEMA,
        "payloadSchema": _USAGE_PAYLOAD_SCHEMA,
    },
]

_EVENT_DEFS_BY_NAME: dict[str, dict[str, Any]] = {d["name"]: d for d in MCP_EVENT_DEFINITIONS}


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def validate_whsec_secret(secret: str) -> bytes:
    """Validate Standard Webhooks `whsec_<base64>` secret (decoded length must be 24-64 bytes)."""
    if not isinstance(secret, str) or not secret.startswith("whsec_"):
        raise MCPEventError(-32602, "delivery.secret must start with 'whsec_'.")
    raw_b64 = secret[6:]
    try:
        key = base64.b64decode(raw_b64, validate=True)
    except Exception as exc:
        raise MCPEventError(-32602, "delivery.secret must contain valid base64 after 'whsec_'.") from exc
    if not (24 <= len(key) <= 64):
        raise MCPEventError(-32602, "delivery.secret must decode to 24-64 bytes.")
    return key


def sign_standard_webhook(
    webhook_id: str,
    timestamp: str,
    body: bytes,
    secrets_list: list[str],
) -> str:
    """Produce Standard Webhooks HMAC-SHA256 signature header (`v1,<b64>`, space-separated if rotating)."""
    if not webhook_id or not timestamp:
        raise ValueError("webhook_id and timestamp are required")
    signed_payload = f"{webhook_id}.{timestamp}.".encode("utf-8") + body
    sigs: list[str] = []
    for sec in secrets_list:
        key = validate_whsec_secret(sec)
        digest = hmac.digest(key, signed_payload, hashlib.sha256)
        sigs.append(f"v1,{base64.b64encode(digest).decode('ascii')}")
    return " ".join(sigs)


def is_public_ip(ip_str: str) -> bool:
    """Return True iff `ip_str` is a globally routable public IP address."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return False
    for net in _BLOCKED_CIDRS:
        if ip.version == net.version and ip in net:
            return False
    return True


def validate_callback_url(url: str) -> tuple[str, int, str]:
    """Validate callback URL is HTTPS without credentials or fragments; return (host, port, path_and_query)."""
    if not isinstance(url, str) or not url.strip():
        raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "invalid_url"})
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "invalid_url"})
    if parts.username is not None or parts.password is not None or parts.fragment:
        raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "invalid_url"})
    port = parts.port or 443
    path_q = parts.path or "/"
    if parts.query:
        path_q = f"{path_q}?{parts.query}"
    return parts.hostname, port, path_q


class _PinnedIPHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while preserving original hostname for TLS SNI/verify."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._tls_context = context

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        self.sock = self._tls_context.wrap_socket(raw_sock, server_hostname=self.host)


def validated_https_post(
    url: str,
    body: bytes,
    headers: dict[str, str],
    timeout: float = 10.0,
) -> tuple[int, bytes]:
    """SSRF-safe HTTPS POST: resolves DNS, validates every IP is public, dials pinned IP with TLS SNI, blocks redirects."""
    host, port, path_q = validate_callback_url(url)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "dns_failed"}) from exc
    if not infos:
        raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "dns_failed"})

    validated_ips: list[str] = []
    for info in infos:
        ip_str = str(info[4][0])
        if not is_public_ip(ip_str):
            raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "ssrf_blocked"})
        if ip_str not in validated_ips:
            validated_ips.append(ip_str)

    ctx = ssl.create_default_context()
    last_exc: Exception | None = None
    for ip_str in validated_ips:
        conn: _PinnedIPHTTPSConnection | None = None
        try:
            conn = _PinnedIPHTTPSConnection(host, port, pinned_ip=ip_str, timeout=timeout, context=ctx)
            req_headers = dict(headers)
            req_headers.setdefault("Host", host if port == 443 else f"{host}:{port}")
            req_headers["Content-Length"] = str(len(body))
            conn.request("POST", path_q, body=body, headers=req_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            resp_body = resp.read(MAX_RESPONSE_BODY_BYTES)
            if 300 <= status < 400:
                raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "redirect_blocked"})
            return status, resp_body
        except MCPEventError:
            raise
        except socket.timeout as exc:
            last_exc = exc
        except OSError as exc:
            last_exc = exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
    if isinstance(last_exc, socket.timeout):
        raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "timeout"}) from last_exc
    raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "connection_failed"}) from last_exc


def derive_subscription_id(principal_id: str, callback_url: str, event_name: str, arguments: dict[str, Any]) -> str:
    raw = f"{principal_id}\n{callback_url}\n{event_name}\n{canonical_json(arguments)}".encode("utf-8")
    return f"sub_{hashlib.sha256(raw).hexdigest()[:24]}"


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _iso_z(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class MCPEventsManager:
    """Manages official OpenAI MCP Events subscriptions, verification, and signed webhook deliveries."""

    def __init__(
        self,
        service: HubService,
        *,
        transport_fn: TransportFn | None = None,
    ) -> None:
        self.svc = service
        self._transport: TransportFn = transport_fn or validated_https_post

    # ------------------------------------------------------------------
    # Discovery: events/list
    # ------------------------------------------------------------------
    def list_events(self, actor: Actor, params: dict[str, Any] | None = None) -> dict[str, Any]:
        del params
        # Return only if actor is owner or has at least one authorized project
        if not actor.is_owner:
            projects = self.svc.list_projects(actor)
            if not projects:
                return {"events": []}
        return {"events": list(MCP_EVENT_DEFINITIONS)}

    # ------------------------------------------------------------------
    # Subscription: events/subscribe
    # ------------------------------------------------------------------
    def subscribe(self, actor: Actor, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise MCPEventError(-32602, "params must be an object.")
        name = str(params.get("name") or "").strip()
        if name not in _EVENT_DEFS_BY_NAME:
            raise MCPEventError(-32602, f"Unknown event '{name}'.")

        raw_args = params.get("arguments")
        if raw_args is None:
            arguments: dict[str, Any] = {}
        elif isinstance(raw_args, dict):
            arguments = {str(k): str(v).strip() for k, v in raw_args.items() if v is not None and str(v).strip()}
        else:
            raise MCPEventError(-32602, "arguments must be an object.")

        allowed_keys = {"project", "agent"}
        extra_keys = set(arguments.keys()) - allowed_keys
        if extra_keys:
            raise MCPEventError(-32602, f"Unsupported filter argument(s): {', '.join(sorted(extra_keys))}.")

        # Authorize requested project filter (if provided) or ensure actor has at least one project
        resolved_project_id: str | None = None
        authorized_projects = self.svc.list_projects(actor)
        if "project" in arguments:
            proj_ref = arguments["project"].lower()
            matched = [p for p in authorized_projects if p["id"].lower() == proj_ref or p["slug"].lower() == proj_ref]
            if not matched:
                raise MCPEventError(-32602, f"Project '{arguments['project']}' not found or not authorized.")
            resolved_project_id = str(matched[0]["id"])
        elif not actor.is_owner and not authorized_projects:
            raise MCPEventError(-32602, "No authorized projects for this connection.")

        delivery = params.get("delivery")
        if not isinstance(delivery, dict) or delivery.get("mode") != "webhook":
            raise MCPEventError(-32602, "delivery.mode must be 'webhook'.")
        callback_url = str(delivery.get("url") or "").strip()
        secret = str(delivery.get("secret") or "")
        validate_callback_url(callback_url)
        validate_whsec_secret(secret)

        sub_id = derive_subscription_id(actor.actor_id, callback_url, name, arguments)

        # Verify callback endpoint (or reuse valid cached verification)
        self._verify_callback(actor.actor_id, sub_id, callback_url, secret)

        # Calculate expiration from ttlMs
        now_dt = datetime.now(timezone.utc)
        now_iso = utc_now_iso()
        if "ttlMs" in params and params["ttlMs"] is None:
            expires_iso: str | None = None
            refresh_before: str | None = None
        else:
            req_ttl = params.get("ttlMs")
            if req_ttl is None:
                ttl_ms = DEFAULT_SUBSCRIPTION_TTL_MS
            else:
                try:
                    ttl_ms = int(req_ttl)
                except (TypeError, ValueError) as exc:
                    raise MCPEventError(-32602, "ttlMs must be an integer or null.") from exc
                ttl_ms = max(MIN_SUBSCRIPTION_TTL_MS, min(ttl_ms, MAX_SUBSCRIPTION_TTL_MS))
            exp_dt = now_dt + timedelta(milliseconds=ttl_ms)
            expires_iso = _iso_z(exp_dt)
            refresh_before = expires_iso

        req_cursor = params.get("cursor")
        cursor_int = 0
        if req_cursor is not None:
            try:
                cursor_int = max(0, int(req_cursor))
            except (TypeError, ValueError):
                cursor_int = 0

        args_canon = canonical_json(arguments)
        with self.svc.db.write_tx() as conn:
            existing = conn.execute(
                "SELECT signing_secret, cursor_val FROM mcp_event_subscriptions WHERE id = ?",
                (sub_id,),
            ).fetchone()
            latest_row = conn.execute("SELECT COALESCE(MAX(rowid), 0) AS mx FROM outbox_events").fetchone()
            latest_cursor = int(latest_row["mx"]) if latest_row else 0
            effective_cursor = cursor_int if req_cursor is not None else (
                int(existing["cursor_val"]) if existing else latest_cursor
            )

            if existing:
                old_sec = str(existing["signing_secret"])
                rotated = old_sec != secret
                conn.execute(
                    """
                    UPDATE mcp_event_subscriptions
                    SET signing_secret = ?,
                        prev_signing_secret = ?,
                        secret_rotated_at = ?,
                        project_id = ?,
                        cursor_val = ?,
                        expires_at = ?,
                        status = 'active',
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        secret,
                        old_sec if rotated else None,
                        now_iso if rotated else None,
                        resolved_project_id,
                        effective_cursor,
                        expires_iso,
                        now_iso,
                        sub_id,
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO mcp_event_subscriptions (
                        id, principal_type, principal_id, event_name, arguments_json,
                        project_id, callback_url, signing_secret, prev_signing_secret,
                        secret_rotated_at, cursor_val, expires_at, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, 'active', ?, ?)
                    """,
                    (
                        sub_id,
                        actor.actor_type,
                        actor.actor_id,
                        name,
                        args_canon,
                        resolved_project_id,
                        callback_url,
                        secret,
                        effective_cursor,
                        expires_iso,
                        now_iso,
                        now_iso,
                    ),
                )

        return {
            "id": sub_id,
            "refreshBefore": refresh_before,
            "cursor": str(effective_cursor),
            "truncated": False,
        }

    def _verify_callback(self, principal_id: str, sub_id: str, callback_url: str, secret: str) -> None:
        now_dt = datetime.now(timezone.utc)
        with self.svc.db.read() as conn:
            cached = conn.execute(
                "SELECT expires_at FROM mcp_event_callback_verifications WHERE principal_id = ? AND callback_url = ?",
                (principal_id, callback_url),
            ).fetchone()
        if cached:
            exp = _parse_iso(str(cached["expires_at"]))
            if exp and exp > now_dt:
                return

        challenge = secrets.token_urlsafe(32)
        webhook_id = f"msg_verification_{secrets.token_hex(12)}"
        timestamp = str(int(time.time()))
        body = json.dumps(
            {"type": "verification", "challenge": challenge},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        sig = sign_standard_webhook(webhook_id, timestamp, body, [secret])
        headers = {
            "Content-Type": "application/json",
            "webhook-id": webhook_id,
            "webhook-timestamp": timestamp,
            "webhook-signature": sig,
            "X-MCP-Subscription-Id": sub_id,
        }
        status, resp_body = self._transport(callback_url, body, headers, 10.0)
        if not (200 <= status < 300):
            raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "challenge_failed", "status": status})
        try:
            parsed = json.loads(resp_body.decode("utf-8"))
        except Exception as exc:
            raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "challenge_failed"}) from exc
        echoed = parsed.get("challenge") if isinstance(parsed, dict) else None
        if not isinstance(echoed, str) or not hmac.compare_digest(echoed, challenge):
            raise MCPEventError(-32015, "CallbackEndpointError", {"reason": "challenge_failed"})

        cache_exp = _iso_z(now_dt + timedelta(seconds=CALLBACK_CACHE_TTL_SECONDS))
        with self.svc.db.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO mcp_event_callback_verifications (principal_id, callback_url, verified_at, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(principal_id, callback_url) DO UPDATE SET
                    verified_at = excluded.verified_at,
                    expires_at = excluded.expires_at
                """,
                (principal_id, callback_url, utc_now_iso(), cache_exp),
            )

    # ------------------------------------------------------------------
    # Unsubscription: events/unsubscribe
    # ------------------------------------------------------------------
    def unsubscribe(self, actor: Actor, params: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(params, dict):
            raise MCPEventError(-32602, "params must be an object.")
        name = str(params.get("name") or "").strip()
        raw_args = params.get("arguments") or {}
        if not isinstance(raw_args, dict):
            raise MCPEventError(-32602, "arguments must be an object.")
        arguments = {str(k): str(v).strip() for k, v in raw_args.items() if v is not None and str(v).strip()}
        delivery = params.get("delivery") or {}
        callback_url = str(delivery.get("url") or "").strip() if isinstance(delivery, dict) else ""
        if not name or not callback_url:
            raise MCPEventError(-32602, "name and delivery.url are required.")

        sub_id = derive_subscription_id(actor.actor_id, callback_url, name, arguments)
        now = utc_now_iso()
        with self.svc.db.write_tx() as conn:
            conn.execute(
                """
                UPDATE mcp_event_subscriptions
                SET status = 'unsubscribed', updated_at = ?
                WHERE id = ? AND principal_id = ?
                """,
                (now, sub_id, actor.actor_id),
            )
        return {}

    # ------------------------------------------------------------------
    # Event matching, authorization recheck & enqueueing
    # ------------------------------------------------------------------
    def _principal_still_authorized(
        self, conn: sqlite3.Connection, principal_type: str, principal_id: str, project_id: str | None
    ) -> bool:
        if principal_type == "owner":
            row = conn.execute("SELECT id FROM owners WHERE id = ?", (principal_id,)).fetchone()
            return row is not None
        ag = conn.execute(
            "SELECT id, disabled, revoked_at, token_expires_at FROM agents WHERE id = ?",
            (principal_id,),
        ).fetchone()
        if not ag or int(ag["disabled"] or 0) != 0 or ag["revoked_at"] is not None:
            return False
        exp = _parse_iso(str(ag["token_expires_at"]) if ag["token_expires_at"] else None)
        if exp and exp <= datetime.now(timezone.utc):
            return False
        if not project_id:
            return False
        pa = conn.execute(
            "SELECT 1 FROM project_agents WHERE project_id = ? AND agent_id = ?",
            (project_id, principal_id),
        ).fetchone()
        return pa is not None

    def enqueue_assignment_event(
        self,
        *,
        event_name: str,
        assignment_id: str,
        project_id: str,
        project_slug: str,
        agent_name: str,
        status: str,
        title: str,
        summary: str,
        report_id: str = "",
        owner_intervention_required: bool = False,
        outbox_event_id: str | None = None,
    ) -> int:
        """Enqueue signed webhook deliveries for all authorized matching active subscriptions."""
        if event_name not in _EVENT_DEFS_BY_NAME:
            return 0
        now_dt = datetime.now(timezone.utc)
        now_iso = utc_now_iso()
        event_id = f"evt_{outbox_event_id}" if outbox_event_id else f"evt_{uuid.uuid4().hex[:16]}"
        data_obj: dict[str, Any] = {
            "assignment_id": assignment_id,
            "project_id": project_id,
            "project_slug": project_slug,
            "agent_name": agent_name,
            "status": status,
            "title": str(title)[:200],
            "summary": str(summary)[:1200],
            "report_id": report_id,
            "owner_intervention_required": bool(owner_intervention_required),
        }
        return self._enqueue_event(
            event_name=event_name,
            event_id=event_id,
            outbox_event_id=outbox_event_id,
            project_id=project_id,
            project_slug=project_slug,
            agent_name=agent_name,
            data_obj=data_obj,
            now_dt=now_dt,
            now_iso=now_iso,
        )

    def enqueue_usage_event(
        self,
        *,
        agent_id: str,
        agent_name: str,
        title: str,
        summary: str,
        project_id: str | None = None,
        project_slug: str | None = None,
        outbox_event_id: str | None = None,
    ) -> int:
        if not project_id:
            # Strict project isolation: never broadcast unscoped usage events across projects
            return 0
        now_dt = datetime.now(timezone.utc)
        now_iso = utc_now_iso()
        event_id = f"evt_{outbox_event_id}" if outbox_event_id else f"evt_{uuid.uuid4().hex[:16]}"
        data_obj: dict[str, Any] = {
            "agent_id": agent_id,
            "agent_name": agent_name,
            "project_id": project_id,
            "project_slug": str(project_slug or ""),
            "title": str(title)[:200],
            "summary": str(summary)[:1200],
            "owner_intervention_required": True,
        }
        return self._enqueue_event(
            event_name="usage.threshold_reached",
            event_id=event_id,
            outbox_event_id=outbox_event_id,
            project_id=project_id,
            project_slug=project_slug,
            agent_name=agent_name,
            data_obj=data_obj,
            now_dt=now_dt,
            now_iso=now_iso,
        )

    def _enqueue_event(
        self,
        *,
        event_name: str,
        event_id: str,
        outbox_event_id: str | None,
        project_id: str | None,
        project_slug: str | None,
        agent_name: str,
        data_obj: dict[str, Any],
        now_dt: datetime,
        now_iso: str,
    ) -> int:
        enqueued = 0
        with self.svc.db.write_tx() as conn:
            latest_row = conn.execute("SELECT COALESCE(MAX(rowid), 0) AS mx FROM outbox_events").fetchone()
            cursor_str = str(int(latest_row["mx"]) if latest_row else 0)
            subs = conn.execute(
                "SELECT * FROM mcp_event_subscriptions WHERE event_name = ? AND status = 'active'",
                (event_name,),
            ).fetchall()
            for sub in subs:
                # 1. Check expiration
                exp = _parse_iso(str(sub["expires_at"]) if sub["expires_at"] else None)
                if exp and exp <= now_dt:
                    conn.execute(
                        "UPDATE mcp_event_subscriptions SET status = 'expired', updated_at = ? WHERE id = ?",
                        (now_iso, sub["id"]),
                    )
                    continue
                # 2. Recheck live authorization & project isolation
                if not self._principal_still_authorized(
                    conn, str(sub["principal_type"]), str(sub["principal_id"]), project_id
                ):
                    continue
                # 3. Filter matching (project & agent) — fail closed if subscription expects a project
                args = json.loads(str(sub["arguments_json"] or "{}"))
                sub_proj_id = sub["project_id"]
                if sub_proj_id and (not project_id or str(sub_proj_id) != project_id):
                    continue
                if "project" in args:
                    f_proj = str(args["project"]).lower()
                    slug_match = bool(project_slug and f_proj == project_slug.lower())
                    id_match = bool(project_id and f_proj == project_id.lower())
                    if not (slug_match or id_match):
                        continue
                if "agent" in args and str(args["agent"]).lower() != agent_name.lower():
                    continue

                payload = {
                    "eventId": event_id,
                    "name": event_name,
                    "timestamp": _iso_z(now_dt),
                    "data": data_obj,
                    "cursor": cursor_str,
                }
                payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
                if len(payload_json.encode("utf-8")) > MAX_EVENT_PAYLOAD_BYTES:
                    continue

                deliv_id = f"evtd_{uuid.uuid4().hex[:14]}"
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO mcp_event_deliveries (
                        id, subscription_id, event_id, outbox_event_id, event_name,
                        payload_json, status, attempt_count, max_attempts, next_attempt_at,
                        last_error, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, 5, ?, '', ?, ?)
                    """,
                    (
                        deliv_id,
                        sub["id"],
                        event_id,
                        outbox_event_id,
                        event_name,
                        payload_json,
                        now_iso,
                        now_iso,
                        now_iso,
                    ),
                )
                if cur.rowcount > 0:
                    enqueued += 1
        return enqueued

    # ------------------------------------------------------------------
    # Outbound signed delivery + bounded exponential backoff retry
    # ------------------------------------------------------------------
    def flush_deliveries(self, *, limit: int = 25) -> dict[str, int]:
        now_dt = datetime.now(timezone.utc)
        now_iso = utc_now_iso()
        stats = {"delivered": 0, "retried": 0, "failed": 0, "skipped": 0}

        # Atomically claim eligible deliveries in a single IMMEDIATE transaction so concurrent
        # dispatchers can never send duplicate webhooks for the same delivery row.
        stale_cutoff = (now_dt - timedelta(seconds=60)).replace(microsecond=0).isoformat()
        claimed_rows: list[dict[str, Any]] = []
        with self.svc.db.write_tx() as conn:
            # Reclaim any orphaned in_flight deliveries from crashed dispatchers
            conn.execute(
                """
                UPDATE mcp_event_deliveries
                SET status = 'retrying', next_attempt_at = ?, updated_at = ?
                WHERE status = 'in_flight' AND updated_at <= ?
                """,
                (now_iso, now_iso, stale_cutoff),
            )
            candidates = conn.execute(
                """
                SELECT d.*, s.callback_url, s.signing_secret, s.prev_signing_secret,
                       s.secret_rotated_at, s.principal_type, s.principal_id, s.project_id,
                       s.status AS sub_status, s.expires_at AS sub_expires_at
                FROM mcp_event_deliveries d
                JOIN mcp_event_subscriptions s ON s.id = d.subscription_id
                WHERE d.status IN ('pending', 'retrying')
                  AND d.next_attempt_at <= ?
                ORDER BY d.created_at ASC
                LIMIT ?
                """,
                (now_iso, limit),
            ).fetchall()
            for cand in candidates:
                cur = conn.execute(
                    """
                    UPDATE mcp_event_deliveries
                    SET status = 'in_flight', updated_at = ?
                    WHERE id = ? AND status IN ('pending', 'retrying')
                    """,
                    (now_iso, cand["id"]),
                )
                if cur.rowcount == 1:
                    claimed_rows.append(dict(cand))

        for row in claimed_rows:
            deliv_id = str(row["id"])
            sub_id = str(row["subscription_id"])
            if str(row["sub_status"]) != "active":
                with self.svc.db.write_tx() as conn:
                    conn.execute(
                        "UPDATE mcp_event_deliveries SET status = 'cancelled', updated_at = ? WHERE id = ?",
                        (utc_now_iso(), deliv_id),
                    )
                stats["skipped"] += 1
                continue

            sub_exp = _parse_iso(str(row["sub_expires_at"]) if row["sub_expires_at"] else None)
            if sub_exp and sub_exp <= now_dt:
                with self.svc.db.write_tx() as conn:
                    conn.execute(
                        "UPDATE mcp_event_subscriptions SET status = 'expired', updated_at = ? WHERE id = ?",
                        (utc_now_iso(), sub_id),
                    )
                    conn.execute(
                        "UPDATE mcp_event_deliveries SET status = 'cancelled', updated_at = ? WHERE id = ?",
                        (utc_now_iso(), deliv_id),
                    )
                stats["skipped"] += 1
                continue

            # Recheck live access before sending
            payload_obj = json.loads(str(row["payload_json"]))
            ev_proj_id = payload_obj.get("data", {}).get("project_id") or row["project_id"]
            with self.svc.db.read() as conn:
                still_ok = self._principal_still_authorized(
                    conn, str(row["principal_type"]), str(row["principal_id"]),
                    str(ev_proj_id) if ev_proj_id else None,
                )
            if not still_ok:
                with self.svc.db.write_tx() as conn:
                    conn.execute(
                        "UPDATE mcp_event_subscriptions SET status = 'revoked', updated_at = ? WHERE id = ?",
                        (utc_now_iso(), sub_id),
                    )
                    conn.execute(
                        "UPDATE mcp_event_deliveries SET status = 'revoked', updated_at = ? WHERE id = ?",
                        (utc_now_iso(), deliv_id),
                    )
                stats["skipped"] += 1
                continue

            # Build signing key list (include previous secret during rotation window)
            secrets_list = [str(row["signing_secret"])]
            prev_sec = row["prev_signing_secret"]
            rot_dt = _parse_iso(str(row["secret_rotated_at"]) if row["secret_rotated_at"] else None)
            if prev_sec and rot_dt and (now_dt - rot_dt).total_seconds() <= SECRET_ROTATION_WINDOW_SECONDS:
                secrets_list.append(str(prev_sec))

            body = str(row["payload_json"]).encode("utf-8")
            event_id = str(row["event_id"])
            timestamp = str(int(time.time()))
            sig = sign_standard_webhook(event_id, timestamp, body, secrets_list)
            headers = {
                "Content-Type": "application/json",
                "webhook-id": event_id,
                "webhook-timestamp": timestamp,
                "webhook-signature": sig,
                "X-MCP-Subscription-Id": sub_id,
            }

            attempt = int(row["attempt_count"]) + 1
            max_attempts = int(row["max_attempts"] or 5)
            http_status: int | None = None
            err_msg = ""
            try:
                http_status, _ = self._transport(str(row["callback_url"]), body, headers, 10.0)
            except MCPEventError as exc:
                err_msg = f"{exc.message}: {exc.data}"
            except Exception as exc:  # noqa: BLE001
                err_msg = str(exc)[:300]

            done_now = utc_now_iso()
            with self.svc.db.write_tx() as conn:
                if http_status is not None and 200 <= http_status < 300:
                    conn.execute(
                        """
                        UPDATE mcp_event_deliveries
                        SET status = 'delivered', attempt_count = ?, last_http_status = ?,
                            last_error = '', delivered_at = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (attempt, http_status, done_now, done_now, deliv_id),
                    )
                    stats["delivered"] += 1
                elif http_status == 410:
                    # 410 Gone: stop retrying & deactivate subscription
                    conn.execute(
                        """
                        UPDATE mcp_event_deliveries
                        SET status = 'gone_410', attempt_count = ?, last_http_status = 410,
                            last_error = 'Subscription endpoint returned 410 Gone', updated_at = ?
                        WHERE id = ?
                        """,
                        (attempt, done_now, deliv_id),
                    )
                    conn.execute(
                        "UPDATE mcp_event_subscriptions SET status = 'gone_410', updated_at = ? WHERE id = ?",
                        (done_now, sub_id),
                    )
                    stats["failed"] += 1
                elif http_status == 413:
                    # 413 Payload Too Large: do not retry
                    conn.execute(
                        """
                        UPDATE mcp_event_deliveries
                        SET status = 'payload_too_large_413', attempt_count = ?, last_http_status = 413,
                            last_error = 'Payload rejected with 413', updated_at = ?
                        WHERE id = ?
                        """,
                        (attempt, done_now, deliv_id),
                    )
                    stats["failed"] += 1
                elif attempt >= max_attempts:
                    conn.execute(
                        """
                        UPDATE mcp_event_deliveries
                        SET status = 'failed_permanent', attempt_count = ?, last_http_status = ?,
                            last_error = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (attempt, http_status, err_msg or f"HTTP {http_status}", done_now, deliv_id),
                    )
                    stats["failed"] += 1
                else:
                    backoff_s = min(300, 5 * (4 ** (attempt - 1)))
                    next_at = (datetime.now(timezone.utc) + timedelta(seconds=backoff_s)).replace(microsecond=0).isoformat()
                    conn.execute(
                        """
                        UPDATE mcp_event_deliveries
                        SET status = 'retrying', attempt_count = ?, last_http_status = ?,
                            last_error = ?, next_attempt_at = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (attempt, http_status, err_msg or f"HTTP {http_status}", next_at, done_now, deliv_id),
                    )
                    stats["retried"] += 1
        return stats
