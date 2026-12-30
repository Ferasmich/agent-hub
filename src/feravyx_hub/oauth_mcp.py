"""IntraTrack-pattern OAuth 2.1 + PKCE (S256) + Dynamic Client Registration for ChatGPT Custom MCP.

Security guarantees:
- RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
- RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`)
- RFC 7591 Dynamic Client Registration (`/oauth/register`) with strict redirect URI allowlist
- Human authorization (`/oauth/authorize`) REQUIRES Passkey-verified Owner Session + fresh Step-Up
- Issues separate, scoped, revocable machine credentials (`fhm_` access / `fhr_` refresh) bound to
  dedicated per-client planner identities restricted strictly to owner-selected projects.
- Never shares owner credentials with AI agents or MCP clients.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from .audit import record_audit
from .db import utc_now_iso
from .security import SecretGuard, generate_token, hash_token
from .services import PLANNER_ALLOWED_ACTIONS, Actor, HubError, HubService
from .webauthn import b64url_encode

ALLOWED_REDIRECT_HOSTS: frozenset[str] = frozenset(
    {
        "chatgpt.com",
        "chat.openai.com",
        "platform.openai.com",
        "127.0.0.1",
        "localhost",
    }
)


def _is_allowed_redirect_uri(uri: str) -> bool:
    try:
        parsed = urlparse(uri)
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_REDIRECT_HOSTS:
        return False
    if host in ("127.0.0.1", "localhost"):
        return parsed.scheme in ("http", "https")
    return parsed.scheme == "https"


def build_protected_resource_metadata(origin: str, base_path: str = "") -> dict[str, Any]:
    prefix = f"{origin.rstrip('/')}{base_path.rstrip('/')}"
    return {
        "resource": f"{prefix}/api/mcp",
        "authorization_servers": [prefix],
        "scopes_supported": ["mcp:read", "mcp:write"],
        "bearer_methods_supported": ["header"],
        "resource_name": "FERAVYX Agent Hub MCP",
    }


def build_auth_server_metadata(origin: str, base_path: str = "") -> dict[str, Any]:
    prefix = f"{origin.rstrip('/')}{base_path.rstrip('/')}"
    return {
        "issuer": prefix,
        "authorization_endpoint": f"{prefix}/oauth/authorize",
        "token_endpoint": f"{prefix}/oauth/token",
        "registration_endpoint": f"{prefix}/oauth/register",
        "revocation_endpoint": f"{prefix}/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["mcp:read", "mcp:write"],
    }


class OAuthMCPService:
    """Manages OAuth 2.1 clients, PKCE codes, and scoped machine tokens for MCP connectors."""

    def __init__(self, service: HubService) -> None:
        self.service = service

    def register_client(self, *, client_name: str, redirect_uris: list[str], scope: str = "mcp:read mcp:write") -> dict[str, Any]:
        SecretGuard.assert_clean_value([client_name, redirect_uris, scope])
        name = client_name.strip()[:120]
        if not name:
            raise HubError("client_name is required.")
        if not redirect_uris or not all(_is_allowed_redirect_uri(u) for u in redirect_uris):
            raise HubError(
                "Invalid redirect_uri: only ChatGPT HTTPS origins or localhost dev callbacks are permitted.",
                status_code=400,
                code="invalid_redirect_uri",
            )
        client_id = f"mcpc_{uuid.uuid4().hex[:16]}"
        now = utc_now_iso()
        with self.service.db.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO oauth_clients (client_id, client_name, redirect_uris_json, scope, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (client_id, name, json.dumps(redirect_uris), scope, now),
            )
            record_audit(
                conn,
                actor_type="system",
                actor_id="oauth_dcr",
                action="oauth.client_registered",
                entity_type="oauth_client",
                entity_id=client_id,
                details={"client_name": name, "redirect_uris": redirect_uris},
            )
        return {
            "client_id": client_id,
            "client_name": name,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "scope": scope,
            "created_at": now,
        }

    def create_authorization_code(
        self,
        owner_actor: Actor,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str = "S256",
        scope: str = "mcp:read mcp:write",
        project_ids: list[str],
        label: str = "",
    ) -> dict[str, Any]:
        """Human authorization for an MCP connection — strictly requires Passkey + fresh Step-Up."""
        if not owner_actor.is_owner:
            raise HubError("Only the owner can authorize MCP connections.", status_code=403, code="forbidden")
        self.service.assert_passkey_step_up(owner_actor)
        if code_challenge_method != "S256" or len(code_challenge.strip()) < 32:
            raise HubError("PKCE S256 code_challenge is required.", status_code=400, code="invalid_pkce")
        if not project_ids:
            raise HubError("At least one project_id must be selected for scoped MCP access.", status_code=400)
        SecretGuard.assert_clean_value([label, scope, project_ids])

        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        expires = (now_dt + timedelta(minutes=5)).replace(microsecond=0).isoformat()
        raw_code = generate_token("fhc")

        with self.service.db.write_tx() as conn:
            client = conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ? AND revoked_at IS NULL",
                (client_id,),
            ).fetchone()
            if not client:
                raise HubError("OAuth client not found or revoked.", status_code=404, code="invalid_client")
            allowed_uris = json.loads(str(client["redirect_uris_json"] or "[]"))
            if redirect_uri not in allowed_uris:
                raise HubError("redirect_uri does not match registered client.", status_code=400, code="invalid_redirect_uri")

            # Verify every requested project exists
            valid_pids: list[str] = []
            for pid in dict.fromkeys(project_ids):
                prow = conn.execute("SELECT id FROM projects WHERE id = ?", (pid,)).fetchone()
                if not prow:
                    raise HubError(f"Project '{pid}' not found.", status_code=404, code="not_found")
                valid_pids.append(str(prow["id"]))

            conn.execute(
                """
                INSERT INTO oauth_codes (
                    code_hash, client_id, owner_id, redirect_uri, code_challenge,
                    code_challenge_method, scope, project_ids_json, label, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?, ?)
                """,
                (
                    hash_token(raw_code),
                    client_id,
                    owner_actor.actor_id,
                    redirect_uri,
                    code_challenge.strip(),
                    scope,
                    json.dumps(valid_pids),
                    label.strip()[:100],
                    expires,
                    now,
                ),
            )
            record_audit(
                conn,
                actor_type=owner_actor.actor_type,
                actor_id=owner_actor.actor_id,
                action="oauth.authorization_granted",
                entity_type="oauth_client",
                entity_id=client_id,
                details={"project_ids": valid_pids, "scope": scope, "label": label.strip()[:100]},
            )
        return {"code": raw_code, "redirect_uri": redirect_uri, "expires_at": expires, "project_ids": valid_pids}

    def exchange_code_for_tokens(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict[str, Any]:
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        with self.service.db.write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_codes WHERE code_hash = ?", (hash_token(code),)
            ).fetchone()
            if not row or row["used_at"] is not None:
                raise HubError("Invalid or already-used authorization code.", status_code=400, code="invalid_grant")
            if str(row["client_id"]) != client_id or str(row["redirect_uri"]) != redirect_uri:
                raise HubError("Authorization code client/redirect mismatch.", status_code=400, code="invalid_grant")
            exp_dt = datetime.fromisoformat(str(row["expires_at"]))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            if now_dt >= exp_dt:
                raise HubError("Authorization code expired.", status_code=400, code="invalid_grant")

            # Verify PKCE S256
            computed = b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())
            if not secrets.compare_digest(computed, str(row["code_challenge"])):
                raise HubError("PKCE code_verifier verification failed.", status_code=400, code="invalid_grant")

            conn.execute("UPDATE oauth_codes SET used_at = ? WHERE code_hash = ?", (now, row["code_hash"]))
            project_ids = json.loads(str(row["project_ids_json"] or "[]"))
            scope = str(row["scope"])
            label = str(row["label"] or client_id)

            # One planner identity per connected app (by its registered name): a reconnect replaces the earlier
            # connection instead of adding another agent. Never owner credentials.
            existing = conn.execute(
                """
                SELECT id FROM agents
                WHERE adapter_type = 'mcp_oauth_client' AND revoked_at IS NULL
                  AND json_extract(metadata_json, '$.label') = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (label,),
            ).fetchone()
            if existing:
                agent_id = str(existing["id"])
                # The new connection gets exactly the projects approved now; the old connection's tokens stop working.
                conn.execute(
                    "UPDATE oauth_tokens SET revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL", (now, agent_id)
                )
                conn.execute("DELETE FROM project_agents WHERE agent_id = ?", (agent_id,))
                conn.execute(
                    """
                    UPDATE agents SET metadata_json = json_set(COALESCE(metadata_json, '{}'), '$.oauth_client_id', ?),
                        status = 'online', updated_at = ? WHERE id = ?
                    """,
                    (client_id, now, agent_id),
                )
            else:
                agent_id = f"agt_{uuid.uuid4().hex[:12]}"
                agent_name = f"mcp_{client_id[-8:]}_{uuid.uuid4().hex[:6]}".lower()
                placeholder_tok = generate_token("fha")
                tok_exp = (now_dt + timedelta(days=30)).replace(microsecond=0).isoformat()
                conn.execute(
                    """
                    INSERT INTO agents (
                        id, name, display_name, adapter_type, execution_mode, verified_live,
                        status, capabilities_json, can_create_assignments, allowed_actions_json,
                        token_hash, token_expires_at, disabled, metadata_json, created_at, updated_at
                    ) VALUES (?, ?, ?, 'mcp_oauth_client', 'real', 1, 'online', '["planning","mcp"]', 1, ?, ?, ?, 0, ?, ?, ?)
                    """,
                    (
                        agent_id,
                        agent_name,
                        f"MCP: {label}",
                        json.dumps(list(PLANNER_ALLOWED_ACTIONS)),
                        hash_token(placeholder_tok),
                        tok_exp,
                        json.dumps({"oauth_client_id": client_id, "label": label, "restricted": True}),
                        now,
                        now,
                    ),
                )
            for pid in project_ids:
                conn.execute(
                    """
                    INSERT INTO project_agents (project_id, agent_id, role, can_create_assignments, added_at)
                    VALUES (?, ?, 'planner', 1, ?)
                    """,
                    (pid, agent_id, now),
                )

            access_token = generate_token("fhm")
            refresh_token = generate_token("fhr")
            acc_exp = (now_dt + timedelta(hours=1)).replace(microsecond=0).isoformat()
            ref_exp = (now_dt + timedelta(days=30)).replace(microsecond=0).isoformat()
            conn.execute(
                """
                INSERT INTO oauth_tokens (token_hash, token_type, client_id, agent_id, scope, project_ids_json, expires_at, created_at)
                VALUES (?, 'access', ?, ?, ?, ?, ?, ?)
                """,
                (hash_token(access_token), client_id, agent_id, scope, json.dumps(project_ids), acc_exp, now),
            )
            conn.execute(
                """
                INSERT INTO oauth_tokens (token_hash, token_type, client_id, agent_id, scope, project_ids_json, expires_at, created_at)
                VALUES (?, 'refresh', ?, ?, ?, ?, ?, ?)
                """,
                (hash_token(refresh_token), client_id, agent_id, scope, json.dumps(project_ids), ref_exp, now),
            )
            record_audit(
                conn,
                actor_type="system",
                actor_id="oauth_token",
                action="oauth.token_issued",
                entity_type="oauth_client",
                entity_id=client_id,
                details={"agent_id": agent_id, "project_ids": project_ids, "scope": scope},
            )
        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": refresh_token,
            "scope": scope,
            "agent_id": agent_id,
            "project_ids": project_ids,
        }

    def refresh_access_token(self, *, refresh_token: str, client_id: str) -> dict[str, Any]:
        now_dt = datetime.now(timezone.utc)
        now = now_dt.replace(microsecond=0).isoformat()
        invalid = HubError("Invalid or revoked refresh token.", status_code=400, code="invalid_grant")
        token_hash = hash_token(refresh_token)
        # Unknown, foreign or expired tokens are answered from a read: no write, so junk requests cost nothing.
        with self.service.db.read() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_tokens WHERE token_hash = ? AND token_type = 'refresh'", (token_hash,)
            ).fetchone()
        if not row or str(row["client_id"]) != client_id:
            raise invalid
        exp_dt = datetime.fromisoformat(str(row["expires_at"]))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if row["revoked_at"] is None and now_dt >= exp_dt:
            raise HubError("Refresh token expired.", status_code=400, code="invalid_grant")
        if row["revoked_at"] is not None:
            with self.service.db.read() as conn:
                family_active = conn.execute(
                    "SELECT 1 FROM oauth_tokens WHERE client_id = ? AND agent_id = ? AND revoked_at IS NULL LIMIT 1",
                    (row["client_id"], row["agent_id"]),
                ).fetchone()
            if not family_active:
                raise invalid  # connection already fully revoked: nothing to write
        replayed = False
        new_access = new_refresh = ""
        with self.service.db.write_tx() as conn:
            # Rotation and replay detection happen in one transaction: only one request can retire this token.
            claimed = conn.execute(
                "UPDATE oauth_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL", (now, token_hash)
            ).rowcount
            if claimed != 1:
                # Already exchanged (earlier or by a concurrent request): someone else may hold a copy.
                # Revoke every token of this connection; the error is returned after the commit.
                conn.execute(
                    "UPDATE oauth_tokens SET revoked_at = ? WHERE client_id = ? AND agent_id = ? AND revoked_at IS NULL",
                    (now, row["client_id"], row["agent_id"]),
                )
                replayed = True
            else:
                new_access = generate_token("fhm")
                new_refresh = generate_token("fhr")
                acc_exp = (now_dt + timedelta(hours=1)).replace(microsecond=0).isoformat()
                ref_exp = (now_dt + timedelta(days=30)).replace(microsecond=0).isoformat()
                conn.execute(
                    """
                    INSERT INTO oauth_tokens (token_hash, token_type, client_id, agent_id, scope, project_ids_json, expires_at, created_at)
                    VALUES (?, 'access', ?, ?, ?, ?, ?, ?)
                    """,
                    (hash_token(new_access), client_id, row["agent_id"], row["scope"], row["project_ids_json"], acc_exp, now),
                )
                conn.execute(
                    """
                    INSERT INTO oauth_tokens (token_hash, token_type, client_id, agent_id, scope, project_ids_json, expires_at, created_at)
                    VALUES (?, 'refresh', ?, ?, ?, ?, ?, ?)
                    """,
                    (hash_token(new_refresh), client_id, row["agent_id"], row["scope"], row["project_ids_json"], ref_exp, now),
                )
        if replayed:
            raise invalid
        return {
            "access_token": new_access,
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": new_refresh,
            "scope": str(row["scope"]),
        }

    def authenticate_mcp_token(self, raw_token: str) -> Actor | None:
        if not raw_token:
            return None
        # First check OAuth machine access tokens (`fhm_...`)
        now_dt = datetime.now(timezone.utc)
        with self.service.db.read() as conn:
            row = conn.execute(
                """
                SELECT t.agent_id, t.scope, t.expires_at, t.revoked_at, c.revoked_at AS client_revoked,
                       a.display_name, a.disabled, a.revoked_at AS agent_revoked, a.allowed_actions_json
                FROM oauth_tokens t
                JOIN oauth_clients c ON c.client_id = t.client_id
                JOIN agents a ON a.id = t.agent_id
                WHERE t.token_hash = ? AND t.token_type = 'access'
                """,
                (hash_token(raw_token),),
            ).fetchone()
            if row:
                if row["revoked_at"] or row["client_revoked"] or row["agent_revoked"] or int(row["disabled"]):
                    return None
                exp_dt = datetime.fromisoformat(str(row["expires_at"]))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now_dt >= exp_dt:
                    return None
                actions = tuple(json.loads(str(row["allowed_actions_json"] or "[]")))
                scopes = frozenset(s for s in str(row["scope"] or "").split() if s)
                actor = Actor(
                    actor_type="agent",
                    actor_id=str(row["agent_id"]),
                    display_name=str(row["display_name"]),
                    allowed_actions=actions,
                    oauth_scopes=scopes,
                )
                return actor if actor.is_planner else None
        # Fallback: existing scoped planner agent tokens (`fha_...`), strictly planner-only!
        actor = self.service.authenticate_agent_token(raw_token)
        if actor and actor.is_planner:
            return actor
        return None

    def revoke_client(self, owner_actor: Actor, client_id: str, reason: str = "") -> dict[str, Any]:
        if not owner_actor.is_owner:
            raise HubError("Owner only.", status_code=403, code="forbidden")
        self.service.assert_passkey_step_up(owner_actor)
        now = utc_now_iso()
        with self.service.db.write_tx() as conn:
            res = conn.execute(
                "UPDATE oauth_clients SET revoked_at = ? WHERE client_id = ?", (now, client_id)
            )
            if res.rowcount == 0:
                raise HubError("OAuth client not found.", status_code=404, code="not_found")
            conn.execute("UPDATE oauth_tokens SET revoked_at = ? WHERE client_id = ?", (now, client_id))
            agent_ids = [
                str(r["agent_id"])
                for r in conn.execute("SELECT DISTINCT agent_id FROM oauth_tokens WHERE client_id = ?", (client_id,)).fetchall()
            ]
            for aid in agent_ids:
                conn.execute("UPDATE agents SET revoked_at = ?, disabled = 1, updated_at = ? WHERE id = ?", (now, now, aid))
            record_audit(
                conn,
                actor_type=owner_actor.actor_type,
                actor_id=owner_actor.actor_id,
                action="oauth.client_revoked",
                entity_type="oauth_client",
                entity_id=client_id,
                details={"revoked_agents": agent_ids, "reason": reason[:200]},
            )
        return {"client_id": client_id, "revoked": True, "revoked_agents": agent_ids}

    def list_clients(self, owner_actor: Actor) -> list[dict[str, Any]]:
        if not owner_actor.is_owner:
            raise HubError("Owner only.", status_code=403, code="forbidden")
        with self.service.db.read() as conn:
            rows = conn.execute("SELECT * FROM oauth_clients ORDER BY created_at DESC").fetchall()
            return [
                {
                    "client_id": r["client_id"],
                    "client_name": r["client_name"],
                    "redirect_uris": json.loads(str(r["redirect_uris_json"] or "[]")),
                    "scope": r["scope"],
                    "revoked_at": r["revoked_at"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
