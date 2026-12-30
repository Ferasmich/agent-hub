"""HTTP REST API and secure web dashboard server for FERAVYX Agent Hub."""

from __future__ import annotations

import base64
import hmac
import html
import json
import mimetypes
import os
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .adapters import AdapterRegistry, build_default_registry
from .config import HubConfig
from .db import utc_now_iso
from .desktop_sessions import inspect_desktop_capabilities
from .mcp_events import MCPEventsManager
from .mcp_server import FeravyxMCP
from .oauth_mcp import (
    OAuthMCPService,
    build_auth_server_metadata,
    build_protected_resource_metadata,
)
from .security import SecretDetectedError, SlidingWindowLimiter, is_allowed_loopback_host
from .services import API_LEVEL, Actor, HubError, HubService

WEB_DIR = Path(__file__).parent / "web"
SESSION_COOKIE_NAME = "feravyx_session"
FIREBASE_SESSION_COOKIE_NAME = "__session"
OWNER_ORIGIN_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "[::1]"})


def code_fingerprint() -> float:
    """Newest modification time of the package's Python and web files (detects an outdated running server)."""
    root = Path(__file__).resolve().parent
    newest = 0.0
    for pattern in ("*.py", "adapters/*.py", "web/*"):
        for f in root.glob(pattern):
            try:
                newest = max(newest, f.stat().st_mtime)
            except OSError:
                continue
    return newest


class HubApplication:
    """Holds the service, adapter registry and MCP endpoints for the HTTP server."""

    def __init__(self, config: HubConfig) -> None:
        self.config = config
        self.started_at = utc_now_iso()
        self.code_fingerprint_at_start = code_fingerprint()
        self.service = HubService(config)
        self.registry: AdapterRegistry = build_default_registry(config.extra_adapters)
        self.oauth_mcp = OAuthMCPService(self.service)
        # Budgets for endpoints that work without signing in. Passkey sign-in has its own, generous backstop so that
        # flooding the password or recovery forms can never lock the owner out; finishing a passkey sign-in is not
        # limited at all (it needs a valid signature). OAuth token exchange/refresh needs a client and a token.
        self.public_auth_limits = {
            "password": SlidingWindowLimiter(limit=30, window_seconds=60),
            "passkey": SlidingWindowLimiter(limit=600, window_seconds=60),
            "oauth_register": SlidingWindowLimiter(limit=10, window_seconds=60),
        }
        self.mcp_events = MCPEventsManager(self.service)
        self.service.mcp_events_manager = self.mcp_events
        self.mcp = FeravyxMCP(self.service, include_usage_schedule=True, events_manager=self.mcp_events)


_PUBLIC_AUTH_GROUPS = {
    "/api/v1/auth/login": "password",
    "/api/v1/auth/recovery/begin-enrollment": "password",
    "/api/v1/auth/recovery/complete-enrollment": "password",
    "/api/v1/auth/passkey/login/begin": "passkey",
    "/oauth/register": "oauth_register",
}


def make_handler_class(app: HubApplication) -> type[BaseHTTPRequestHandler]:
    class HubRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30  # seconds a client may stay idle mid-request before the socket is closed

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        # --------------------------------------------------------------
        # Helpers
        # --------------------------------------------------------------
        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            )
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            if app.config.public_origin.startswith("https://"):
                self.send_header("Strict-Transport-Security", "max-age=31536000")

        def _send_json(
            self,
            status_code: int,
            payload: Any,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status_code)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _active_cookie_name(self) -> str:
            # Firebase Hosting strips all cookies except `__session`.
            if app.config.public_origin or app.config.base_path:
                return FIREBASE_SESSION_COOKIE_NAME
            return SESSION_COOKIE_NAME

        def _send_static(self, rel_name: str) -> None:
            target = (WEB_DIR / rel_name).resolve()
            if WEB_DIR.resolve() not in target.parents or not target.is_file():
                self._send_json(404, {"error": "not_found"})
                return
            data = target.read_bytes()
            ctype, _ = mimetypes.guess_type(str(target))
            self.send_response(200)
            self._send_security_headers()
            self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}; charset=utf-8")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _read_form_or_json(self) -> dict[str, Any]:
            ctype = self.headers.get("Content-Type", "").lower()
            raw = self._read_raw_body()
            if not raw:
                return {}
            if "application/x-www-form-urlencoded" in ctype:
                parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
                return {k: (v[0] if len(v) == 1 else v) for k, v in parsed.items()}
            try:
                parsed_json = json.loads(raw.decode("utf-8"))
            except ValueError as exc:
                raise HubError("Invalid JSON body.", status_code=400) from exc
            if not isinstance(parsed_json, dict):
                raise HubError("JSON body must be an object.", status_code=400)
            return parsed_json

        def _read_raw_body(self) -> bytes:
            length_str = self.headers.get("Content-Length", "0")
            try:
                length = int(length_str)
            except ValueError as exc:
                raise HubError("Invalid Content-Length.", status_code=400) from exc
            max_body = app.config.max_upload_bytes * 2
            if length < 0 or length > max_body:
                raise HubError("Request body too large.", status_code=413)
            return self.rfile.read(length) if length > 0 else b""

        def _read_json(self) -> dict[str, Any]:
            raw = self._read_raw_body()
            if not raw:
                return {}
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except ValueError as exc:
                raise HubError("Invalid JSON body.", status_code=400) from exc
            if not isinstance(parsed, dict):
                raise HubError("JSON body must be an object.", status_code=400)
            return parsed

        def _check_host_header(self) -> None:
            if app.config.allow_non_loopback:
                return
            addr = self.server.server_address
            bound_port = int(addr[1]) if isinstance(addr, tuple) and len(addr) >= 2 else app.config.port
            host_hdr = self.headers.get("Host", "")
            if not is_allowed_loopback_host(host_hdr, bound_port):
                raise HubError("Disallowed Host header.", status_code=403, code="invalid_host")

        def _is_owner_origin(self) -> bool:
            """C1: owner login and owner cookies are honoured only on the owner origin (127.0.0.1 / [::1]).

            The restricted planner interface is served on http://localhost:<port>/planner. Browsers scope
            cookies by host, so an owner session created on 127.0.0.1 is never sent to the planner origin,
            and the server additionally refuses owner login/cookies on any non-owner Host.
            """
            if app.config.allow_non_loopback:
                return True
            host_hdr = self.headers.get("Host", "").strip().lower()
            hostname = host_hdr.rsplit(":", 1)[0] if not host_hdr.startswith("[") else host_hdr.split("]")[0] + "]"
            return hostname in OWNER_ORIGIN_HOSTS

        def _request_origin(self) -> str:
            if app.config.public_origin:
                return app.config.public_origin.rstrip("/")
            host_hdr = self.headers.get("Host", "").strip()
            scheme = "https" if self.headers.get("X-Forwarded-Proto", "").lower() == "https" else "http"
            return f"{scheme}://{host_hdr}" if host_hdr else f"http://127.0.0.1:{app.config.port}"

        def _cookie_flags(self) -> str:
            base = f"Path={app.config.base_path or '/'}; HttpOnly; SameSite=Strict"
            if app.config.public_origin.startswith("https://"):
                base += "; Secure"
            return base

        def _raw_session_cookie(self) -> str:
            cookie_header = self.headers.get("Cookie", "")
            if not cookie_header:
                return ""
            jar = cookies.SimpleCookie()
            jar.load(cookie_header)
            for cname in (self._active_cookie_name(), FIREBASE_SESSION_COOKIE_NAME, SESSION_COOKIE_NAME):
                if cname in jar and jar[cname].value:
                    return jar[cname].value
            return ""

        def _authenticate(self, *, require_csrf: bool = False, allow_unverified_passkey: bool = False) -> Actor:
            # SECURITY: Explicitly ignore any general FERAVYX/admin proxy headers (zero administrator bypass).
            auth_header = self.headers.get("Authorization", "")
            if auth_header.startswith("Bearer "):
                raw_token = auth_header[7:].strip()
                actor = app.service.authenticate_agent_token(raw_token)
                if actor:
                    return actor
                raise HubError("Invalid, expired, or revoked bearer token.", status_code=401, code="unauthorized")

            raw_sess = self._raw_session_cookie()
            if raw_sess and self._is_owner_origin():
                actor = app.service.authenticate_session(raw_sess)
                if actor:
                    if require_csrf:
                        csrf_hdr = self.headers.get("X-CSRF-Token", "")
                        if not csrf_hdr or csrf_hdr != actor.csrf_token:
                            raise HubError("Missing or invalid CSRF token.", status_code=403, code="csrf_failed")
                    if not allow_unverified_passkey:
                        app.service.assert_passkey_session(actor)
                    return actor
            raise HubError("Authentication required.", status_code=401, code="unauthorized")

        # --------------------------------------------------------------
        # HTTP Verb Dispatch
        # --------------------------------------------------------------
        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_PUT(self) -> None:
            self._dispatch("PUT")

        def do_DELETE(self) -> None:
            self._dispatch("DELETE")

        def _dispatch(self, method: str) -> None:
            try:
                self._dispatch_request(method)
            finally:
                # One request per connection: bytes left over from a malformed or rejected request can never be
                # parsed as a second request (prevents request smuggling). The cost is a new TCP connection per
                # request, which is negligible for this Hub.
                self.close_connection = True

        def _dispatch_request(self, method: str) -> None:
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length") or []) > 1:
                # Only one plain Content-Length body is supported; anything else could be desynchronised.
                self._send_json(400, {"error": "bad_request", "message": "Unsupported request framing."})
                return
            parsed = urlparse(self.path)
            raw_path = parsed.path.rstrip("/") or "/"
            bp = app.config.base_path.rstrip("/")
            if bp and method == "GET" and parsed.path == bp:
                loc = f"{bp}/" + (f"?{parsed.query}" if parsed.query else "")
                self.send_response(302)
                self._send_security_headers()
                self.send_header("Location", loc)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if bp and (raw_path == bp or raw_path.startswith(bp + "/")):
                path = raw_path[len(bp):] or "/"
            else:
                path = raw_path
            query = parse_qs(parsed.query)
            try:
                self._check_host_header()
                group = _PUBLIC_AUTH_GROUPS.get(path) if method == "POST" else None
                if group and not app.public_auth_limits[group].allow(group):
                    raise HubError("Too many attempts. Wait a minute and try again.", status_code=429, code="rate_limited")
                self._route(method, path, query)
            except SecretDetectedError as exc:
                self._send_json(422, {"error": "secret_detected", "message": str(exc), "findings": exc.findings})
            except HubError as exc:
                self._send_json(exc.status_code, {"error": exc.code, "message": exc.message})
            except ValueError as exc:
                self._send_json(400, {"error": "bad_request", "message": str(exc)})
            except Exception:  # pragma: no cover
                self._send_json(500, {"error": "internal_error", "message": "Internal server error."})

        def _route(self, method: str, path: str, query: dict[str, list[str]]) -> None:
            # Static web dashboard
            # C1: the restricted planner UI (bearer-token only, no cookies, no owner controls)
            if method == "GET" and path in ("/planner", "/planner.html"):
                self._send_static("planner.html")
                return
            if method == "GET" and path == "/planner.js":
                self._send_static("planner.js")
                return
            if method == "GET" and path in ("/", "/index.html"):
                # The owner dashboard is only served on the owner origin; elsewhere serve the planner UI.
                self._send_static("index.html" if self._is_owner_origin() else "planner.html")
                return
            if method == "GET" and path in ("/styles.css", "/app.js"):
                self._send_static(path.lstrip("/"))
                return
            if method == "GET" and path == "/favicon.ico":
                self.send_response(204)
                self._send_security_headers()
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            # Public health & auth
            if method == "GET" and path == "/api/v1/health":
                sup_health = app.service.get_supervisor_health_summary()
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "feravyx-agent-hub",
                        "api_level": API_LEVEL,
                        "started_at": app.started_at,
                        # True when source files changed after this process started: restart required.
                        "code_stale": code_fingerprint() > app.code_fingerprint_at_start + 1.0,
                        **sup_health,
                    },
                )
                return

            if method == "POST" and path == "/api/v1/auth/login":
                if not self._is_owner_origin():
                    raise HubError(
                        "Owner login is only available on the owner origin (http://127.0.0.1:<port>/).",
                        status_code=403,
                        code="owner_origin_required",
                    )
                if app.config.public_origin and app.service.owner_has_any_passkey():
                    # On the public site the password is only for first-time setup; afterwards use the passkey.
                    raise HubError(
                        "Password sign-in is turned off here because a passkey is set up. Sign in with your passkey.",
                        status_code=403,
                        code="passkey_sign_in_required",
                    )
                body = self._read_json()
                res = app.service.login_owner(
                    str(body.get("username", "")),
                    str(body.get("password", "")),
                    totp_code=str(body.get("totp_code", "")),
                )
                cookie_val = f"{self._active_cookie_name()}={res['session_token']}; {self._cookie_flags()}"
                self._send_json(
                    200,
                    {"owner": res["owner"], "csrf_token": res["csrf_token"], "expires_at": res["expires_at"]},
                    extra_headers={"Set-Cookie": cookie_val},
                )
                return

            if method == "POST" and path == "/api/v1/auth/logout":
                raw_sess = self._raw_session_cookie()
                if raw_sess:
                    app.service.logout_session(raw_sess)
                self._send_json(
                    200,
                    {"logged_out": True},
                    extra_headers={"Set-Cookie": f"{self._active_cookie_name()}=; Max-Age=0; {self._cookie_flags()}"},
                )
                return

            # OAuth 2.1 Discovery (RFC 9728 & RFC 8414) + Dynamic Client Registration + Token Exchange
            if method == "GET" and path.startswith("/.well-known/oauth-protected-resource"):
                self._send_json(200, build_protected_resource_metadata(self._request_origin(), app.config.base_path))
                return
            if method == "GET" and path.startswith("/.well-known/oauth-authorization-server"):
                self._send_json(200, build_auth_server_metadata(self._request_origin(), app.config.base_path))
                return
            if method == "POST" and path == "/oauth/register":
                b = self._read_json()
                res = app.oauth_mcp.register_client(
                    client_name=str(b.get("client_name", "")),
                    redirect_uris=list(b.get("redirect_uris", [])),
                    scope=str(b.get("scope", "mcp:read mcp:write")),
                )
                self._send_json(201, res)
                return
            if method == "POST" and path == "/oauth/token":
                b = self._read_form_or_json()
                grant = str(b.get("grant_type", ""))
                if grant == "authorization_code":
                    res = app.oauth_mcp.exchange_code_for_tokens(
                        code=str(b.get("code", "")),
                        client_id=str(b.get("client_id", "")),
                        redirect_uri=str(b.get("redirect_uri", "")),
                        code_verifier=str(b.get("code_verifier", "")),
                    )
                    self._send_json(200, res)
                    return
                if grant == "refresh_token":
                    res = app.oauth_mcp.refresh_access_token(
                        refresh_token=str(b.get("refresh_token", "")),
                        client_id=str(b.get("client_id", "")),
                    )
                    self._send_json(200, res)
                    return
                raise HubError("Unsupported grant_type.", status_code=400, code="unsupported_grant_type")

            if method == "GET" and path == "/oauth/authorize":
                # Consent page for a ChatGPT (OAuth 2.1 + PKCE) connection request
                raw_cid = query.get("client_id", [""])[0]
                raw_ruri = query.get("redirect_uri", [""])[0]
                with app.service.db.read() as conn:
                    crow = conn.execute("SELECT client_name FROM oauth_clients WHERE client_id = ?", (raw_cid,)).fetchone()
                cname = html.escape(str(crow["client_name"]) if crow else "Unknown app")
                rhost = html.escape(urlparse(raw_ruri).netloc or "unknown")
                cid = html.escape(raw_cid)
                ruri = html.escape(raw_ruri)
                cch = html.escape(query.get("code_challenge", [""])[0])
                st_val = html.escape(query.get("state", [""])[0])
                scp = html.escape(query.get("scope", ["mcp:read mcp:write"])[0])
                bp = html.escape(app.config.base_path or "")
                page = (
                    "<!DOCTYPE html><html lang='en' data-theme='light'><head><meta charset='utf-8'/>"
                    "<meta name='viewport' content='width=device-width,initial-scale=1'/><title>Connect an app — FERAVYX Agent Hub</title>"
                    f"<link rel='stylesheet' href='{bp}/styles.css'/></head><body>"
                    "<main class='auth-shell'><section class='glass auth-card'>"
                    "<div class='logo logo-lg'>F</div><h1>Connect an app</h1>"
                    f"<p class='sub'><strong>{cname}</strong> wants to create tasks and read reports in the projects you choose.</p>"
                    f"<div class='kv'><span>Returns to</span><strong>{rhost}</strong></div>"
                    f"<div class='kv'><span>Access</span><strong>{scp}</strong></div>"
                    f"<div id='oauth-params' data-client-id='{cid}' data-redirect-uri='{ruri}' data-code-challenge='{cch}' data-state='{st_val}' data-scope='{scp}' data-base-path='{bp}'></div>"
                    "<form id='oauth-consent-form' class='stack'>"
                    f"<label class='lbl'>Name for this connection<input class='field' id='oauth-label' value='{cname}' required/></label>"
                    "<div class='section-label'>Projects it may use</div>"
                    "<div id='oauth-projects-box' class='stack help'>Loading your projects…</div>"
                    "<button type='submit' class='btn btn-dark btn-block'>Confirm with passkey and connect</button>"
                    "<p class='help'>Only connect apps you started yourself. You can remove a connection at any time.</p>"
                    "<div id='oauth-err' class='alert hidden' role='alert'></div></form></section></main>"
                    f"<script src='{bp}/oauth_consent.js'></script></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "private, no-store")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return

            if method == "GET" and path == "/oauth_consent.js":
                self._send_static("oauth_consent.js")
                return

            # Custom Cloud MCP endpoint (IntraTrack pattern: scoped OAuth Bearer token only)
            if path == "/api/mcp":
                if method != "POST":
                    self._send_json(405, {"error": "method_not_allowed"})
                    return
                auth_hdr = self.headers.get("Authorization", "")
                tok = auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else ""
                mcp_actor = app.oauth_mcp.authenticate_mcp_token(tok)
                if mcp_actor is None:
                    meta_url = f"{self._request_origin()}{app.config.base_path}/.well-known/oauth-protected-resource"
                    self._send_json(
                        401,
                        {"error": "unauthorized", "message": "Valid scoped MCP OAuth access token required."},
                        extra_headers={"WWW-Authenticate": f'Bearer resource_metadata="{meta_url}"'},
                    )
                    return
                raw = self._read_raw_body()
                try:
                    msg = json.loads(raw.decode("utf-8"))
                except ValueError:
                    self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                    return
                resp_obj = app.mcp.handle(msg, mcp_actor)
                if resp_obj is None:
                    self.send_response(202)
                    self._send_security_headers()
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json(200, resp_obj)
                return

            # WebAuthn Passkey public login & secure recovery-enrollment endpoints
            if method == "POST" and path == "/api/v1/auth/passkey/login/begin":
                b = self._read_json()
                res = app.service.begin_passkey_authentication(
                    username=str(b.get("username", "")), purpose="login", origin=self._request_origin()
                )
                self._send_json(200, res)
                return
            if method == "POST" and path == "/api/v1/auth/passkey/login/complete":
                b = self._read_json()
                res = app.service.complete_passkey_authentication(
                    challenge_id=str(b.get("challenge_id", "")),
                    credential_id=str(b.get("credential_id", "")),
                    client_data_json_b64=str(b.get("client_data_json", "")),
                    authenticator_data_b64=str(b.get("authenticator_data", "")),
                    signature_b64=str(b.get("signature", "")),
                )
                cookie_val = f"{self._active_cookie_name()}={res['session_token']}; {self._cookie_flags()}"
                self._send_json(
                    200,
                    {
                        "owner": res["owner"],
                        "csrf_token": res["csrf_token"],
                        "expires_at": res["expires_at"],
                        "passkey_verified": True,
                    },
                    extra_headers={"Set-Cookie": cookie_val},
                )
                return
            if method == "POST" and path == "/api/v1/auth/recovery/begin-enrollment":
                b = self._read_json()
                res = app.service.begin_recovery_passkey_enrollment(
                    username=str(b.get("username", "")),
                    password=str(b.get("password", "")),
                    recovery_code=str(b.get("recovery_code", "")),
                    origin=self._request_origin(),
                )
                self._send_json(200, res)
                return
            if method == "POST" and path == "/api/v1/auth/recovery/complete-enrollment":
                b = self._read_json()
                res = app.service.complete_passkey_registration(
                    None,
                    challenge_id=str(b.get("challenge_id", "")),
                    client_data_json_b64=str(b.get("client_data_json", "")),
                    attestation_object_b64=str(b.get("attestation_object", "")),
                    label=str(b.get("label", "Recovered Passkey")),
                )
                self._send_json(201, res)
                return

            # Passkey enrollment & step-up routes
            is_mutating = method in ("POST", "PUT", "DELETE", "PATCH")
            if path in (
                "/api/v1/auth/me",
                "/api/v1/auth/passkey/register/begin",
                "/api/v1/auth/passkey/register/complete",
                "/api/v1/auth/passkey/step-up/begin",
                "/api/v1/auth/passkey/step-up/complete",
            ):
                actor = self._authenticate(require_csrf=is_mutating, allow_unverified_passkey=True)
                if method == "GET" and path == "/api/v1/auth/me":
                    self._send_json(
                        200,
                        {
                            "actor_type": actor.actor_type,
                            "actor_id": actor.actor_id,
                            "display_name": actor.display_name,
                            "csrf_token": actor.csrf_token if actor.is_owner else "",
                            "allowed_actions": ["*"] if actor.is_owner else list(actor.allowed_actions),
                            "is_planner": actor.is_planner,
                            "passkey_verified": actor.passkey_verified,
                            "passkey_required": app.service.is_passkey_required(actor.actor_id) if actor.is_owner else False,
                            "has_passkeys": app.service.has_active_passkeys(actor.actor_id) if actor.is_owner else False,
                        },
                    )
                    return
                if method == "POST" and path == "/api/v1/auth/passkey/register/begin":
                    b = self._read_json()
                    boot_tok = os.environ.get("FERAVYX_BOOTSTRAP_ENROLLMENT_TOKEN", "").strip()
                    first_passkey = not app.service.has_active_passkeys(actor.actor_id)
                    if first_passkey and (app.config.public_origin or app.config.allow_non_loopback) and not boot_tok:
                        # On a public deployment the password alone must never be enough to add the first passkey.
                        raise HubError(
                            "Adding the first passkey needs FERAVYX_BOOTSTRAP_ENROLLMENT_TOKEN to be configured.",
                            status_code=403,
                            code="enrollment_token_required",
                        )
                    if boot_tok and first_passkey:
                        supplied = str(b.get("enrollment_token", "")).strip()
                        if not supplied or not hmac.compare_digest(supplied, boot_tok):
                            raise HubError("Valid initial passkey enrollment token is required.", status_code=403, code="enrollment_token_required")
                    self._send_json(
                        200,
                        app.service.begin_passkey_registration(
                            actor, label=str(b.get("label", "Passkey")), origin=self._request_origin()
                        ),
                    )
                    return
                if method == "POST" and path == "/api/v1/auth/passkey/register/complete":
                    b = self._read_json()
                    self._send_json(
                        201,
                        app.service.complete_passkey_registration(
                            actor,
                            challenge_id=str(b.get("challenge_id", "")),
                            client_data_json_b64=str(b.get("client_data_json", "")),
                            attestation_object_b64=str(b.get("attestation_object", "")),
                            label=str(b.get("label", "Passkey")),
                        ),
                    )
                    return
                if method == "POST" and path == "/api/v1/auth/passkey/step-up/begin":
                    b = self._read_json()
                    with app.service.db.read() as conn:
                        owner_row = conn.execute("SELECT username FROM owners WHERE id = ?", (actor.actor_id,)).fetchone()
                    uname = str(owner_row["username"]) if owner_row else ""
                    self._send_json(
                        200,
                        app.service.begin_passkey_authentication(
                            username=uname, purpose=str(b.get("purpose", "step_up")), origin=self._request_origin()
                        ),
                    )
                    return
                if method == "POST" and path == "/api/v1/auth/passkey/step-up/complete":
                    b = self._read_json()
                    self._send_json(
                        200,
                        app.service.complete_passkey_authentication(
                            challenge_id=str(b.get("challenge_id", "")),
                            credential_id=str(b.get("credential_id", "")),
                            client_data_json_b64=str(b.get("client_data_json", "")),
                            authenticator_data_b64=str(b.get("authenticator_data", "")),
                            signature_b64=str(b.get("signature", "")),
                            existing_session_token=self._raw_session_cookie(),
                        ),
                    )
                    return

            # All other authenticated routes strictly enforce Passkey session when passkey auth is required!
            actor = self._authenticate(require_csrf=is_mutating)

            if method == "GET" and path == "/api/v1/auth/passkeys":
                self._send_json(200, {"passkeys": app.service.list_passkeys(actor)})
                return
            if path.startswith("/api/v1/auth/passkeys/") and path.endswith("/revoke") and method == "POST":
                pk_id = path.split("/")[5]
                self._send_json(200, app.service.revoke_passkey(actor, pk_id))
                return
            if method == "POST" and path == "/api/v1/auth/logout-everywhere":
                self._send_json(
                    200,
                    app.service.logout_everywhere(actor),
                    extra_headers={"Set-Cookie": f"{self._active_cookie_name()}=; Max-Age=0; {self._cookie_flags()}"},
                )
                return

            # OAuth 2.1 human authorization & client management (Passkey + fresh Step-Up required!)
            if method == "POST" and path == "/oauth/authorize":
                b = self._read_json()
                res = app.oauth_mcp.create_authorization_code(
                    actor,
                    client_id=str(b.get("client_id", "")),
                    redirect_uri=str(b.get("redirect_uri", "")),
                    code_challenge=str(b.get("code_challenge", "")),
                    code_challenge_method=str(b.get("code_challenge_method", "S256")),
                    scope=str(b.get("scope", "mcp:read mcp:write")),
                    project_ids=list(b.get("project_ids", [])),
                    label=str(b.get("label", "")),
                )
                self._send_json(200, res)
                return
            if method == "GET" and path == "/oauth/clients":
                self._send_json(200, {"clients": app.oauth_mcp.list_clients(actor)})
                return
            if method == "POST" and path == "/oauth/revoke":
                b = self._read_json()
                self._send_json(200, app.oauth_mcp.revoke_client(actor, str(b.get("client_id", "")), reason=str(b.get("reason", ""))))
                return

            if method == "POST" and path == "/api/v1/supervisor/heartbeat":
                b = self._read_json()
                self._send_json(
                    200,
                    app.service.record_remote_supervisor_heartbeat(
                        actor,
                        component=str(b.get("component") or "supervisor"),
                        host=str(b.get("host") or ""),
                        pid=int(b.get("pid") or 0),
                        status=str(b.get("status") or "running"),
                        details=(b.get("details") if isinstance(b.get("details"), dict) else {}),
                    ),
                )
                return

            if method == "GET" and path == "/api/v1/desktop/capabilities":
                self._send_json(200, {"capabilities": inspect_desktop_capabilities()})
                return
            if path.startswith("/api/v1/projects/") and path.endswith("/details") and method == "GET":
                parts = path.strip("/").split("/")
                if len(parts) == 5:
                    self._send_json(200, app.service.get_project_details(actor, parts[3]))
                    return
            if path.startswith("/api/v1/agents/") and path.endswith("/details") and method == "GET":
                parts = path.strip("/").split("/")
                if len(parts) == 5:
                    self._send_json(200, app.service.get_agent_details(actor, parts[3]))
                    return
            if path.startswith("/api/v1/agents/") and path.endswith("/control") and method == "POST":
                parts = path.strip("/").split("/")
                if len(parts) == 5:
                    b = self._read_json()
                    self._send_json(
                        200,
                        app.service.control_agent(
                            actor,
                            parts[3],
                            action=str(b.get("action") or ""),
                            note=str(b.get("note") or ""),
                        ),
                    )
                    return
            if path.startswith("/api/v1/assignments/") and path.endswith("/session") and method == "GET":
                parts = path.strip("/").split("/")
                if len(parts) == 5:
                    self._send_json(200, app.service.get_assignment_session_activity(actor, parts[3]))
                    return
            if path.startswith("/api/v1/assignments/") and path.endswith("/execution-events") and method == "POST":
                parts = path.strip("/").split("/")
                if len(parts) == 5:
                    b = self._read_json()
                    self._send_json(
                        200,
                        app.service.record_execution_events(
                            actor,
                            assignment_id=parts[3],
                            events=list(b.get("events") or []),
                            session_id=str(b.get("session_id") or ""),
                            execution_id=(str(b["execution_id"]) if b.get("execution_id") else None),
                        ),
                    )
                    return
            if path.startswith("/api/v1/assignments/") and path.endswith("/handover") and method == "POST":
                parts = path.strip("/").split("/")
                if len(parts) == 5:
                    b = self._read_json()
                    self._send_json(
                        200,
                        app.service.request_manual_handover(
                            actor,
                            assignment_id=parts[3],
                            note=str(b.get("note") or ""),
                        ),
                    )
                    return

            if method == "POST" and path == "/api/v1/auth/mfa/enable":
                self._send_json(200, app.service.enable_owner_mfa(actor))
                return

            if method == "POST" and path == "/api/v1/auth/mfa/disable":
                b = self._read_json()
                self._send_json(200, app.service.disable_owner_mfa(actor, str(b.get("totp_code", ""))))
                return

            if method == "GET" and path == "/api/v1/adapters":
                self._send_json(200, {"adapters": app.registry.list_descriptions()})
                return

            # Projects
            if path == "/api/v1/projects":
                if method == "GET":
                    self._send_json(200, {"projects": app.service.list_projects(actor)})
                    return
                if method == "POST":
                    b = self._read_json()
                    proj = app.service.create_project(
                        actor,
                        slug=str(b.get("slug", "")),
                        name=str(b.get("name", "")),
                        description=str(b.get("description", "")),
                        repo_path=str(b.get("repo_path", "")),
                        settings=(b.get("settings") if isinstance(b.get("settings"), dict) else None),
                        member_ids=[str(x) for x in (b.get("member_ids") or [])],
                    )
                    if b.get("status") and b.get("status") != "active":
                        proj = app.service.update_project(actor, proj["id"], status=str(b.get("status")))
                    self._send_json(201, app.service.get_project(actor, proj["id"]))
                    return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[:3] == ["api", "v1", "projects"]:
                if method == "GET":
                    self._send_json(200, app.service.get_project(actor, parts[3]))
                    return
                if method == "PUT":
                    b = self._read_json()
                    members = b.get("member_ids")
                    self._send_json(
                        200,
                        app.service.update_project(
                            actor,
                            parts[3],
                            name=(str(b["name"]) if "name" in b else None),
                            status=(str(b["status"]) if "status" in b else None),
                            repo_path=(str(b["repo_path"]) if "repo_path" in b else None),
                            settings=(b.get("settings") if isinstance(b.get("settings"), dict) else None),
                            member_ids=([str(x) for x in members] if isinstance(members, list) else None),
                        ),
                    )
                    return
                if method == "DELETE":
                    self._send_json(200, app.service.delete_project(actor, parts[3]))
                    return
            if len(parts) == 5 and parts[:3] == ["api", "v1", "projects"]:
                if parts[4] == "agents" and method == "POST":
                    b = self._read_json()
                    res = app.service.grant_agent_to_project(
                        actor,
                        project_id=parts[3],
                        agent_id=str(b.get("agent_id", "")),
                        role=str(b.get("role", "contributor")),
                        can_create_assignments=bool(b.get("can_create_assignments", True)),
                    )
                    self._send_json(200, res)
                    return

            # Agents & Credential Lifecycle
            if path == "/api/v1/agents":
                if method == "GET":
                    self._send_json(200, {"agents": app.service.list_agents(actor)})
                    return
                if method == "POST":
                    b = self._read_json()
                    agt = app.service.register_agent(
                        actor,
                        name=str(b.get("name", "")),
                        display_name=str(b.get("display_name", "")),
                        adapter_type=str(b.get("adapter_type", "simulated")),
                        execution_mode=str(b.get("execution_mode", "simulated")),
                        verified_live=bool(b.get("verified_live", False)),
                        capabilities=list(b.get("capabilities", [])),
                        can_create_assignments=bool(b.get("can_create_assignments", True)),
                        allowed_actions=b.get("allowed_actions"),
                        token_ttl_days=int(b["token_ttl_days"]) if b.get("token_ttl_days") else None,
                        metadata=dict(b.get("metadata", {})),
                    )
                    self._send_json(201, agt)
                    return

            if len(parts) == 5 and parts[:3] == ["api", "v1", "agents"]:
                agent_id, action = parts[3], parts[4]
                if action == "heartbeat" and method == "POST":
                    b = self._read_json()
                    self._send_json(200, app.service.heartbeat_agent(actor, agent_id, str(b.get("status", "online"))))
                    return
                if action == "rotate-token" and method == "POST":
                    b = self._read_json()
                    ttl = int(b["token_ttl_days"]) if b.get("token_ttl_days") else None
                    self._send_json(200, app.service.rotate_agent_token(actor, agent_id, token_ttl_days=ttl))
                    return
                if action == "revoke" and method in ("POST", "DELETE"):
                    b = self._read_json()
                    self._send_json(200, app.service.revoke_agent_token(actor, agent_id, reason=str(b.get("reason", ""))))
                    return
                if action == "disable" and method == "POST":
                    b = self._read_json()
                    self._send_json(
                        200, app.service.set_agent_disabled(actor, agent_id, disabled=bool(b.get("disabled", True)))
                    )
                    return
                if action == "usage-policy" and method == "PUT":
                    b = self._read_json()
                    res = app.service.configure_usage_policy(
                        actor,
                        agent_id=agent_id,
                        provider=str(b.get("provider", "custom")),
                        metering_mode=str(b.get("metering_mode", "metered")),
                        weekly_quota_limit=b.get("weekly_quota_limit"),
                        daily_allocation_pct=float(b.get("daily_allocation_pct", 12.0)),
                        unit=str(b.get("unit", "tokens")),
                        telemetry_source=str(b.get("telemetry_source", "unknown")),
                        telemetry_stale_after_seconds=int(b.get("telemetry_stale_after_seconds", 3600)),
                        baseline_weekly_used=float(b.get("baseline_weekly_used", 0.0)),
                        baseline_daily_used=float(b.get("baseline_daily_used", 0.0)),
                        mark_verified_now=bool(b.get("mark_verified_now", False)),
                        partial_daily_cap_pct=float(b.get("partial_daily_cap_pct", 6.0)),
                        unmeasured_run_charge_pct=float(b.get("unmeasured_run_charge_pct", 2.0)),
                        fallback_daily_task_cap=int(b.get("fallback_daily_task_cap", 2)),
                    )
                    self._send_json(200, res)
                    return
                if action == "usage-events" and method == "POST":
                    b = self._read_json()
                    res = app.service.record_usage_event(
                        actor,
                        agent_id=agent_id,
                        units_used=float(b.get("units_used", 0.0)),
                        unit=str(b.get("unit", "tokens")),
                        assignment_id=b.get("assignment_id"),
                        source=str(b.get("source", "api")),
                    )
                    self._send_json(201, res)
                    return
                if action == "usage-decisions" and method == "POST":
                    b = self._read_json()
                    res = app.service.record_usage_decision(
                        actor,
                        agent_id=agent_id,
                        decision_type=str(b.get("decision_type", "")),
                        authorized_daily_pct=(float(b["authorized_daily_pct"]) if b.get("authorized_daily_pct") is not None else None),
                        bonus_units=float(b.get("bonus_units", 0.0)),
                        window_hours=int(b.get("window_hours", 24)),
                        note=str(b.get("note", "")),
                    )
                    self._send_json(201, res)
                    return

            # Prompts
            if path == "/api/v1/prompts":
                if method == "GET":
                    pid = query.get("project_id", [None])[0]
                    self._send_json(200, {"prompts": app.service.list_prompts(actor, pid)})
                    return
                if method == "POST":
                    b = self._read_json()
                    prm = app.service.create_prompt(
                        actor,
                        project_id=str(b.get("project_id", "")),
                        title=str(b.get("title", "")),
                        body_markdown=str(b.get("body_markdown", "")),
                        tags=list(b.get("tags", [])),
                    )
                    self._send_json(201, prm)
                    return

            # Workers atomic claim
            if path == "/api/v1/workers/claim" and method == "POST":
                b = self._read_json()
                agent_id = str(b.get("agent_id") or (actor.actor_id if actor.actor_type == "agent" else ""))
                worker_id = str(b.get("worker_id", "local_worker"))
                res = app.service.claim_next_assignment(actor, agent_id=agent_id, worker_id=worker_id)
                self._send_json(200, res)
                return

            # Assignments
            if path == "/api/v1/assignments":
                if method == "GET":
                    pid = query.get("project_id", [None])[0]
                    st = query.get("status", [None])[0]
                    self._send_json(200, {"assignments": app.service.list_assignments(actor, project_id=pid, status=st)})
                    return
                if method == "POST":
                    b = self._read_json()
                    asg = app.service.create_assignment(
                        actor,
                        project_id=str(b.get("project_id", "")),
                        target_agent_id=str(b.get("target_agent_id", "")),
                        title=str(b.get("title", "")),
                        prompt_markdown=str(b.get("prompt_markdown", "")),
                        prompt_id=b.get("prompt_id"),
                        priority=int(b.get("priority", 50)),
                        depends_on=list(b.get("depends_on", [])),
                        idempotency_key=b.get("idempotency_key"),
                        parent_assignment_id=b.get("parent_assignment_id"),
                        is_review_task=bool(b.get("is_review_task", False)),
                        risk_flags=list(b.get("risk_flags", [])),
                        requires_owner_approval=bool(b.get("requires_owner_approval", False)),
                        max_retries=int(b.get("max_retries", 2)),
                        notify_on_complete=dict(b.get("notify_on_complete", {})),
                        metadata=dict(b.get("metadata", {})),
                    )
                    self._send_json(201, asg)
                    return

            if len(parts) == 4 and parts[:3] == ["api", "v1", "assignments"] and method == "GET":
                self._send_json(200, app.service.get_assignment(actor, parts[3]))
                return

            if len(parts) == 5 and parts[:3] == ["api", "v1", "assignments"] and method == "POST":
                asg_id, action = parts[3], parts[4]
                b = self._read_json()
                if action == "approve":
                    res = app.service.approve_assignment(
                        actor, asg_id, approved=bool(b.get("approved", True)), note=str(b.get("note", ""))
                    )
                    self._send_json(200, res)
                    return
                if action == "cancel":
                    res = app.service.cancel_assignment(actor, asg_id, reason=str(b.get("reason", "")))
                    self._send_json(200, res)
                    return
                if action == "start":
                    res = app.service.start_assignment(
                        actor,
                        asg_id,
                        worker_id=str(b.get("worker_id", "")),
                        lease_epoch=(int(b["lease_epoch"]) if b.get("lease_epoch") is not None else None),
                        pid=(int(b["pid"]) if b.get("pid") is not None else None),
                        pgid=(int(b["pgid"]) if b.get("pgid") is not None else None),
                        proc_start_time=str(b.get("proc_start_time", "")),
                        adapter=str(b.get("adapter", "")),
                    )
                    self._send_json(200, res)
                    return
                if action == "renew-lease":
                    res = app.service.renew_assignment_lease(
                        actor,
                        asg_id,
                        worker_id=str(b.get("worker_id", "")),
                        lease_epoch=(int(b["lease_epoch"]) if b.get("lease_epoch") is not None else None),
                    )
                    self._send_json(200, res)
                    return
                if action == "control":
                    res = app.service.control_assignment(
                        actor,
                        asg_id,
                        action=str(b.get("action", "")),
                        not_before=b.get("not_before"),
                        note=str(b.get("note", "")),
                    )
                    self._send_json(200, res)
                    return
                if action == "progress":
                    res = app.service.record_progress_event(
                        actor,
                        assignment_id=asg_id,
                        execution_id=str(b.get("execution_id", "")),
                        source=str(b.get("source", "observed")),
                        stage=str(b.get("stage", "")),
                        message=str(b.get("message", "")),
                        metrics=dict(b.get("metrics", {})),
                    )
                    self._send_json(201, res)
                    return
                if action == "fail":
                    res = app.service.fail_assignment(
                        actor,
                        asg_id,
                        worker_id=str(b.get("worker_id", "")),
                        error_message=str(b.get("error_message", "Unknown failure")),
                        retryable=bool(b.get("retryable", True)),
                    )
                    self._send_json(200, res)
                    return
                if action == "reports":
                    res = app.service.submit_report(
                        actor,
                        assignment_id=asg_id,
                        worker_id=str(b.get("worker_id", "")),
                        lease_epoch=(int(b["lease_epoch"]) if b.get("lease_epoch") is not None else None),
                        status=str(b.get("status", "completed")),
                        summary=str(b.get("summary", "")),
                        markdown_body=str(b.get("markdown_body", "")),
                        git_ref=dict(b.get("git_ref", {})),
                        structured_result=dict(b.get("structured_result", {})),
                        usage_units=float(b.get("usage_units", 0.0)),
                        usage_unit=str(b.get("usage_unit", "tokens")),
                        notify_override=b.get("notify_override"),
                        usage_measured=(bool(b["usage_measured"]) if "usage_measured" in b else None),
                        cli_session_id=str(b.get("cli_session_id", "")),
                    )
                    self._send_json(201, res)
                    return

            # Reports & File uploads
            if path == "/api/v1/reports" and method == "GET":
                pid = query.get("project_id", [None])[0]
                aid = query.get("assignment_id", [None])[0]
                self._send_json(200, {"reports": app.service.list_reports(actor, project_id=pid, assignment_id=aid)})
                return

            if len(parts) == 5 and parts[:3] == ["api", "v1", "reports"] and parts[4] == "files" and method == "POST":
                b = self._read_json()
                raw_b64 = str(b.get("content_base64", ""))
                try:
                    content = base64.b64decode(raw_b64.encode("ascii"), validate=True)
                except Exception as exc:
                    raise HubError("Invalid base64 file content.", status_code=400) from exc
                res = app.service.upload_report_file(
                    actor,
                    report_id=parts[3],
                    filename=str(b.get("filename", "attachment.txt")),
                    content=content,
                    content_type=str(b.get("content_type", "application/octet-stream")),
                )
                self._send_json(201, res)
                return

            # Notifications
            if path == "/api/v1/notifications":
                if method == "GET":
                    pid = query.get("project_id", [None])[0]
                    self._send_json(200, {"notifications": app.service.list_notifications(actor, project_id=pid)})
                    return
                if method == "POST":
                    b = self._read_json()
                    ntf = app.service.create_notification(
                        actor,
                        project_id=str(b.get("project_id", "")),
                        title=str(b.get("title", "")),
                        body_markdown=str(b.get("body_markdown", "")),
                        recipient_type=str(b.get("recipient_type", "owner")),
                        recipient_agent_id=b.get("recipient_agent_id"),
                        assignment_id=b.get("assignment_id"),
                        report_id=b.get("report_id"),
                        severity=str(b.get("severity", "info")),
                    )
                    self._send_json(201, ntf)
                    return

            # Supervisor status, lifecycle controls, schedules & outbox ack
            if path == "/api/v1/supervisor/status" and method == "GET":
                self._send_json(200, app.service.get_supervisor_status(actor))
                return

            if path == "/api/v1/controls" and method == "POST":
                b = self._read_json()
                res = app.service.set_control_flag(
                    actor,
                    scope_key=str(b.get("scope_key", "")),
                    flag_name=str(b.get("flag_name", "")),
                    active=bool(b.get("active", False)),
                    note=str(b.get("note", "")),
                )
                self._send_json(200, res)
                return

            if path == "/api/v1/schedules" and method == "PUT":
                b = self._read_json()
                res = app.service.upsert_schedule(
                    actor,
                    scope_type=str(b.get("scope_type", "global")),
                    scope_id=str(b.get("scope_id", "global")),
                    timezone_name=str(b.get("timezone", "Europe/Berlin")),
                    start_hour=int(b.get("start_hour", 8)),
                    end_hour=int(b.get("end_hour", 22)),
                    days=b.get("days"),
                    enabled=bool(b.get("enabled", True)),
                )
                self._send_json(200, res)
                return

            if len(parts) == 5 and parts[:3] == ["api", "v1", "outbox"] and parts[4] == "ack" and method == "POST":
                self._send_json(200, app.service.acknowledge_outbox_event(actor, parts[3]))
                return

            # Audit logs
            if path == "/api/v1/audit" and method == "GET":
                limit = int(query.get("limit", ["100"])[0])
                self._send_json(200, {"audit_logs": app.service.list_audit_logs(actor, limit=limit)})
                return

            if path == "/api/v1/audit/verify" and method == "GET":
                if not actor.is_owner:
                    raise HubError("Owner only.", status_code=403, code="forbidden")
                self._send_json(200, app.service.verify_audit())
                return

            self._send_json(404, {"error": "not_found", "message": f"Unknown route: {method} {path}"})

    return HubRequestHandler


def create_http_server(config: HubConfig) -> tuple[ThreadingHTTPServer, HubApplication]:
    app = HubApplication(config)
    handler_cls = make_handler_class(app)
    server = ThreadingHTTPServer((config.host, config.port), handler_cls)
    return server, app
