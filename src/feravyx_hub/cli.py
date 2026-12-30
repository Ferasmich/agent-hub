"""CLI entrypoint for FERAVYX Agent Hub."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import sys
import threading
from pathlib import Path

from .adapters import build_default_registry
from .adapters.cli_adapters import collect_ccusage_local
from .cloud_storage import ConcurrentWriterError, GCSStateStore
from .config import HubConfig
from .launchd import install_launchd_plists
from .server import create_http_server
from .services import PLANNER_ALLOWED_ACTIONS, Actor, HubService
from .supervisor import HubSupervisor
from .watchdog import run_watchdog_check
from .worker import HTTPHubClient, LocalWorker

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def cmd_init(args: argparse.Namespace) -> int:
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    svc = HubService(cfg)
    username = args.username or os.environ.get("FERAVYX_OWNER_USERNAME", "owner")
    password = args.password or os.environ.get("FERAVYX_OWNER_PASSWORD") or getpass.getpass(f"Owner password for '{username}': ")
    owner = svc.bootstrap_owner(username=username, password=password, display_name=args.display_name)
    print(json.dumps({"initialized": True, "db_path": str(cfg.db_path), "owner": owner}, indent=2))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    bind_host = args.host or cfg.host
    if bind_host not in _LOOPBACK_HOSTS and not args.allow_non_loopback:
        print(
            f"Refusing to bind to non-loopback host '{bind_host}' without --allow-non-loopback. "
            "FERAVYX Agent Hub is local-first and does not terminate TLS.",
            file=sys.stderr,
        )
        return 2
    cfg = HubConfig(
        host=bind_host,
        port=args.port or cfg.port,
        allow_non_loopback=bool(args.allow_non_loopback or cfg.allow_non_loopback),
        base_path=cfg.base_path,
        public_origin=cfg.public_origin,
        webauthn_rp_id=cfg.webauthn_rp_id,
        require_passkey_auth=cfg.require_passkey_auth,
        gcs_state_bucket=cfg.gcs_state_bucket,
        gcs_state_object=cfg.gcs_state_object,
        data_dir=cfg.data_dir,
        extra_adapters=cfg.extra_adapters,
    )
    gcs_store: GCSStateStore | None = None
    sync_lock = threading.Lock()
    if cfg.gcs_state_bucket:
        gcs_store = GCSStateStore(bucket=cfg.gcs_state_bucket, object_name=cfg.gcs_state_object)
        restored = gcs_store.restore_to(cfg.db_path)
        print(
            f"GCS durable state store active: gs://{cfg.gcs_state_bucket}/{cfg.gcs_state_object} "
            f"(restored={restored}, gen={gcs_store.current_generation})",
            flush=True,
        )

    server, app = create_http_server(cfg)

    if gcs_store is not None:
        def _sync_on_commit(db_path: Path) -> None:
            with sync_lock:
                try:
                    gcs_store.sync_from(db_path)
                except ConcurrentWriterError as exc:
                    print(f"CRITICAL: {exc}", file=sys.stderr, flush=True)
                    raise
        def _restore_on_sync_failure(db_path: Path) -> None:
            with sync_lock:
                gcs_store.restore_to(db_path)

        app.service.db.on_commit = _sync_on_commit
        app.service.db.on_sync_failure = _restore_on_sync_failure

    if not app.service.has_owner():
        boot_pw = os.environ.get("FERAVYX_OWNER_PASSWORD", "").strip()
        if boot_pw:
            boot_user = os.environ.get("FERAVYX_OWNER_USERNAME", "owner").strip()
            app.service.bootstrap_owner(username=boot_user, password=boot_pw, display_name="Owner")
            print(f"Bootstrapped owner '{boot_user}' from environment secret.", flush=True)
        else:
            print("Warning: No owner account initialized yet. Run `feravyx-hub init` first.", file=sys.stderr)

    def _handle_sigterm(_signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_sigterm)
    print(f"FERAVYX Agent Hub listening on http://{cfg.host}:{cfg.port}{cfg.base_path} (data: {cfg.data_dir})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down FERAVYX Agent Hub...", flush=True)
    finally:
        server.server_close()
        if gcs_store is not None and cfg.db_path.exists():
            with sync_lock:
                try:
                    res = gcs_store.sync_from(cfg.db_path)
                    print(f"Final GCS sync complete (gen={res.generation}, bytes={res.bytes_written}).", flush=True)
                except Exception as exc:
                    print(f"Final GCS sync error: {exc}", file=sys.stderr, flush=True)
    return 0


def cmd_worker(args: argparse.Namespace) -> int:
    token = args.token or os.environ.get("FERAVYX_AGENT_TOKEN", "")
    if not token:
        print("Error: Provide agent token via --token or FERAVYX_AGENT_TOKEN env var.", file=sys.stderr)
        return 1
    cfg = HubConfig.from_env()
    client = HTTPHubClient(args.hub_url, token)
    worker = LocalWorker(
        client=client,
        agent_id=args.agent_id,
        agent_name=args.agent_name,
        adapter_type=args.adapter,
        worker_id=args.worker_id,
        registry=build_default_registry(cfg.extra_adapters),
        repo_path=args.repo_path or "",
        poll_interval=args.poll_interval,
    )
    if args.once:
        res = worker.run_once()
        print(json.dumps(res, indent=2))
        return 0
    print(f"Starting local worker '{worker.worker_id}' for agent '{args.agent_name}' ({args.adapter})...", flush=True)
    worker.run_forever()
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    svc = HubService(cfg)
    res = svc.verify_audit()
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 2


def cmd_refresh_ccusage(args: argparse.Namespace) -> int:
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    svc = HubService(cfg)
    data = collect_ccusage_local()
    if not data.get("available"):
        print(json.dumps({"refreshed": False, "detail": data}, indent=2), file=sys.stderr)
        return 1
    owner_actor = Actor("owner", "cli_owner", "Owner CLI")
    decision = svc.configure_usage_policy(
        owner_actor,
        agent_id=args.agent_id,
        provider="anthropic",
        metering_mode="metered",
        weekly_quota_limit=args.weekly_limit,
        daily_allocation_pct=args.daily_pct,
        unit="tokens",
        telemetry_source="ccusage_local",
        baseline_daily_used=float(data["daily_tokens"]),
        baseline_weekly_used=float(data["weekly_tokens"]),
        mark_verified_now=True,
    )
    print(json.dumps({"refreshed": True, "ccusage": data, "usage_status": decision}, indent=2))
    return 0


def cmd_supervise(args: argparse.Namespace) -> int:
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    remote_url = str(getattr(args, "hub_url", "") or "").strip() or None
    remote_token: str | None = None
    tokens_file = str(getattr(args, "tokens_file", "") or "").strip()
    if remote_url and tokens_file:
        tp = Path(tokens_file).expanduser().resolve()
        if tp.is_file():
            tok_data = json.loads(tp.read_text(encoding="utf-8"))
            if isinstance(tok_data, dict) and tok_data:
                first_entry = next(iter(tok_data.values()))
                if isinstance(first_entry, dict) and first_entry.get("token"):
                    remote_token = str(first_entry["token"])
    sup = HubSupervisor(
        cfg,
        enable_macos_notifications=bool(args.macos_notify),
        remote_hub_url=remote_url,
        remote_token=remote_token,
    )
    if args.once:
        rep = sup.reconcile_once()
        print(json.dumps(rep.__dict__, indent=2))
        return 0
    return sup.run_forever(interval_seconds=args.interval)


def cmd_watchdog(args: argparse.Namespace) -> int:
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    rep = run_watchdog_check(
        cfg,
        hub_url=args.hub_url,
        enable_macos_notifications=bool(args.macos_notify),
    )
    print(json.dumps(rep.__dict__, indent=2))
    return 0


def cmd_workers_run(args: argparse.Namespace) -> int:
    """Run all configured local Mac workers against a local or cloud Hub with cost-optimized polling."""
    tokens_path = Path(args.tokens_file).expanduser().resolve()
    if not tokens_path.is_file():
        print(f"Error: tokens file not found: {tokens_path}", file=sys.stderr)
        return 1
    cfg = HubConfig.from_env()
    tokens: dict[str, dict[str, str]] = json.loads(tokens_path.read_text())
    stop_ev = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop_ev.set())
    signal.signal(signal.SIGTERM, lambda *_: stop_ev.set())
    registry = build_default_registry(cfg.extra_adapters)

    items = list(tokens.items())
    stagger_step = (args.poll_interval / max(1, len(items))) if not args.once else 0.0

    def _loop_agent(idx: int, name: str, info: dict[str, str]) -> None:
        if stagger_step > 0 and idx > 0:
            stop_ev.wait(stagger_step * idx)
            if stop_ev.is_set():
                return
        client = HTTPHubClient(args.hub_url, info["token"])
        worker = LocalWorker(
            client=client,
            agent_id=info["agent_id"],
            agent_name=name,
            adapter_type=info["adapter"],
            registry=registry,
            repo_path=args.repo_path or "",
            poll_interval=args.poll_interval,
        )
        print(
            f"[workers-run] Connected {name} ({info['adapter']}, id={info['agent_id']}) -> {args.hub_url} (poll={args.poll_interval}s)",
            flush=True,
        )
        consecutive_errors = 0
        while not stop_ev.is_set():
            try:
                res = worker.run_once()
                consecutive_errors = 0
                if res.get("executed"):
                    print(f"[workers-run] {name} executed {res.get('assignment_id')} -> {res.get('status')}", flush=True)
            except Exception as exc:
                consecutive_errors += 1
                print(f"[workers-run] {name} poll error: {exc}", flush=True)
            if args.once:
                break
            wait_s = min(120.0, args.poll_interval * (2 ** min(consecutive_errors, 2))) if consecutive_errors else args.poll_interval
            stop_ev.wait(wait_s)
        if not args.once:
            try:
                client.heartbeat(info["agent_id"], status="offline")
            except Exception:
                pass

    threads = [threading.Thread(target=_loop_agent, args=(idx, n, info), daemon=True) for idx, (n, info) in enumerate(items)]
    for t in threads:
        t.start()
    if args.once:
        for t in threads:
            t.join()
        return 0
    while not stop_ev.is_set():
        stop_ev.wait(1.0)
    return 0


def cmd_launchd(args: argparse.Namespace) -> int:
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    root = Path(args.project_root).resolve() if args.project_root else Path.cwd().resolve()
    tok = Path(args.tokens_file).resolve() if args.tokens_file else None
    res = install_launchd_plists(
        project_root=root,
        data_dir=cfg.data_dir,
        dry_run=not bool(args.apply),
        mode=args.mode,
        hub_url=args.hub_url,
        tokens_file=tok,
    )
    print(json.dumps(res, indent=2))
    return 0


def cmd_provision_chatgpt_identity(args: argparse.Namespace) -> int:
    """Create a dedicated, restricted ChatGPT planner identity for safe live testing."""
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    svc = HubService(cfg)
    owner_actor = Actor("owner", "cli_owner", "Owner CLI")
    agent = svc.register_agent(
        owner_actor,
        name=args.name,
        display_name="ChatGPT Planner (Restricted)",
        adapter_type="planner_interface",  # never a worker adapter: planners cannot claim/execute (C1)
        execution_mode="simulated",
        verified_live=False,
        capabilities=["planning", "assignment_submission"],
        can_create_assignments=True,
        allowed_actions=list(PLANNER_ALLOWED_ACTIONS),  # no execution capability; enforced server-side
        token_ttl_days=args.ttl_days,
        metadata={"integration_mode": "browser", "restricted": True},
    )
    if args.project_id:
        svc.grant_agent_to_project(
            owner_actor,
            project_id=args.project_id,
            agent_id=agent["id"],
            role="planner",
            can_create_assignments=True,
        )
    print(json.dumps({"provisioned": True, "agent": agent}, indent=2))
    print(
        "\nMCP connector for this identity (token shown once; keep it secret):\n"
        "  Header auth : Authorization: Bearer <agent_token>  ->  <base-url>/mcp\n"
        "  URL-only    : <base-url>/mcp/<agent_token>   (for clients without custom headers)",
        file=sys.stderr,
    )
    return 0


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    """Serve the scoped MCP endpoint (loopback only; expose it only through an owner-approved tunnel)."""
    from .mcp_server import create_mcp_server

    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    extra = [h for h in (args.allowed_host or []) + os.environ.get("FERAVYX_MCP_ALLOWED_HOSTS", "").split(",") if h]
    server, _ = create_mcp_server(cfg, host=args.host, port=args.port, extra_allowed_hosts=extra)
    print(f"FERAVYX MCP server on http://{args.host}:{args.port}/mcp (allowed hosts: loopback{', ' + ', '.join(extra) if extra else ''})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _read_planner_token(identity: str, token_file: str) -> str:
    """Planner token for the stdio MCP server: env FERAVYX_MCP_TOKEN, else a 0600 token file. Never argv."""
    token = os.environ.get("FERAVYX_MCP_TOKEN", "").strip()
    if token:
        return token
    path = Path(token_file).expanduser()
    st = path.stat()
    if st.st_mode & 0o077:
        raise PermissionError(f"{path} must not be readable by group or others (chmod 600).")
    entry = json.loads(path.read_text(encoding="utf-8")).get(identity)
    if not isinstance(entry, dict) or not entry.get("token"):
        raise KeyError(f"No planner identity '{identity}' in {path}.")
    return str(entry["token"])


def cmd_mcp_stdio(args: argparse.Namespace) -> int:
    """MCP over stdio for a local client (ChatGPT desktop plugin). Planner identities only; no network port."""
    from .mcp_server import WORKER_CONTEXT_ENV, FeravyxMCP, serve_stdio

    if os.environ.get(WORKER_CONTEXT_ENV):
        # Hub-run agents share ~/.codex with the ChatGPT desktop app; they must never get planner tools.
        print("feravyx-mcp: refused: started inside a FERAVYX worker-run agent.", file=sys.stderr, flush=True)
        return 3
    try:
        token = _read_planner_token(args.identity, args.token_file)
    except (OSError, ValueError, KeyError) as exc:
        print(f"feravyx-mcp: refused: {exc}", file=sys.stderr, flush=True)
        return 2
    cfg = HubConfig.from_env(Path(args.data_dir) if args.data_dir else None)
    return serve_stdio(FeravyxMCP(HubService(cfg)), token, sys.stdin, sys.stdout, sys.stderr)


def cmd_agent_mcp(args: argparse.Namespace) -> int:
    """Agent connector for a desktop app: the token is read from a 0600 file, never argv."""
    from .agent_mcp import main_from_identity

    return main_from_identity(args.identity_file, sys.stdin, sys.stdout, sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="feravyx-hub", description="FERAVYX Agent Hub CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize Hub SQLite database and owner account")
    p_init.add_argument("--data-dir", default=None)
    p_init.add_argument("--username", default=None, help="Owner username (default: owner)")
    p_init.add_argument("--display-name", default="Owner")
    p_init.add_argument("--password", default=None, help=argparse.SUPPRESS)  # prefer FERAVYX_OWNER_PASSWORD or the prompt
    p_init.set_defaults(func=cmd_init)

    p_serve = sub.add_parser("serve", help="Run local FERAVYX Agent Hub HTTP server & dashboard")
    p_serve.add_argument("--host", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.add_argument("--allow-non-loopback", action="store_true")
    p_serve.add_argument("--data-dir", default=None)
    p_serve.set_defaults(func=cmd_serve)

    p_worker = sub.add_parser("worker", help="Run a local Mac worker for an agent")
    p_worker.add_argument("--hub-url", default="http://127.0.0.1:8765")
    p_worker.add_argument("--agent-id", required=True)
    p_worker.add_argument("--agent-name", required=True)
    p_worker.add_argument("--adapter", required=True)
    p_worker.add_argument("--token", default=None)
    p_worker.add_argument("--worker-id", default=None)
    p_worker.add_argument("--repo-path", default="")
    p_worker.add_argument("--poll-interval", type=float, default=3.0)
    p_worker.add_argument("--once", action="store_true")
    p_worker.set_defaults(func=cmd_worker)

    p_audit = sub.add_parser("verify-audit", help="Verify tamper-evident hash chain of audit logs")
    p_audit.add_argument("--data-dir", default=None)
    p_audit.set_defaults(func=cmd_verify_audit)

    p_cc = sub.add_parser("refresh-ccusage", help="Refresh Claude usage telemetry from local `ccusage`")
    p_cc.add_argument("--agent-id", required=True)
    p_cc.add_argument("--weekly-limit", type=float, required=True)
    p_cc.add_argument("--daily-pct", type=float, default=12.0)
    p_cc.add_argument("--data-dir", default=None)
    p_cc.set_defaults(func=cmd_refresh_ccusage)

    p_sup = sub.add_parser("supervise", help="Run deterministic FERAVYX supervisor control loop")
    p_sup.add_argument("--interval", type=float, default=10.0)
    p_sup.add_argument("--once", action="store_true")
    p_sup.add_argument("--macos-notify", action="store_true")
    p_sup.add_argument("--hub-url", default="", help="Optional remote Cloud Hub URL to push supervisor heartbeats to")
    p_sup.add_argument("--tokens-file", default="", help="Path to worker_tokens.json for remote supervisor heartbeat auth")
    p_sup.add_argument("--data-dir", default=None)
    p_sup.set_defaults(func=cmd_supervise)

    p_wd = sub.add_parser("watchdog", help="Run stateless watchdog health check and repair")
    p_wd.add_argument("--hub-url", default="http://127.0.0.1:8765")
    p_wd.add_argument("--macos-notify", action="store_true")
    p_wd.add_argument("--data-dir", default=None)
    p_wd.set_defaults(func=cmd_watchdog)

    p_wr = sub.add_parser("workers-run", help="Run all configured local Mac workers against local or cloud Hub")
    p_wr.add_argument("--hub-url", default="https://feravyx.com/agenthub")
    p_wr.add_argument("--tokens-file", default=".hub_state/worker_tokens.json")
    p_wr.add_argument("--repo-path", default="")
    p_wr.add_argument("--poll-interval", type=float, default=30.0)
    p_wr.add_argument("--once", action="store_true")
    p_wr.set_defaults(func=cmd_workers_run)

    p_ld = sub.add_parser("launchd", help="Generate or install macOS LaunchAgent plists")
    p_ld.add_argument("--project-root", default=None)
    p_ld.add_argument("--mode", choices=("local", "cloud"), default="local")
    p_ld.add_argument("--hub-url", default="https://feravyx.com/agenthub")
    p_ld.add_argument("--tokens-file", default=None)
    p_ld.add_argument("--apply", action="store_true", help="Write plists to ~/Library/LaunchAgents and lint with plutil")
    p_ld.add_argument("--data-dir", default=None)
    p_ld.set_defaults(func=cmd_launchd)

    p_cg = sub.add_parser("provision-chatgpt-identity", help="Create a restricted ChatGPT agent identity")
    p_cg.add_argument("--name", default="chatgpt_planner")
    p_cg.add_argument("--project-id", default=None)
    p_cg.add_argument("--ttl-days", type=int, default=14)
    p_cg.add_argument("--data-dir", default=None)
    p_cg.set_defaults(func=cmd_provision_chatgpt_identity)

    p_mcp = sub.add_parser("mcp-serve", help="Serve the scoped MCP endpoint for ChatGPT/MCP clients (loopback)")
    p_mcp.add_argument("--host", default="127.0.0.1")
    p_mcp.add_argument("--port", type=int, default=8766)
    p_mcp.add_argument("--allowed-host", action="append", help="Public tunnel hostname to accept in the Host header")
    p_mcp.add_argument("--data-dir", default=None)
    p_mcp.set_defaults(func=cmd_mcp_serve)

    p_mcps = sub.add_parser("mcp-stdio", help="MCP over stdio for a local client (ChatGPT desktop plugin)")
    p_mcps.add_argument("--identity", default="automation", help="Key in the token file (not secret)")
    p_mcps.add_argument("--token-file", default=".hub_state/mcp_tokens.json")
    p_mcps.add_argument("--data-dir", default=None)
    p_mcps.set_defaults(func=cmd_mcp_stdio)

    p_amcp = sub.add_parser("agent-mcp", help="MCP over stdio for an agent's desktop app (next instruction / report)")
    p_amcp.add_argument("--identity-file", required=True, help="Private 0600 JSON with hub_url, agent_id, agent_name, token")
    p_amcp.set_defaults(func=cmd_agent_mcp)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
