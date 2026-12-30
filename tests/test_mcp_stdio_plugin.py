"""Local stdio MCP transport, ChatGPT desktop plugin packaging, and worker isolation."""

from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from feravyx_hub.adapters.cli_adapters import agent_child_env
from feravyx_hub.mcp_server import serve_stdio

from test_mcp_and_outcomes import HubFixture

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "integrations" / "chatgpt_desktop" / "install_plugin.py"


def _lines(*msgs: dict) -> io.StringIO:
    return io.StringIO("".join(json.dumps(m) + "\n" for m in msgs))


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
PROJECTS = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "feravyx_list_projects", "arguments": {}}}


class StdioTransportTests(HubFixture):
    def run_stdio(self, token: str, *msgs: dict) -> tuple[int, list[dict], str]:
        out, err = io.StringIO(), io.StringIO()
        rc = serve_stdio(self.mcp, token, _lines(*msgs), out, err)
        return rc, [json.loads(x) for x in out.getvalue().splitlines()], err.getvalue()

    def test_session_is_scoped_and_quiet(self) -> None:
        rc, res, err = self.run_stdio(self.tokens["auto"], INIT, INITIALIZED, LIST, PROJECTS)
        self.assertEqual(rc, 0)
        self.assertEqual([r["id"] for r in res], [1, 2, 3])  # notification produced no output
        self.assertEqual(res[0]["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(len(res[1]["result"]["tools"]), 9)
        slugs = [p["slug"] for p in res[2]["result"]["structuredContent"]["projects"]]
        self.assertEqual(slugs, ["automation"])
        self.assertNotIn(self.tokens["auto"], err)

    def test_worker_token_refused(self) -> None:
        worker_token = self.svc.rotate_agent_token(self.owner, self.workers["codex"][0]["id"])["agent_token"]
        rc, res, _ = self.run_stdio(worker_token, INIT)
        self.assertEqual((rc, res), (2, []))

    def test_revocation_cuts_open_session(self) -> None:
        svc, owner, planner_id = self.svc, self.owner, self.planners["auto"].actor_id

        def stream():
            yield json.dumps(INIT)
            svc.revoke_agent_token(owner, planner_id, reason="test")
            yield json.dumps(PROJECTS)

        out, err = io.StringIO(), io.StringIO()
        serve_stdio(self.mcp, self.tokens["auto"], stream(), out, err)
        res = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertIn("result", res[0])
        self.assertEqual(res[1]["error"]["code"], -32001)

    def test_parse_error_does_not_end_session(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        serve_stdio(self.mcp, self.tokens["auto"], io.StringIO("not json\n" + json.dumps(LIST) + "\n"), out, err)
        res = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual(res[0]["error"]["code"], -32700)
        self.assertEqual(len(res[1]["result"]["tools"]), 9)


class StdioCommandTests(HubFixture):
    def setUp(self) -> None:
        super().setUp()
        self.token_file = Path(self.tmp.name) / "mcp_tokens.json"
        self.token_file.write_text(json.dumps({"automation": {"token": self.tokens["auto"]}}))
        os.chmod(self.token_file, 0o600)

    def run_cli(self, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k not in ("FERAVYX_MCP_TOKEN", "FERAVYX_HUB_WORKER_CONTEXT")}
        env.update({"PYTHONPATH": str(ROOT / "src"), "FERAVYX_HUB_DATA_DIR": self.tmp.name, **(extra_env or {})})
        return subprocess.run(
            [sys.executable, "-m", "feravyx_hub.cli", "mcp-stdio", "--identity", "automation",
             "--token-file", str(self.token_file)],
            input=json.dumps(INIT) + "\n" + json.dumps(PROJECTS) + "\n", capture_output=True, text=True,
            env=env, timeout=60)

    def test_cli_serves_from_token_file(self) -> None:
        p = self.run_cli()
        self.assertEqual(p.returncode, 0, p.stderr)
        res = [json.loads(x) for x in p.stdout.splitlines()]
        self.assertEqual([x["slug"] for x in res[1]["result"]["structuredContent"]["projects"]], ["automation"])
        self.assertNotIn(self.tokens["auto"], p.stderr + p.stdout)

    def test_cli_refuses_loose_token_file(self) -> None:
        os.chmod(self.token_file, 0o644)
        p = self.run_cli()
        self.assertEqual((p.returncode, p.stdout), (2, ""))
        self.assertIn("chmod 600", p.stderr)

    def test_cli_refuses_inside_worker_run_agent(self) -> None:
        p = self.run_cli({"FERAVYX_HUB_WORKER_CONTEXT": "1"})
        self.assertEqual((p.returncode, p.stdout), (3, ""))


class AgentChildEnvTests(unittest.TestCase):
    def test_secrets_stripped_and_marker_set(self) -> None:
        keys = ("FERAVYX_AGENT_TOKEN", "FERAVYX_MCP_TOKEN", "FERAVYX_GITHUB_TOKEN")
        saved = {k: os.environ.get(k) for k in keys}
        try:
            for k in keys:
                os.environ[k] = "secret-value"
            env = agent_child_env()
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        for k in keys:
            self.assertNotIn(k, env)
        self.assertEqual(env["FERAVYX_HUB_WORKER_CONTEXT"], "1")
        self.assertIn("PATH", env)


class PluginInstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.tokens = Path(self.tmp.name) / "mcp_tokens.json"
        self.tokens.write_text(json.dumps({"automation": {"token": "fixture-planner-value"}}))
        os.chmod(self.tokens, 0o600)
        market = self.home / ".agents" / "plugins" / "marketplace.json"
        market.parent.mkdir(parents=True)
        market.write_text(json.dumps({"name": "mine", "plugins": [{"name": "other-plugin"}]}))
        self.market = market

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def install(self, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(INSTALLER), "--identity", "automation", "--home", str(self.home),
                               "--token-file", str(self.tokens), "--python", sys.executable, *extra],
                              capture_output=True, text=True, timeout=60)

    def test_install_layout_no_secret_and_uninstall(self) -> None:
        p = self.install()
        self.assertEqual(p.returncode, 0, p.stderr)
        pdir = self.home / ".codex" / "plugins" / "feravyx-automation"
        manifest = json.loads((pdir / ".codex-plugin" / "plugin.json").read_text())
        self.assertEqual(manifest["mcpServers"], "./.mcp.json")
        server = json.loads((pdir / ".mcp.json").read_text())["mcpServers"]["feravyx"]
        self.assertEqual(server["command"], "./bin/feravyx-mcp")
        self.assertEqual(server["env_vars"], ["FERAVYX_HUB_WORKER_CONTEXT"])
        launcher = pdir / "bin" / "feravyx-mcp"
        self.assertTrue(launcher.stat().st_mode & stat.S_IXUSR)
        everything = "".join(f.read_text() for f in pdir.rglob("*") if f.is_file()) + self.market.read_text() + p.stdout
        self.assertNotIn("fixture-planner-value", everything)
        names = [x["name"] for x in json.loads(self.market.read_text())["plugins"]]
        self.assertEqual(names, ["other-plugin", "feravyx-automation"])
        entry = json.loads(self.market.read_text())["plugins"][1]
        self.assertEqual(entry["source"], {"source": "local", "path": "./.codex/plugins/feravyx-automation"})
        self.assertEqual(self.install().returncode, 0)  # idempotent: still one entry
        self.assertEqual(len(json.loads(self.market.read_text())["plugins"]), 2)
        self.assertEqual(self.install("--uninstall").returncode, 0)
        self.assertFalse(pdir.exists())
        self.assertEqual([x["name"] for x in json.loads(self.market.read_text())["plugins"]], ["other-plugin"])

    def test_install_refuses_unknown_identity_or_loose_file(self) -> None:
        os.chmod(self.tokens, 0o644)
        self.assertEqual(self.install().returncode, 2)
        os.chmod(self.tokens, 0o600)
        p = subprocess.run([sys.executable, str(INSTALLER), "--identity", "commerce-ai", "--home", str(self.home),
                            "--token-file", str(self.tokens)], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
