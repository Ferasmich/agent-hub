# Connecting an agent's desktop app

Any desktop app that can run a local MCP server can take instructions from the Hub. The app starts
`feravyx-hub agent-mcp`, which offers three tools:

| Tool | What it does |
| --- | --- |
| `feravyx_next_instruction` | Claims the next instruction for this agent (project rules first, then the task), starts it and keeps it alive. Returns the same one again if it is still open, or "nothing to do". |
| `feravyx_submit_report` | Sends the report: status (`completed`, `partial`, `failed`, `blocked`, `waiting_for_permission`), a one-line summary and the full text. |
| `feravyx_my_status` | Shows what the agent is holding. |

Every check also tells the Hub when the app last checked in, so the agents page can show it as ready.

## 1. Create the identity file

Each agent has its own token. Get it once from the Hub (register the agent, or rotate its token with
`POST /api/v1/agents/{id}/rotate-token`) and store it in a private file:

```bash
mkdir -p ~/.config/feravyx && chmod 700 ~/.config/feravyx
cat > ~/.config/feravyx/agent-codex.json <<'EOF'
{"hub_url": "https://example.com/agenthub", "agent_id": "agt_…", "agent_name": "codex", "token": "fha_…"}
EOF
chmod 600 ~/.config/feravyx/agent-codex.json
```

The connector refuses to start if the file can be read by anyone else.

## 2. Register the connector in the app

The command is the same everywhere (use the full path to your Python if needed):

```
python3 -m feravyx_hub.cli agent-mcp --identity-file ~/.config/feravyx/agent-codex.json
```

- **Claude Desktop (chat):** add it under `mcpServers` in
  `~/Library/Application Support/Claude/claude_desktop_config.json`.
- **Claude Code / Claude Desktop Code tab:**
  `claude mcp add feravyx --scope local -- python3 -m feravyx_hub.cli agent-mcp --identity-file …`
- **Codex (ChatGPT app or CLI):** add a `[mcp_servers.feravyx]` table with `command` and `args` to
  `~/.codex/config.toml`.
- **Antigravity:** add it under `mcpServers` in `~/.gemini/antigravity/mcp_config.json` (the app) and, for
  the `agy` command line, with `agy mcp add`.

If the Hub is not installed as a package, add `"env": {"PYTHONPATH": "/path/to/feravyx-agent-hub/src"}`.
Restart the app fully after changing its configuration.

## 3. Ask it to check on a schedule

In a new chat in the project folder, give the agent a standing instruction such as:

> Every 5 minutes: call `feravyx_next_instruction`. If there is nothing, reply "Nothing to do" and stop.
> If there is an instruction, follow the rules at the top, work only in its folder, then call
> `feravyx_submit_report` once.

Claude Code uses `/loop 5m …`; Codex and Antigravity offer scheduled checks in the chat. Each check uses a
little of the app's usage even when there is nothing to do, and the chat grows over time, so start a fresh
chat now and then.

## Removing access

Revoke or disable the agent in the Hub; the connector stops working at its next call. Then remove the
`feravyx` entry from the app's configuration and delete the identity file.
