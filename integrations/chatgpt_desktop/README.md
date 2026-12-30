# FERAVYX private plugin for the ChatGPT desktop app (macOS)

A personal, local plugin. ChatGPT desktop starts the FERAVYX MCP server as a **stdio** child process on this Mac.
There is no network port, tunnel, GitHub or extra subscription, and no token in the plugin, its config, argv, a URL or a log.

## What it does

- Same 9 tools and the same planner-only permissions as the HTTP MCP server.
- One plugin per planner identity (`feravyx-automation`, later `feravyx-commerce-ai`), so each conversation is scoped to one project.
- The token is read at start-up from `.hub_state/mcp_tokens.json`. The server refuses to start if that file is readable by group or others.
- The token is re-checked on every call: revoking it in the dashboard cuts off an open session.
- The server refuses to start inside a Hub-run agent. Codex shares `~/.codex` with ChatGPT desktop, so a Hub-run agent must never get planner tools.

## Install (about 2 minutes)

1. Install the plugin files. This writes only `~/.codex/plugins/feravyx-automation/` and `~/.agents/plugins/marketplace.json`.
   ```sh
   cd path/to/feravyx-agent-hub
   python3 integrations/chatgpt_desktop/install_plugin.py --identity automation --dry-run   # preview
   python3 integrations/chatgpt_desktop/install_plugin.py --identity automation
   ```
2. Quit ChatGPT completely (⌘Q) and reopen it. Version 26.1117 or later is needed.
3. Open **Plugins**. Choose the source **FERAVYX (local)**, open **FERAVYX (automation)** and press **+ / Install**.
4. If macOS asks whether ChatGPT may access the folder where the Hub lives, allow it.
5. Set the permission: Settings → Plugins → FERAVYX (automation) → Permission → **Allow read-only tools**. ChatGPT then asks before every write: create task, send feedback.
6. Start a new chat (if ChatGPT shows **Chat / Work**, choose **Work**). Type `@FERAVYX` and ask:
   *"Show FERAVYX hub status and list my projects."*

## If it does not appear or fails

- The plugin is not listed: check `~/.agents/plugins/marketplace.json` and restart ChatGPT. Some ChatGPT plans may not offer personal plugins with local MCP.
- The tools fail: run the launcher by hand, which must print `feravyx-mcp: stdio session started.`
  ```sh
  echo '{"jsonrpc":"2.0","id":1,"method":"ping"}' | ~/.codex/plugins/feravyx-automation/bin/feravyx-mcp
  ```

## Remove or revoke

- Remove the plugin: `python3 integrations/chatgpt_desktop/install_plugin.py --identity automation --uninstall`, then uninstall it in ChatGPT → Plugins.
- Revoke access immediately: dashboard → Agents → `chatgpt_automation` → **Revoke**.
