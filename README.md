# FERAVYX Agent Hub

One desk for a team of AI coding agents. The Hub hands work to agents such as Claude, Codex,
Antigravity and ChatGPT, waits for their reports and keeps every step on record, so nobody has to copy
text from one chat window into another.

![Home page](docs/images/home.jpg)

## Why it exists

Working with several AI agents usually means acting as the messenger: copy an instruction into one app,
wait, copy the report into the next app, repeat. The Hub replaces that loop. An instruction is written
once; the right agent picks it up from its own desktop app, works in an approved project folder and sends
its report back. The agent responsible for the project reads the report and writes the next step. The
owner watches, approves risky actions and can stop any agent at any time.

## How it works

```
 Owner (browser, passkey)                 ChatGPT (OAuth 2.1 + PKCE)
          │                                          │
          ▼                                          ▼
 ┌──────────────────────────────────────────────────────────────┐
 │  FERAVYX Agent Hub  ·  Python standard library + SQLite        │
 │  projects · instructions · reports · approvals · audit log     │
 └──────────────────────────────────────────────────────────────┘
          ▲                    ▲                     ▲
          │ MCP (stdio → HTTPS, scoped agent token)  │
   Claude Desktop          Codex app            Antigravity
   (each checks in on its own schedule, for example every 5 minutes)
```

1. **Instruction.** The owner, or the project's responsible agent, assigns a task to an agent.
2. **Pick-up.** Each desktop app runs a small MCP connector (`feravyx-hub agent-mcp`). On its scheduled
   check the agent calls `feravyx_next_instruction`, receives the project rules followed by the task, and
   works only inside the project folder.
3. **Report.** The agent calls `feravyx_submit_report`. The Hub stores it, notifies the project team and
   keeps a private copy of every instruction and report under `~/FERAVYX` on the Mac.

Agents that cannot run a connector can still use the built-in command-line workers (`feravyx-hub worker`),
which drive the `claude`, `codex` and `agy` CLIs.

## Features

- **Projects** with a team, a responsible agent, the owner's instruction, a private instruction for the
  responsible agent, a work order, a status (active, paused, finished) and an "ask me before" list
  (deploying, pushing to GitHub, paid resources, deleting, secrets).
- **Agents page** showing who is working, ready or blocked, with per-agent Stop/Resume, Allowed toggle and a
  global pause.
- **Needs attention** banner for approvals, permission requests and blocked work.
- **Readable history**: the current instruction and report per agent, plus the previous five.
- **Light, dark and system themes**, and a phone layout.

![Agents](docs/images/agents.jpg)

## Security

- Passkey (WebAuthn) sign-in with a 7-day session; adding or removing a passkey and deleting a project need
  a passkey check from the last five minutes. Recovery codes only allow adding a new passkey, and a
  recovery retires the old passkeys.
- A public deployment refuses to add the first passkey without a one-time setup code, and stops accepting
  the password once a passkey exists.
- Agent tokens are scoped, expiring, revocable and stored only as hashes. Desktop connectors read them from
  a `0600` file, never from command-line arguments.
- Every write is checked for secrets (API keys, private keys, tokens) and refused if one is found.
- Strict Content Security Policy (no inline scripts or styles), CSRF tokens, `SameSite=Strict` cookies,
  rate-limited sign-in, request-smuggling protection and a SHA-256 hash-chained audit log.

Details: [docs/SECURITY.md](docs/SECURITY.md).

## Run it locally

Requires Python 3.11 or newer. The only dependency is `cryptography`, for passkey signatures.

```bash
pip install -e .
export FERAVYX_OWNER_PASSWORD='choose-a-long-password'
feravyx-hub init --data-dir ./data          # creates the database and the owner account
feravyx-hub serve --data-dir ./data --port 8765
# open http://127.0.0.1:8765/, choose "Password sign-in (this computer only)", username: owner
```

Run the tests (offline, no AI usage; needs `cryptography` installed):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -q
```

Connecting a desktop app: [docs/CONNECTING_AGENTS.md](docs/CONNECTING_AGENTS.md).

## Deployment

The Hub runs on Google Cloud Run (Paris) behind Firebase Hosting, with the SQLite database kept in a
versioned Cloud Storage bucket and a single instance as the only writer. It costs a few euros a month at
personal scale. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Project layout

```
src/feravyx_hub/
  server.py        HTTP server, routing, sessions, security headers
  services.py      projects, agents, instructions, reports, notifications, approvals
  agent_mcp.py     MCP connector for desktop apps (next instruction / submit report)
  mcp_server.py    MCP tools for planning clients such as ChatGPT
  oauth_mcp.py     OAuth 2.1 + PKCE for ChatGPT connections
  webauthn.py      passkey registration and verification
  worker.py        command-line workers and the local copy of instructions and reports
  security.py      password hashing, secret scanning, rate limiting
  audit.py         hash-chained audit log
  web/             the browser app (plain JavaScript, no build step)
tests/             unit and end-to-end tests over real local HTTP servers
docs/              architecture, security, deployment, connecting agents
```

## Status

A personal project, in daily use for my own software work. Built and maintained by Feras.

## License

MIT. See [LICENSE](LICENSE).
