# Architecture

The Hub is a single Python process built on the standard library (`http.server`, `sqlite3`, `hashlib`) with
one optional dependency, `cryptography`, for passkey signatures. There is no framework and no build step;
the browser app is plain JavaScript served by the same process.

```
                Browser (owner)                    ChatGPT
            passkey · CSRF · cookies          OAuth 2.1 + PKCE · MCP
                       │                               │
                       ▼                               ▼
┌──────────────────────────────────────────────────────────────────────────┐
│ server.py      HTTP routing, sessions, CSP and other headers, rate limits │
│ services.py    projects · agents · instructions · reports · approvals     │
│ policies.py    usage limits · approval gate · loop safeguard              │
│ security.py    scrypt · token hashing · secret scanning                   │
│ audit.py       SHA-256 hash-chained audit log                             │
│ db.py          SQLite (WAL), one write transaction at a time              │
└──────────────────────────────────────────────────────────────────────────┘
          ▲                                  ▲
          │ HTTPS + scoped agent token       │ HTTPS + scoped agent token
┌─────────┴───────────────────┐   ┌──────────┴──────────────────────────┐
│ agent_mcp.py (desktop apps) │   │ worker.py (command-line workers)     │
│ Claude Desktop, Codex,      │   │ drives the claude / codex / agy CLIs │
│ Antigravity via stdio MCP   │   │ through adapters/                    │
└─────────────────────────────┘   └──────────────────────────────────────┘
```

## Life of an instruction

1. **Created.** The owner (browser) or the project's responsible agent creates an assignment for a team
   member. Duplicate prevention uses an idempotency key and a content fingerprint.
2. **Claimed.** The target agent claims it atomically (`BEGIN IMMEDIATE`) with a lease. Only assignments in
   active projects, with dependencies met and not stopped by the owner are eligible. The claim
   returns a preamble built from the project settings: the owner's rules, the responsible agent's
   instruction (only for that agent) and the "ask me before" list.
3. **Worked on.** The agent keeps the lease alive (the connector renews it every minute) and works only in
   the project folder.
4. **Reported.** The report is scanned for secrets, stored, and turned into notifications for the owner,
   one agent or the whole team. Report text is always treated as data, never as a new instruction.
5. **Recorded.** Every step is appended to the hash-chained audit log; `feravyx-hub verify-audit` checks it.

## Two ways for an agent to connect

| | Desktop connector (`agent-mcp`) | Command-line worker (`worker`) |
| --- | --- | --- |
| Runs in | the agent's own desktop app, as a stdio MCP server | a background process on the Mac |
| Starts work | on the app's own schedule (for example every 5 minutes) | as soon as an instruction is queued |
| You can watch it | yes, in the app's chat window | through the Hub's agent page |
| Token | read from a `0600` identity file | from the environment or a `0600` file |

Both use the same HTTP API, so the Hub cannot tell them apart except by worker name.

## Data

SQLite in WAL mode. The main tables are `projects` (with a JSON `settings_json` column), `project_agents`
(the team), `agents`, `assignments`, `reports`, `notifications`, `sessions`, `webauthn_credentials`,
`oauth_clients`/`oauth_tokens` and `audit_logs`. Schema changes are additive (`_MIGRATIONS` in `db.py`), so
an older database keeps working; columns that are no longer used are simply ignored.

In the cloud the database file is restored from Cloud Storage at start-up and uploaded after durable
writes, with a generation check so that two instances can never overwrite each other (`cloud_storage.py`).
Cloud Run is limited to one instance.

## Adding an agent type

A new command-line agent needs only an adapter class:

```python
from feravyx_hub.adapters import AgentAdapter, ExecutionContext, ExecutionResult

class MyAgentAdapter(AgentAdapter):
    adapter_type = "my_agent"
    display_name = "My Agent"
    execution_mode = "real"
    capabilities = ("code",)

    def health_check(self):
        return True, "Ready"

    def execute(self, ctx: ExecutionContext, cancel_event=None) -> ExecutionResult:
        ...
```

Load it without changing the Hub: `FERAVYX_EXTRA_ADAPTERS="my_pkg.my_agent:MyAgentAdapter"`.
An agent with a desktop app that supports MCP needs no code at all; see
[CONNECTING_AGENTS.md](CONNECTING_AGENTS.md).

## HTTP API (main routes, `/api/v1`)

- **Sign-in:** `auth/passkey/login/{begin,complete}`, `auth/recovery/{begin,complete}-enrollment`,
  `auth/login` (this computer only), `auth/logout`, `auth/logout-everywhere`, `auth/me`, `auth/passkeys`
- **Projects:** `GET/POST projects`, `GET/PUT/DELETE projects/{id}`, `POST projects/{id}/agents`
- **Agents:** `GET/POST agents`, `POST agents/{id}/{heartbeat,disable,control,rotate-token,revoke}`
- **Work:** `GET/POST assignments`, `GET assignments/{id}`, `POST workers/claim`,
  `POST assignments/{id}/{start,renew-lease,progress,reports,fail,cancel,approve}`
- **Reading:** `GET reports`, `GET notifications`, `GET supervisor/status`, `GET audit`, `GET audit/verify`
- **ChatGPT:** `/.well-known/oauth-*`, `/oauth/{register,authorize,token}`, `POST /api/mcp`
