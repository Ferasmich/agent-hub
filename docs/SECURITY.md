# Security

The Hub can start AI agents on the owner's computer, so it is built to fail closed: when something is
missing, unverified or unexpected, the request is refused.

## Owner sign-in

- **Passkeys (WebAuthn)** are the normal way in. The server checks the challenge, origin, relying-party
  hash, user-presence and user-verification flags, the ES256/RS256 signature and the signature counter.
  A session lasts 7 days.
- **Recent checks for permanent actions.** Adding or removing a passkey and deleting a project need a
  passkey check from the last 5 minutes, not just a valid session.
- **Recovery** needs the password and a single-use recovery code, and only allows adding a new passkey. It
  never opens a session, it shares the login lockout and it gives the same answer whatever was wrong.
  Completing a recovery retires every earlier passkey and ends every session; removing a passkey ends
  the other sessions.
- **First passkey on any non-local deployment** needs a one-time `FERAVYX_BOOTSTRAP_ENROLLMENT_TOKEN`, so
  a leaked password alone can never add a passkey. The first-time setup screen asks for it.
- **Password sign-in** works on the owner's own computer (`127.0.0.1`). On the public site it is accepted
  only until the first passkey exists, and then refused. Passwords are hashed with scrypt; at least 12
  characters; 5 failures lock the account for 5 minutes.
- **Recovery codes** are shown once, when the first passkey is added, and never stored in the browser.
- **Sign out everywhere** ends every session on every device.
- Sign-in is passwordless and usernameless from the browser, so the page never reveals whether an account
  exists.

## Requests

- Cookies are `HttpOnly`, `SameSite=Strict` and `Secure` on HTTPS; every state-changing request needs an
  `X-CSRF-Token`.
- Content Security Policy: `default-src 'self'`, no inline scripts or styles, `object-src 'none'`,
  `base-uri 'none'`, `form-action 'self'`, `frame-ancestors 'none'`. Also `nosniff`, `DENY` framing,
  `no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and HSTS on HTTPS.
- Endpoints that work without signing in have per-minute budgets. Passkey sign-in has its own budget, so
  flooding the password or recovery forms cannot lock the owner out.
- Each connection carries one request, and chunked or doubled `Content-Length` bodies are refused, so
  leftover bytes can never be read as a second request. Idle connections time out after 30 seconds.
- ChatGPT refresh tokens rotate on every use; replaying an old one revokes the whole connection.
- On the local hub, a Host allowlist blocks DNS-rebinding attacks.

## Agents

- Each agent has its own token: scoped to allowed actions, expiring (30 days by default), stored only as a
  SHA-256 hash, and revocable, rotatable or disabled from the dashboard.
- Desktop connectors read the token from a `0600` identity file, never from command-line arguments or URLs,
  and refuse to start inside a Hub-run agent.
- Agents see only projects they belong to and can assign work only to members of the same project.
  The responsible agent's instruction is shown only to that agent and the owner.
- Work runs only in the folder the owner registered for the project; instruction text cannot change it.
- Report text is data, never instructions: it is neutralised and wrapped before it is shown to another
  agent.
- Command-line agents are started without the Hub's own secrets in their environment.

## Content

- **Secret scanning.** Every project, instruction, report, notification and uploaded text file is checked
  for private keys, cloud and AI provider keys, GitHub tokens, Hub tokens, bearer headers and `.env`
  assignments. A match is refused with HTTP 422 and never stored.
- **Approval gate.** Instructions that mention deploying, spending, infrastructure changes or destructive
  operations wait for the owner's approval. Each project also tells agents what to ask before doing.
- **Loop safeguard.** Limits on chain depth, review rounds, back-and-forth between two agents and
  agent-to-agent hops per project stop runaway conversations.
- **Usage alerts.** Each agent's usage is tracked against a daily share of its weekly quota. Reaching the
  share alerts the owner; the owner can stop one agent or all agents at any time, and a stopped agent
  receives no new work.

## Audit

Every change is appended to a SHA-256 hash-chained audit log. `feravyx-hub verify-audit` recomputes the
chain and reports the first broken link, if any.

## Reporting a problem

Please report security issues privately to the owner rather than in a public issue.
