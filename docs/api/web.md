# Web app API (P2P-AI-Web)

The web app is the chat and admin website (`P2P-AI-Web/TypeScript`, Next.js). Its routes serve the browser pages, and
scripts can call them with a web API key. The web app stores users, sessions, keys, conversations and usage in SQLite.
For inference it calls the gateway with a per-user gateway key, so users never see a gateway key.

* **Base URL:** `http://127.0.0.1:3000` in development. Behind the loopback ingress in the Compose stacks.
* **Source:** `P2P-AI-Web/TypeScript/src/app/api/**/route.ts` (one folder per route). Shared checks are in
  `src/lib/http.ts` (`authed()` and `open()`), sign-in in `src/lib/auth.ts`.
* **Feature guides:** [onboarding.md](../features/onboarding.md), [mfa.md](../features/mfa.md),
  [password-hashing.md](../features/password-hashing.md), [project-instructions.md](../features/project-instructions.md),
  [web-results.md](../features/web-results.md), [health-endpoints.md](../features/health-endpoints.md),
  [p2p-web-decentralized-network.md](../features/p2p-web-decentralized-network.md). Configuration:
  [web-env.md](../configuration/web-env.md).

## Authentication

| How | When | Notes |
|---|---|---|
| Session cookie `p2p_session` | the browser, after `POST /api/auth/login` | `HttpOnly`, `SameSite=Lax`, `Secure` when `COOKIE_SECURE=true` (the default in production builds). Every write also needs the `X-CSRF-Token` header from `GET /api/auth/me`, and a same-origin `Origin` |
| `Authorization: Bearer p2p_sk_...` | scripts | A web API key from `POST /api/api-keys`. No CSRF token needed |
| `Authorization: Bearer p2p_peer_...` | the legacy peer agent | Only on `POST /api/gateway/heartbeat` |

"user" below means any signed-in user (session or web API key). "admin" means a user with the admin role. With
`MFA_REQUIRE_ADMIN=true` an admin must have two-step sign-in on before admin routes work. "public" routes are
rate-limited per IP.

## Sign-in, accounts and keys

| Method | Path | Auth | What it does |
|---|---|---|---|
| `POST` | `/api/auth/register` | public | Create an account `{email, name, password}` (10 to 256 characters, NIST SP 800-63B) |
| `POST` | `/api/auth/login` | public | Sign in `{email, password}`; sets the session cookie, or returns an MFA challenge for a two-step account |
| `POST` | `/api/auth/mfa/verify` | public, needs a live challenge | Step 2 of sign-in `{challenge, code}` (authenticator or recovery code) or `{challenge, passkey}` (the browser's passkey answer); sets a new session |
| `POST` | `/api/auth/logout` | public | Clear the caller's own cookie |
| `GET` | `/api/auth/account` | public | Whether "Sign in with a P2P-AI account" is offered here, and the account service's host for the button `{enabled, host}` ([web-account-sign-in.md](../features/web-account-sign-in.md)) |
| `GET` | `/api/auth/account/start` | public, 20 per client | Redirect (302) to the configured account service; sets a 10-minute, HttpOnly, path-scoped state cookie |
| `GET` | `/api/auth/account/callback` | public, 20 per client, needs the state cookie | Finish the account sign-in with the returned code, start a normal session and go to `/app`; every failure goes to `/login?account_error=<fixed code>` |
| `GET` | `/api/auth/me` | user | The signed-in user, CSRF token, limits and MFA state |
| `GET` | `/api/auth/mfa` | user | MFA status: on (any factor), authenticator app on or pending, recovery codes left, passkeys (names and dates only) |
| `POST` | `/api/auth/mfa/setup` | user (session only) | Start enrollment `{password}`: a new TOTP secret and `otpauth://` URI, shown once |
| `POST` | `/api/auth/mfa/enable` | user (session only) | Confirm `{code}`, turn MFA on, return 10 recovery codes once, sign out other sessions |
| `POST` | `/api/auth/mfa/disable` | user (session only) | Turn MFA off `{password, code}` |
| `POST` | `/api/auth/mfa/recovery-codes` | user (session only) | Replace the recovery codes `{password, code}` |
| `POST` | `/api/auth/mfa/passkeys/options` | user (session only) | Start adding a passkey `{password}`: options for `navigator.credentials.create`; 503 without `WEB_WEBAUTHN_ORIGIN` ([mfa.md](../features/mfa.md#passkeys-webauthn-2026-12-07)) |
| `POST` | `/api/auth/mfa/passkeys` | user (session only) | Finish adding it `{credential, name?}`; the account's first factor also returns 10 recovery codes once and signs out other sessions |
| `DELETE` | `/api/auth/mfa/passkeys/{id}` | user (session only) | Remove one of the caller's passkeys `{password, code}` (authenticator or recovery code) |
| `POST` | `/api/auth/mfa/passkey-options` | public, needs a live challenge | Sign-in step 2 with a passkey `{challenge}`: options for `navigator.credentials.get`; then `POST /api/auth/mfa/verify {challenge, passkey}` |
| `GET` | `/api/api-keys` | user | The user's web API keys (never the secrets) |
| `POST` | `/api/api-keys` | user | Create a web API key `{name}`; the secret is shown once |
| `DELETE` | `/api/api-keys/{id}` | user | Revoke one of the user's own keys |
| `GET` | `/api/onboarding` | user | First-steps progress for the Getting started page |

## Chat and models

| Method | Path | Auth | What it does |
|---|---|---|---|
| `POST` | `/api/ui/chat/tools` | user | A chat message whose model may use tools: `{conversationId, projectId, model, prompt, use: {project_id, tools, tool_shares?, tools_run_on?}}`. Starts an agent run and answers `{conversationId, runId}` ([tool-places.md](../features/tool-places.md)) |
| `POST` | `/api/ui/chat/tools/{run}` | user, owner of the chat | Stores and returns the answer when the run has ended: `{done, content}` |
| `POST` | `/api/ui/chat` | user | The web chat: Server-Sent Events with stage progress, ETA and tokens; saves the conversation |
| `POST` | `/api/v1/chat/completions` | user | OpenAI-compatible chat (stream or not, tools, usage) through the gateway. Optional project via `X-P2P-Project` or `p2p_project` |
| `GET` | `/api/v1/models` | user | OpenAI-compatible model list |
| `POST` | `/api/chat` | user | Ollama-compatible chat (NDJSON by default); same optional project |
| `POST` | `/api/generate` | user | Ollama-compatible generate; the project's instructions come before `system` |
| `GET` | `/api/tags` | user | Ollama-compatible model list |
| `GET` | `/api/models` | user | The model list the chat page shows; in gateway mode, what the real nodes serve now |
| `GET` | `/api/version` | public | `{version}` |

## Conversations, projects and results

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/api/conversations` | user | The user's conversations, `?projectId=` filter |
| `POST` | `/api/conversations` | user | Start a conversation |
| `GET` | `/api/conversations/{id}` | user (owner) | One conversation with its messages |
| `PATCH` | `/api/conversations/{id}` | user (owner) | Change `title`, `model` or `projectId` (move it to a project) |
| `DELETE` | `/api/conversations/{id}` | user (owner) | Delete it |
| `GET` | `/api/projects` | user | The user's projects (web app projects: instructions, temperature, output length) |
| `POST` | `/api/projects` | user | Create a project |
| `GET` | `/api/projects/{id}` | user (owner) | One project |
| `PATCH` | `/api/projects/{id}` | user (owner) | Change it |
| `DELETE` | `/api/projects/{id}` | user (owner) | Delete it; its chats move to "Chats", they are not deleted |
| `GET` | `/api/artifacts` | user | The user's run outputs and exports from the gateway |
| `GET` | `/api/artifacts/{id}/download` | user (owner) | Stream one artifact, always as an attachment |
| `GET` | `/api/usage` | user | Own usage and limits; admins may ask `?scope=all` |
| `GET` · `POST` · `PUT` | `/api/experimental/{path}` | user | Allow-listed proxy to the gateway's experimental routes as the signed-in user: `overview`, `projects`, `projects/{id}/experimental`, `projects/{id}/proposals[/{proposal}/accept|dismiss|snooze]`, `missions[/stats|/{id}[/events|/pause|/resume|/stop|/dossier]]`, `runs/{id}/approvals`. Anything else answers 404 |

## Network, peers and joining

These routes belong to the web app's own peer registry, fed by the legacy peer agent. Real inference nodes attach to the
gateway instead ([node-port.md](node-port.md)).

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/api/network` | user | Network overview for regular users: aggregates only, no peer ids |
| `GET` | `/api/join` | user | The machines this user enrolled and their approval state |
| `POST` | `/api/join` | user | Enroll a machine `{label}`: returns a one-time peer token and the peer-agent command. The peer stays pending until an admin approves it |
| `POST` | `/api/gateway/heartbeat` | peer token | Heartbeat from the peer agent: range-checked hardware, load and loaded models |
| `GET` | `/api/gateway/status` | admin | Live clusters and nodes from the gateway's `/v1/status`, plus per-key usage caps |
| `GET` | `/api/gateway/network` | admin | Decentralized-network view: own node counts, other gateways with reputation, recommendations, federation state |
| `GET` | `/api/peers` | admin | Every peer in the web app's registry |
| `POST` | `/api/peers` | admin | `{action: "rebalance"\|"tick"}` |
| `PATCH` | `/api/peers/{id}` | admin | Set `adminStatus` (active, pending, maintenance, disabled), cluster or models |
| `DELETE` | `/api/peers/{id}` | admin | Remove a peer |
| `GET` | `/api/clusters` | admin | The web app's cluster list |
| `PATCH` | `/api/clusters/{id}` | admin | Change one cluster |

## Workspaces

The website's own key for the signed-in person is added on the server; the browser never sees it. Only the routes below are
passed on, and downloads are always attachments ([features/peer-spaces.md](../features/peer-spaces.md)).

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/api/workspaces/{path}` | session | Offers, workspaces, files, folders, archives and logs of `/v1/spaces/…` |
| `POST` | `/api/workspaces/{path}` | session, same origin | Open, exec, pause, resume, renew, snapshot, preview, make a folder |
| `PUT` | `/api/workspaces/{path}` | session, same origin | Upload a file or an archive (streamed) |
| `DELETE` | `/api/workspaces/{path}` | session, same origin | Close a workspace, remove a file or a saved copy |

## Administration and health

| Method | Path | Auth | What it does |
|---|---|---|---|
| `GET` | `/api/users` | admin | Every user with role, state and limits |
| `PATCH` | `/api/users/{id}` | admin | Change role, disable, set caps, or reset a locked-out user's MFA (not one's own) |
| `GET` | `/api/settings` | admin | Network-wide defaults (caps, concurrency) |
| `PATCH` | `/api/settings` | admin | Change known settings only; numbers or `unlimited` |
| `GET` | `/api/admin/audit` | admin | The newest 200 audit entries |
| `GET` | `/api/health` | public | Web liveness: the process and its database answer. Never looks at the gateway |
| `GET` | `/api/health/inference` | public | Inference readiness (gateway, nodes, models), verdicts only, cached 10 s; 503 when not ready |

## How it is secure

* **Server-side authorization** on every route through `authed()`, with the role checked on the server (OWASP ASVS V4,
  CWE-602). Owner-scoped SQL on every user object, so another user's id answers 404 (OWASP API1:2023, CWE-639).
* **CSRF:** a per-session token in `X-CSRF-Token` and a same-origin `Origin` check on every write from a browser
  (CWE-352).
* **Passwords and MFA:** Argon2id with transparent upgrade of older scrypt hashes, constant-time sign-in for unknown users,
  per-IP and per-account throttling, TOTP with one-time codes, a fresh session id after sign-in (CWE-208, CWE-307,
  CWE-384, NIST SP 800-63B).
* **Validation:** every body goes through a `zod` schema with lengths and ranges (CWE-20). The experimental proxy matches
  paths against an allow-list with exact id formats before it calls the gateway (CWE-918).
* **Secrets:** gateway keys stay on the server; tokens are shown once and stored as SHA-256 (CWE-522, CWE-256).
* **Health routes** return verdicts only, no hosts, keys or node names (CWE-200).

## Test evidence

* Web unit tests: `npm test` in `P2P-AI-Web/TypeScript` (run by `scripts/test-all.sh`), and the authenticated web smoke in
  the P2P Docker run ([p2p-docker-smoke.md](../commands/p2p-docker-smoke.md)). Runs are archived under
  `HistoryTest/runs/`.
* Route coverage of this page: [check-api-docs.md](../commands/check-api-docs.md#test-evidence).
