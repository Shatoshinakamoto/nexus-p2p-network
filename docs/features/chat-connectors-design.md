# Remote connectors and GitHub for chats and agent runs (design, ADR-058)

Status: **accepted** (2026-12-07; C1-C5 answered by the maintainer, who may still add review comments on the PR).
Built: CN1 and CN2 (2026-12-07), see [chat-connectors.md](chat-connectors.md). One change from s2.4: model tool names
cannot hold dots, so tools are named `<connector>__<tool>` (for example `github__get_issue`).
Docs only so far; nothing here is built yet. The maintainer chose "Design + ADR first,
then build" on 2026-12-07 for the private master's chat frontend phase PRV-23f part 2 (T4 remote connectors, P7
GitHub). Building starts after the maintainer approves this page and [ADR-058](../DECISIONS.md) and answers the
open choices in section 9.

## 1. Overview

People want a chat or an agent run to use their own services: read a GitHub issue, look up a pull request, search a
document store. Those services offer remote MCP servers that need an OAuth sign-in. Today the Go gateway has no
OAuth client, no token store and no tool kind for a remote service: its tool kinds are `host`, `sandbox`, `net`
(public web pages through a node's web runner) and the gateway's own tools.

This design adds **connectors**: remote MCP servers that an operator allows, that each key holder signs in to once,
and whose tools an agent run can call with the holder's consent. The gateway holds the OAuth tokens and makes the
calls itself. A model host (a volunteer's node) never sees a token or talks to the service, which keeps the ADR-033
rule that the model host never holds the caller's rights.

GitHub is the first connector, through GitHub's own remote MCP server, read-only first.

What problem it solves:

* Chats and agent runs can read the caller's own data in other services, which the public web tools cannot reach.
* It does so without giving tokens to the browser, to the chat app's storage or to volunteer nodes.
* It matches the NEXUS Desktop Develop tab plan (DEV-30 to DEV-32: connectors from a registry, OAuth 2.1 with PKCE,
  a per-chat switch, every call asked, results folded back as data), so both products behave the same way.

## 2. How it works

```mermaid
sequenceDiagram
  participant U as Person (chat app)
  participant G as Go gateway
  participant A as Service's authorization server
  participant M as Remote MCP server (e.g. GitHub)
  participant N as Volunteer node (model)
  U->>G: POST /v1/connectors/{id}/connect (API key)
  G->>M: GET (unauthenticated) -> 401 WWW-Authenticate resource_metadata
  G->>M: GET /.well-known/oauth-protected-resource (RFC 9728)
  G->>A: GET authorization server metadata (RFC 8414 / OIDC)
  G-->>U: authorize URL (PKCE S256, state, resource = MCP URL)
  U->>A: sign in + consent in the browser
  A->>G: GET /v1/connectors/oauth/callback?code&state&iss
  G->>A: token request (code_verifier, resource) -> access + refresh token
  G->>G: encrypt tokens (AES-256-GCM, AAD = key id + connector id), store
  Note over U,G: later, in an agent run with the connector switched on
  N-->>G: model asks for tool github.get_issue {args}
  G->>U: approval card (tool, access, target, args digest)
  U->>G: approve (digest)
  G->>M: tools/call with Bearer token (gateway only)
  M-->>G: result
  G->>N: result as untrusted data (capped, fenced), run marked "holds outside content"
```

### 2.1 Connector catalog (operator)

* `GATEWAY_CONNECTORS` (`off` default, `admin`, `all`) says which keys may use connectors at all, like
  `GATEWAY_NET_TOOLS`.
* `GATEWAY_CONNECTORS_FILE` points to an allow-list JSON file the operator writes. Each entry: `id`
  (`[a-z][a-z0-9-]{1,31}`), `name`, `mcp_url` (https only), optional `client_id` (pre-registered client),
  optional `client_id_metadata_url` (the gateway's own Client ID Metadata Document), `scopes` the operator allows,
  `toolsets` / tool allow-list, `read_only` (default true), and `max_result_bytes`.
* Only entries in the file exist. A key holder cannot add an arbitrary URL. A later phase can fill the file from
  the MCP Registry, but an operator still accepts each entry.
* The file is documented in `docs/files/connectors.md` when it is built.

### 2.2 Sign-in (per key)

* `POST /v1/connectors/{id}/connect` returns an authorization URL. The gateway follows the MCP authorization spec
  (version 2025-11-25 and later, current 2026-07-28):
  * discovers the authorization server from RFC 9728 protected resource metadata (from the `WWW-Authenticate`
    header, then the well-known path);
  * uses the authorization code flow with PKCE `S256` (OAuth 2.1);
  * sends the RFC 8707 `resource` parameter (the canonical MCP URL) in both the authorization and token requests;
  * identifies itself by a Client ID Metadata Document when the server supports it, else by a pre-registered
    client id from the operator's file. Dynamic client registration is not used (the spec now deprecates it, and it
    would create a client per gateway that nobody owns);
  * asks only for scopes that are both in the `WWW-Authenticate` challenge (or the metadata) and in the operator's
    allow-list.
* `state` is 32 random bytes, bound to the key id, connector id and PKCE verifier, single use, valid 10 minutes.
* `GET /v1/connectors/oauth/callback` checks `state`, checks the RFC 9207 `iss` value against the discovered
  issuer, swaps the code and stores the tokens. The page it returns says "connected" and closes; it carries no token.
* `GET /v1/connectors` lists allowed connectors with this key's state (`not_connected`, `connected`, `expired`),
  granted scopes and when it was connected. `DELETE /v1/connectors/{id}` revokes (RFC 7009 when the server offers
  it) and deletes the tokens.

### 2.3 Token store

* Tokens are encrypted at rest with AES-256-GCM (Go standard library `crypto/aes` + `crypto/cipher`), a random
  96-bit nonce per write, and additional data = key id + connector id, so a record moved to another key or
  connector fails to open.
* The data key comes from `GATEWAY_CONNECTOR_KEY_FILE` (32 random bytes, file mode 0600, never in env vars or
  logs). The gateway refuses to start with connectors on and no key file. A KMS-backed key is a later option.
* Records live in the gateway's existing state store (the same place as keys); with the Redis replica relay they are
  shared encrypted, never in clear.
* Refresh tokens are used only by the gateway, before an access token expires; a failed refresh marks the
  connection `expired` and asks the person to sign in again.
* Tokens are never returned by any API, never logged, never sent to a node, never put in a URL query string.

### 2.4 Tools from a connector

* After sign-in, the gateway calls `tools/list` (Streamable HTTP transport, MCP protocol version pinned) and keeps
  only tools on the operator's allow-list. Each becomes a tool named `<connector>.<tool>` (for example
  `github.get_issue`) in a new toolkit kind `connector`, shown in `GET /v1/toolkits` for keys that may use it.
* Access class: `read` when the tool's `readOnlyHint` annotation is true **and** the operator listed it as read;
  everything else is `write`. Annotations from the server are hints, so the operator's list decides; an unlisted
  tool is not offered. `read_only: true` connectors offer read tools only.
* Tool descriptions and schemas from the server are untrusted text: length-capped, control characters removed, and
  shown to the person in the Tools view before they switch a connector on.

### 2.5 Calls in agent runs

* A run uses a connector only when the request names it (`connectors: ["github"]`, per chat in the app). The run's
  key must be connected.
* Calls need the owner's approval through the existing digest-bound approval flow (`awaitApproval`, `decide`
  with `arguments_sha256`). The approval card shows the connector, tool, access class and arguments. Decided by the
  maintainer on 2026-12-07 (C3: "A but include B also"): a per-key and per-chat setting `connector_approvals`:
  `reads_once` (default: every write is asked; the first read of each connector in a run is asked and later reads of
  that connector in the same run are not) or `every_call` (every read and write is asked).
* Auto mode (missions and the chat's Auto) never approves a connector call: the same not-switchable rule as a new
  website (`missions.go`).
* The gateway makes the call with the key's token, a 30 s timeout, a response cap (`max_result_bytes`, default
  64 KiB) and no redirects to other hosts. Calls per run are capped (`max_connector_calls`, default 16) on top of
  `max_tool_calls`.
* The result goes back to the model fenced and labelled as data from the service. From then on the run is marked
  as holding outside content, exactly like `r.WebContent` today, so nothing in it is auto-approved afterwards.

### 2.6 Where results may go (model hosts)

A connector result is the person's private data. It is sent to whichever node runs the model for the next step.
Decided by the maintainer on 2026-12-07 (C2: "A but include B and C"): a per-key setting, also selectable per chat,
`connector_trust` with three values:

| Value | Nodes a run holding connector data may use | Default |
|---|---|---|
| `trusted` | trusted or private nodes only | **yes** |
| `any` | any node the key may use, public volunteers included; the app shows a warning before it is chosen | no |
| `own` | private nodes only (the person's own computers) | no |

The floor applies from the first connector result on (like the web-content mark) and is raised, never lowered, for
the rest of the run; it combines with the key's `min_trust` and `X-P2P-Trust` by taking the stricter value. When no
node meets it, the run waits or fails with `no_eligible_node` rather than sending the data further.

### 2.7 GitHub

* Connector `github` points at GitHub's remote MCP server (`https://api.githubcopilot.com/mcp/`), OAuth sign-in,
  read-only mode and the `repos`, `issues`, `pull_requests` toolsets first.
* A second step adds "Import a repository into a project": the gateway reads the repository at a commit through the
  connector and writes it into a project workspace on the person's own node, so the existing workspace, checkpoint
  and patch tools work on it. Pushing back (writes) is a later phase behind C3's write rule.

### 2.8 Chat app (the private master repository, after the gateway)

* Settings > Connectors: list, Connect (opens the authorize URL in a new window), Disconnect, scopes and state.
* Per-chat connector switch in the Tools view, with "why these tools" listing connector tools.
* The approval card already shows `access` and `target`; connector calls add the connector name.

### 2.9 Audit

Audit events (gateway audit log, NIST AU-2/AU-12): connector connected, refreshed, refresh failed, revoked; each
call approved, refused, expired; each call's tool, key id, run id, status and byte count. No arguments values that
may hold personal data, no tokens.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Token theft from the browser or chat storage | Tokens only in the gateway, encrypted at rest; never in API answers, logs, URLs or nodes | NIST SC-28, IA-5; CWE-312, CWE-522, CWE-532 |
| Volunteer node uses the caller's rights | Gateway makes the call; node gets results only | ADR-033; NIST AC-6 |
| Token passthrough / confused deputy | `resource` (RFC 8707) binds the token to one MCP server; gateway never forwards a client's token | MCP authorization spec; OWASP API2 |
| Authorization code interception, CSRF on callback | PKCE S256, single-use `state` bound to key + connector, 10 min, `iss` check (RFC 9207) | RFC 9700; CWE-352 |
| SSRF through a connector URL | Only operator-listed https URLs; refuse private, loopback and link-local addresses after DNS; no cross-host redirects; TLS 1.2+ with verification | OWASP API7; CWE-918 |
| Prompt injection through results or tool descriptions | Results fenced as data, run marked as holding outside content, no auto-approve afterwards, every call approved | OWASP LLM01, LLM06 |
| Data sent to untrusted model hosts | `connector_trust` floor for runs that hold connector data: trusted by default, own-only or any (after a warning) by choice (C2) | NIST AC-4 |
| Over-broad scopes | Scopes limited to the operator's list and the server's challenge; read-only first | NIST AC-6; OWASP API5 |
| Resource exhaustion | Per-run call cap, response cap, timeouts, rate limit on connect and callback | CWE-400, CWE-770 |
| Record swap between keys | AES-GCM additional data = key id + connector id | NIST SC-13 |

Crypto uses the Go standard library only (FIPS 140-3 mode available with `GODEBUG=fips140=on`). No new dependency is
needed for OAuth: the gateway already has an HTTP client; an OAuth library is not added unless review shows the
standard library is not enough (dependency rule: minimise dependencies).

## 4. How to use it (when built)

```bash
# 1. Operator: a 32-byte data key, readable only by the gateway user.
umask 077 && head -c 32 /dev/urandom > /etc/p2p-ai/connector.key
# 2. Operator: allow GitHub, read-only.
cat > /etc/p2p-ai/connectors.json <<'EOF'
{"connectors":[{"id":"github","name":"GitHub","mcp_url":"https://api.githubcopilot.com/mcp/",
  "client_id":"<your GitHub OAuth app client id>","scopes":["<scopes from GitHub docs>"],"read_only":true,
  "tools":["get_issue","list_issues","get_pull_request","get_file_contents","search_code"]}]}
EOF
# 3. Gateway environment.
GATEWAY_CONNECTORS=all GATEWAY_CONNECTORS_FILE=/etc/p2p-ai/connectors.json \
GATEWAY_CONNECTOR_KEY_FILE=/etc/p2p-ai/connector.key ./p2p-gateway
# 4. Person: Settings > Connectors > GitHub > Connect, then switch it on in a chat's Tools view.
```

The values above are placeholders; the exact GitHub scopes are fixed during the build from GitHub's documentation.

## 5. Dependencies

None new planned. Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/rand`, `crypto/sha256`, `net/http`).
CVE check: to be done with `govulncheck ./...` when built. External services: GitHub remote MCP server (hosted by
GitHub), any other operator-listed MCP server.

## 6. Limitations and known risks

* A person's approval is the main control against a model misusing a connector; a careless approval can leak data.
  Writes are off until C3 is decided and GitHub writes come in a later phase.
* MCP servers' `readOnlyHint` can be wrong; the operator's list decides.
* The gateway becomes a holder of many people's tokens: a gateway compromise exposes them. Mitigations: encryption
  at rest, a separate key file, short-lived access tokens, revoke on disconnect, connectors off by default.
* Ask-mode chats (no agent run) cannot use connectors in the first build (C4).
* Not all MCP servers support Client ID Metadata Documents; those need a pre-registered client id in the file.

## 7. Phases

| Phase | What | Repo |
|---|---|---|
| CN1 | Catalog file, `GATEWAY_CONNECTORS*` config, token store, sign-in, list, revoke, audit | P2P-AI |
| CN2 | `connector` toolkit kind, tools/list, calls in agent runs with approvals, caps, trust floor | P2P-AI |
| CN3 | GitHub connector entry, read-only, docs and a live check against GitHub | P2P-AI |
| CN4 | Chat app Settings > Connectors, per-chat switch, approval card label (PRV-23f part 2) | The private master repository |
| CN5 | GitHub repo import into a project workspace | both |
| CN6 | Registry-filled catalog, write tools, Ask-mode chats (per answers to C1, C3, C4) | both |

## 8. Troubleshooting (planned messages)

* `connectors are off on this gateway`: the operator has not set `GATEWAY_CONNECTORS`.
* `connector not connected`: sign in under Settings > Connectors.
* `connector sign-in expired`: the refresh failed; sign in again.
* `the service did not return protected resource metadata`: the MCP server is not spec-compliant; the operator
  removes it or adds its authorization server by hand (later option).

## 9. Choices (all answered 2026-12-07)

* **C1 first connectors:** ANSWERED 2026-12-07: GitHub only first, then more from the MCP Registry by operator
  allow-list.
* **C2 where connector data may go:** ANSWERED 2026-12-07: trusted or private nodes by default, with "any node"
  (after a warning) and "own nodes only" also offered as settings (section 2.6).
* **C3 approvals:** ANSWERED 2026-12-07: writes always asked and reads once per connector per run by default, with
  "every call asked" also offered as a setting (section 2.5).
* **C4 where connectors work:** ANSWERED 2026-12-07: agent runs first, Ask-mode chats later.
* **C5 token key:** ANSWERED 2026-12-07: key file now, KMS later.

## 10. Sources

* MCP authorization specification (latest, 2026-07-28):
  <https://modelcontextprotocol.io/specification/latest/basic/authorization>
* GitHub MCP server: <https://docs.github.com/en/copilot/how-tos/context/model-context-protocol/using-the-github-mcp-server>
* GitHub changelog 2026-01-28 (OAuth scope filtering):
  <https://github.blog/changelog/2026-01-28-github-mcp-server-new-projects-tools-oauth-scope-filtering-and-new-features/>
* RFC 9728, RFC 8707, RFC 9207, RFC 7009, RFC 9700 (OAuth 2.0 security best current practice).
* NEXUS Engine Develop tab plan, DEV-30 to DEV-32.

## 11. Test evidence

None yet (docs only). Each build phase archives its runs under `HistoryTest/runs/` and links them here.
