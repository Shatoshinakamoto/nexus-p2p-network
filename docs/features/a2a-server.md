# A2A server (Go gateway, `GATEWAY_A2A`)

Code: `P2P-AI-Gateways/Go/internal/gateway/a2a.go` (card, key, JSON-RPC binding, task mapping, streaming) and
`a2a_rest.go` (HTTP+JSON binding). Tests: `a2a_test.go`. Settings: `config.go` (`GATEWAY_A2A*`), admin page rows in
`admin_ui.go`. Design record, threat model and the owner's decisions D1-D8:
[a2a-protocol-support.md](a2a-protocol-support.md). Plan id: A2A-1.

Security references (CWE-306, CWE-639, CWE-918, CWE-345, CWE-644, CWE-400; NIST AC-3, IA-2, SC-8, SC-13, CM-7;
OWASP API1, API7, API8) are explained in section 3.

## 1. Overview

[Agent2Agent (A2A)](https://a2a-protocol.org/) is the open protocol, now a Linux Foundation project (version 1.0.0,
March 2026), that lets an agent from one vendor hand a task to an agent from another. MCP connects a model to tools;
A2A connects agents to agents.

With `GATEWAY_A2A=true` the gateway answers as an A2A 1.0 agent. Any A2A client (Google ADK, LangGraph, CrewAI,
the official SDKs, or NEXUS's own client) can then start an agent run on this gateway's nodes, follow it, approve
its write calls and read the answer, without knowing NEXUS's native `/v1/agents/runs` API.

It is a translation layer only. The native routes stay the default and are unchanged; A2A is **off by default** and
adds nothing a key cannot already do through `/v1/agents/runs`.

## 2. How it works

```mermaid
sequenceDiagram
    participant C as A2A client
    participant G as Gateway (a2a.go)
    participant R as Agent runs (agent_runs*.go)
    C->>G: GET /.well-known/agent-card.json
    G-->>C: signed card (JWS EdDSA, jku = /a2a/jwks.json)
    C->>G: POST /a2a/v1 SendMessage (A2A-Version: 1.0, Bearer key)
    G->>R: start run {project_id, model, messages, bundle, tools}
    R-->>G: run waits for a write approval
    G-->>C: Task TASK_STATE_INPUT_REQUIRED + data part {approvalId, tool, arguments, argumentsSha256}
    C->>G: SendMessage {taskId, data: {decision: approve, approvalId, argumentsSha256}}
    G->>R: decide (owner key, digest must match)
    R-->>G: run completed
    G-->>C: Task TASK_STATE_COMPLETED + artifact "result"
```

**Card.** One card, built at start and signed once. It names two interfaces, `JSONRPC` at `<base>/a2a/v1` and
`HTTP+JSON` at `<base>/a2a/rest`, both `protocolVersion 1.0`; capabilities `streaming: true`,
`pushNotifications` (true only with `GATEWAY_A2A_PUSH`), `extendedAgentCard: false`; one security scheme `gatewayKey` (HTTP Bearer, a gateway API
key or universal account token); input and output modes `text/plain` and `application/json`; one skill
`agent-run`. `<base>` is `GATEWAY_A2A_PUBLIC_URL`. The signature follows the spec (section 8.4): JWS with a detached
payload over the RFC 8785 (JCS) canonical card without `signatures`, protected header `{alg: EdDSA, typ: JOSE, kid,
jku}`. `kid` is `a2a-` plus the first 8 bytes of SHA-256 of the public key in hex.

**Task = run.** The task id and the context id are both the run id. States map as follows:

| Run state | A2A state |
|---|---|
| `queued` | `TASK_STATE_SUBMITTED` |
| `running`, no pending approval | `TASK_STATE_WORKING` |
| `running`, write call waiting for approval | `TASK_STATE_INPUT_REQUIRED` (status message carries the approval) |
| `completed` | `TASK_STATE_COMPLETED` (artifact `result`, text/plain) |
| `failed` | `TASK_STATE_FAILED` (status message carries the error code) |
| `cancelled` | `TASK_STATE_CANCELED` |

**Starting a task.** `SendMessage` without `taskId` starts a run. The message needs `role: ROLE_USER`, a
`messageId`, and only text parts. NEXUS fields ride in `metadata.nexus`: `projectId`, `model`, `bundle`, `tools`.
`GATEWAY_A2A_DEFAULT_PROJECT` and `GATEWAY_A2A_DEFAULT_MODEL` fill the first two when missing. The run is
started through the same function as `POST /v1/agents/runs`, so every check there applies.

**Answering an approval.** `SendMessage` with `taskId` (and `contextId` equal to it, if given) continues a task. It
is accepted only from the key that owns the run, only while the run waits for a decision, and only as one data part
`{decision: "approve"|"reject", approvalId, argumentsSha256}`. A digest that does not match the waiting call's
arguments is refused, exactly as on the native route.

**Blocking and streaming.** `SendMessage` waits (unless `configuration.returnImmediately`) until the task is
terminal or input-required, at most `GATEWAY_A2A_BLOCK_S` seconds. `SendStreamingMessage` and `SubscribeToTask`
answer Server-Sent Events: the task first, then `statusUpdate` and `artifactUpdate` events; the artifact is sent
before the final `COMPLETED` status; the stream ends at a terminal or input-required state.

**Not offered:** push notifications unless `GATEWAY_A2A_PUSH` is on (-32003 otherwise), the extended card (-32007), `referenceTaskIds` (-32004), file parts
by `url` or `raw` (-32005), tenants, gRPC.

## 3. How it is secure

Threat model (STRIDE): the card and key set are public; every other request comes from a network client holding (or
not) a gateway key. Assets: projects and their node copies, run answers, the card key, node capacity.

| Threat | Control | Standard |
|---|---|---|
| Unauthenticated use | Every operation needs the same key or account token as `/v1/agents/runs`; 401 otherwise | CWE-306, NIST IA-2 |
| Reading or steering another key's task | Tasks are looked up through the run store with the caller's key; another key's task answers `TaskNotFound` like an unknown id; only the owner may answer an approval | CWE-639, OWASP API1, NIST AC-3 |
| A2A as a way round write approvals | Every write call still waits for the owner's decision, bound to the SHA-256 of its arguments; the A2A path calls the same `decide` function | NIST AC-3, AC-6 |
| SSRF through the gateway | `url` and `raw` parts are refused; push webhooks (opt-in) only at operator-listed hosts, https on 443, and every resolved address checked at connect time (no private, loopback, link-local, CGNAT, documentation, NAT64 or 6to4 addresses), no proxy, no redirects | CWE-918, CWE-350, OWASP API7 |
| Leaking webhook secrets | Push token and bearer credential kept in memory only, sent only to that webhook, never returned by Get/List, never logged | CWE-522, CWE-532 |
| Card spoofing or redirection | The card URL comes from configuration, never the Host header; the card is signed (EdDSA, RFC 8785 canonical form) with its own key; clients pin the key | CWE-644, CWE-345, NIST SC-8, SC-13 |
| Key reuse | `GATEWAY_A2A_KEY_FILE` must differ from every other gateway key by path and value | NIST SP 800-57 |
| Hidden instructions in the card | The agent name refuses control, zero-width and bidi characters | CWE-74 |
| Malformed or oversized input | Allow-listed fields and types at every level, unknown fields refused, at most 32 parts, text capped like run input, body capped at `MaxBodyBytes`, page size at most 100 | CWE-20, OWASP API8, CWE-400 |
| Version confusion | Only `A2A-Version` 1.0 / 1.0.x; a missing header (= 0.3) is refused | CWE-1287 |
| Flooding | The run rate limits, stream caps, keep-alives and maximum stream time of agent runs apply; blocking waits are bounded | CWE-400, CWE-770 |
| Strangers' nodes seeing A2A prompts | The gateway refuses to start with A2A on `GATEWAY_NODE_TRUST=public` (owner decision D6) | NIST AC-4 |
| Information leaks | Fixed error texts; logs carry key and task ids, never prompts or answers | CWE-209, CWE-532, NIST AU-3 |
| Insecure transport | `GATEWAY_A2A_PUBLIC_URL` must be https | CWE-319 |

Following these controls does not by itself make a deployment compliant with any standard; that needs an assessment.

## 4. How to use it

1. Turn on agent runs and workspace tools as in [agent-runs.md](agent-runs.md).
2. Add the A2A settings (all names in [gateway-compose.md](../configuration/gateway-compose.md)):

   ```sh
   GATEWAY_A2A=true
   GATEWAY_A2A_PUBLIC_URL=https://gateway.example.org
   GATEWAY_A2A_KEY_FILE=/var/lib/p2p-gateway/a2a-card.key   # created 0600 if missing
   GATEWAY_A2A_DEFAULT_MODEL=qwen2.5-coder:7b               # optional
   ```

   Start-up logs `a2a on (card_key_id=a2a-… card_public_key_hex=…)`. Give that key to the clients that should pin it.
3. Fetch and check the card:

   ```sh
   curl -s https://gateway.example.org/.well-known/agent-card.json
   curl -s https://gateway.example.org/a2a/jwks.json
   ```

4. Start a task (JSON-RPC):

   ```sh
   curl -s https://gateway.example.org/a2a/v1 \
     -H "Authorization: Bearer $P2P_KEY" -H "A2A-Version: 1.0" -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER",
          "parts":[{"text":"List the files in the project"}],
          "metadata":{"nexus":{"projectId":"prj-…","tools":["list_files"]}}}}}'
   ```

5. The same through HTTP+JSON: `POST /a2a/rest/message:send` with the `params` object as the body;
   `GET /a2a/rest/tasks/{id}`; `POST /a2a/rest/tasks/{id}:cancel`.
6. When the task is `TASK_STATE_INPUT_REQUIRED`, read `status.message.parts[1].data` and answer:

   ```json
   {"message":{"messageId":"m2","role":"ROLE_USER","taskId":"run_…",
     "parts":[{"data":{"decision":"approve","approvalId":"…","argumentsSha256":"…"}}]}}
   ```

### Federation agent directory (A2A-4a)

With `GATEWAY_A2A_DIRECTORY=true` (default off, needs `GATEWAY_A2A`) on a federation hub and its members, a person
who pinned the **hub's** card key can discover the A2A agents of the hub's trusted members (`a2a_directory.go`).

```mermaid
sequenceDiagram
  participant M as Member gateway
  participant H as Hub gateway
  participant C as Client (nexus a2a)
  M->>H: POST /v1/member/a2a {op: publish, card_url, key, card} (member session)
  H->>H: approved + trusted? card verifies with key? https? RPC on card host?
  C->>H: GET /a2a/directory (Bearer)
  H-->>C: {agents:[{id,name,cardUrl,key}], expiresAt, signatures} signed with the hub card key
  C->>C: verify with pinned hub key, check expiresAt
  C->>M: GET member card, verify with the listed key, then add (person's choice)
```

- A member publishes on every join and again on heartbeats until the hub accepts (members are usually approved
  after their first join). A refusal is logged once per join; it never breaks the member link.
- The hub lists a member only while it is approved at trust `trusted`; revoking it or moving it to `public` drops it
  from the next directory (NIST AC-2, owner decision D6). Entries live in memory; members publish again after a hub
  restart. `{op: withdraw}` removes an entry.
- Publish is refused (400) when the card does not verify with the sent key, the card address is not https ending in
  `/.well-known/agent-card.json`, the card's JSON-RPC address is on another host, the name is not printable or the
  body has an unknown field; at most 512 entries (429 when full).
- The directory is signed like the card and valid for one hour; the hub vouches only that an approved member sent
  that card and key, not for the member's behaviour, so clients present entries as suggestions.

### Push notifications (A2A-4b)

With `GATEWAY_A2A_PUSH=true` (default off, needs `GATEWAY_A2A` and `GATEWAY_A2A_PUSH_HOSTS`) a client can register
a webhook for its own task (`a2a_push.go`). The gateway then POSTs every state change to it as the same
`StreamResponse` objects `SubscribeToTask` streams (`statusUpdate`, and `artifactUpdate` before the final
`COMPLETED`), with `Content-Type: application/json`, `A2A-Version: 1.0`, `X-A2A-Notification-Token: <token>` when
the config has a token, and `Authorization: Bearer <credentials>` when it has `authentication`.

| Binding | Create | List | Get | Delete |
|---|---|---|---|---|
| JSON-RPC | `CreateTaskPushNotificationConfig {taskId, url, token?, authentication?}` | `ListTaskPushNotificationConfigs {taskId}` | `GetTaskPushNotificationConfig {taskId, id}` | `DeleteTaskPushNotificationConfig {taskId, id}` |
| HTTP+JSON | `POST /a2a/rest/tasks/{id}/pushNotificationConfigs` | `GET` same path | `GET .../{configId}` | `DELETE .../{configId}` |

A config can also come with a new task in `SendMessage`'s `configuration.taskPushNotificationConfig` (without
`taskId`). Rules: `url` is https, port 443, no user info, at most 2048 bytes, a host name (no IP literal, no local
name) on `GATEWAY_A2A_PUSH_HOSTS` (`example.com` exact, `.example.com` the domain and its subdomains);
`token` at most 256 printable ASCII characters; `authentication.scheme` must be `Bearer` with 1-4096 printable
ASCII `credentials`. Only the task's own key may add, read or delete its configs; admins cannot. At most 4 configs
per task and 256 in all; configs answer without token and credentials.

Delivery: one watcher per task, ending with the task or after 24 hours; 3 attempts per event (waits 1 s, 4 s),
10 s each, 8 deliveries at a time; a webhook answering non-2xx or unreachable for 5 events in a row is dropped.
The connection never uses an environment proxy, follows no redirect and refuses any non-public address the name
resolves to (checked on the socket's actual address, so DNS rebinding fails). Configs live in memory; a restart
forgets them.

## 5. Dependencies

Go standard library only (`crypto/ed25519`, `crypto/sha256`, `encoding/json`, `net/http`). No A2A SDK: the official
`a2a-go` v2 pulls in gRPC, which the gateway does not use (owner decision D3). No new module, so no new CVE surface;
`govulncheck` v1.9.0 on the module found no vulnerabilities on 2026-12-21.

## 6. Limitations and known risks

- One skill (`agent-run`); no per-project or per-bundle skills on the card yet.
- The agent directory (A2A-4a) is in memory on the hub and only covers trusted members of one hub.
- Push deliveries need direct outbound https from the gateway (no proxy); configs are in memory and are lost on a
  restart. Only `Bearer` authentication for webhooks. No extended card, no gRPC binding, no
  0.3 compatibility (a 0.3 client is refused rather than half served).
- Text and data parts only; files go through the native upload routes.
- `ListTasks` pages by offset (`pageToken` is a decimal offset); tasks are the in-memory run records, so they follow
  the run retention of agent runs.
- Clients that do not verify the card signature can still be fooled by a spoofed card at a look-alike address; the
  NEXUS client (A2A-2) always pins the key.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| 404 on `/.well-known/agent-card.json` | `GATEWAY_A2A` is off. |
| Start fails `GATEWAY_A2A needs GATEWAY_AGENT_RUNS` | Turn on agent runs. |
| Start fails `not offered when GATEWAY_NODE_TRUST=public` | By design (D6); use a private or trusted node pool. |
| Start fails on `GATEWAY_A2A_PUBLIC_URL` | It must be `https://host[/path]` with no user info, query or fragment. |
| Start fails `must be its own file` | Point `GATEWAY_A2A_KEY_FILE` at a new file, not another gateway key. |
| Error -32009 / 400 `VERSION_NOT_SUPPORTED` | Send `A2A-Version: 1.0`. |
| Error -32005 / 415 | The client asked only for output modes the gateway does not produce, or sent a file part. |
| Error -32602 on an approval answer | Wrong `approvalId` or `argumentsSha256`, or the run is no longer waiting. |
| `TaskNotFound` for a task you started | It was started with a different key, or the run has expired. |
| Start fails `GATEWAY_A2A_DIRECTORY needs GATEWAY_A2A` | Turn on the A2A facade (the directory is signed with its key). |
| 404 on `/a2a/directory` | The gateway is not a federation hub, or `GATEWAY_A2A_DIRECTORY` is off. |
| Start fails `GATEWAY_A2A_PUSH needs GATEWAY_A2A_PUSH_HOSTS` | List the webhook hosts clients may use. |
| Push create answers -32602 `not on this gateway's list` | Add the host to `GATEWAY_A2A_PUSH_HOSTS`, or use a listed one. |
| Webhook never called | Log line `a2a: push ... failed`: the host resolves to a non-public address, is unreachable on 443, has an untrusted certificate, or answers non-2xx/redirects. |
| A member is missing from the directory | It is not approved at trust `trusted`, its own `GATEWAY_A2A_DIRECTORY` is off, or its card failed the checks (member log: `a2a directory publish refused`). |

## 8. Test evidence

- [HistoryTest/runs/2026-12-21_034330Z_gateway_8be47e1](../../HistoryTest/runs/2026-12-21_034330Z_gateway_8be47e1/RUN.md):
  the 9 `TestA2A*` tests with `-race`, all pass (off by default, config checks, RFC 8785 vectors from spec 8.4.1,
  signed and pinned card with tamper and other-key checks, JSON-RPC end to end, hostile requests, approval round trip,
  streaming, HTTP+JSON binding).
- [HistoryTest/runs/2026-12-21_034417Z_gateway_8be47e1](../../HistoryTest/runs/2026-12-21_034417Z_gateway_8be47e1/RUN.md):
  local replay of the CI `go` job for the gateway module (gofmt, vet, `go test -race ./...`, build) and
  govulncheck, all pass.
