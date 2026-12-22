# Listing a gateway for users (`client_access`)

* **Status:** built 2026-11-17 (ADR-028 client side, phase C1). Off by default.
* **Plan:** "Plan: TandemForge uses public P2P-AI gateways" (decisions E1 to E6, all taken as recommended on 2026-11-17).
* **Builds on:** [discovery-advertise.md](discovery-advertise.md) (the signed advert),
  [decentralized-protocol.md](decentralized-protocol.md) (the format) and
  [decentralized-directory.md](decentralized-directory.md) (where adverts are published).

## 1. Overview

A gateway's discovery advert has so far told **nodes** how to join (`enrollment`) and told other gateways whether it
takes public traffic (`offers_public`). Nothing told a **person** that they may use the gateway as a client, how to get
access, or what happens to their prompts. Apps such as TandemForge therefore could not offer a list of public gateways
to their users.

With `GATEWAY_DISCOVERY_CLIENT_ACCESS=key` or `signup`, the Go gateway adds a signed `client_access` block to its
advert. It is the operator's statement, signed with the discovery key, that:

* people may use the gateway as a client, and how to get a key (`key`: ask the operator; `signup`: an open sign-up page);
* where to send requests (`api_url`);
* what they may use (`features`: `chat`, `openai_api`, `agent_runs`);
* the terms (`terms_url`);
* whether prompts are kept in logs and for how long (`logs_prompts`, `retention_days`).

It is information for a person deciding whether to connect. It is never a credential: users still need a key from the
gateway, and the gateway's own access rules are unchanged. A federation hub is a Go gateway too, so a cluster can list
itself the same way and looks like one gateway to the user.

## 2. How it works

```mermaid
flowchart LR
  op[Operator sets GATEWAY_DISCOVERY_CLIENT_*] --> gw[Go gateway signs advert + client_access]
  gw -->|POST /v1/adverts| dir[Directories store the record unchanged]
  dir -->|GET /v1/adverts| app[Client app, for example TandemForge]
  app -->|verifies signature and every field| list[List of gateways that welcome users]
  list -->|person pastes a key or follows the sign-up link| use[Requests to api_url]
```

The block, exactly these seven keys:

| Key | Type | Rule |
|---|---|---|
| `mode` | string | `key` or `signup` |
| `api_url` | string | public https URL; never a relay name (`*.reach.p2p-ai.invalid`) |
| `signup_url` | string | `""` for `key`; a public https URL for `signup` |
| `features` | list of strings | 1 to 3 distinct values of `chat`, `openai_api`, `agent_runs`, signed in that fixed order |
| `terms_url` | string | `""` or a public https URL |
| `logs_prompts` | boolean | the operator's statement |
| `retention_days` | integer | 0 to 3650; must be 0 when `logs_prompts` is false |

Every advert parser checks the block in the same way and refuses the whole record (`bad_shape`) when any rule fails:
the TypeScript protocol library (`decentralized/protocol/src/advert.ts`, the reference) and its copy in the TypeScript
node, the Python, Go, Rust and C++ nodes, and the Go gateway's hub choice (`public_offer.go`). The shared vectors
(`decentralized/protocol/vectors/vectors.json`) hold one valid record (`advert_client`) and 14 refusal cases
(`advert_client_refused`); every language's tests run them, and the Go gateway's test checks that its advertiser
produces the reference bytes exactly.

Nodes do not use the block: they only must not refuse a gateway that lists itself for users. The client side
(TandemForge phase C2) reads it.

**Client listing (added 2026-11-17, C2).** The Python node's `p2pnode.discovery.discover_clients(directories,
probes=3)` is the reader for client apps. It fetches 1 to 4 public https directories, verifies every record like
`discover` does, keeps only records that carry `client_access` (node enrollment does not matter), probes each gateway
itself with fresh nonces and returns them fastest first, with `gateway_id`, `public_key`, `region`, `models`, `nodes`,
`terms_url`, `contact`, `median_ms` and a copy of the block. Records without the block are left out without being
counted as rejected. TandemForge uses it through its vendored copy of the node.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| An advert promises a door that is shut, or a weaker one than the real one | Closed value sets; `agent_runs` only with `GATEWAY_AGENT_RUNS=true`; a sign-up page only in `signup` mode; the prompt-logging statement must be set explicitly (start-up refuses an unset one) | CWE-451, CWE-20 |
| A record points users at an internal address or a relay they cannot dial | Every URL public https with no user info, fragment, localhost, private, link-local, metadata or IPv6 literal; relay names refused | CWE-918, CWE-319 |
| A forged or altered statement | The block is inside the Ed25519-signed advert; the gateway id derives from the key; unknown keys refused | CWE-345, CWE-347 |
| Parsers disagree on what is valid | One reference, 14 shared refusal vectors run by all seven parsers, byte-for-byte check of the Go advertiser | NIST SSDF PW.4 |
| Settings mistakes reach the network | Start-up checks every `GATEWAY_DISCOVERY_CLIENT_*` value and stops on any error; client settings without client access are refused | CWE-636, NIST CM-6 |
| Oversized records | The advert stays under the 4096-byte cap; URLs at most 256 characters | CWE-400 |

What a gateway says about logging is a statement, not something a client can verify. Clients must show it as the
operator's claim. Following these controls does not by itself make a deployment compliant with any framework; that
needs an assessment.

## 4. How to use it

On the Go gateway (advertising must be on; see [discovery-advertise.md](discovery-advertise.md)):

```
GATEWAY_DISCOVERY_ADVERTISE=on
GATEWAY_DISCOVERY_PUBLIC_URL=https://gateway.example.org
# List this gateway for users:
GATEWAY_DISCOVERY_CLIENT_ACCESS=signup                       # or key
GATEWAY_DISCOVERY_CLIENT_SIGNUP_URL=https://gateway.example.org/signup   # signup mode only
GATEWAY_DISCOVERY_CLIENT_FEATURES=chat,openai_api            # agent_runs needs GATEWAY_AGENT_RUNS=true
GATEWAY_DISCOVERY_CLIENT_TERMS_URL=https://gateway.example.org/terms
GATEWAY_DISCOVERY_CLIENT_LOGS_PROMPTS=false                  # required: true or false
GATEWAY_DISCOVERY_CLIENT_RETENTION_DAYS=0                    # 0-3650, 0 when not logged
# Optional: a different API address for users (default GATEWAY_DISCOVERY_PUBLIC_URL)
# GATEWAY_DISCOVERY_CLIENT_API_URL=https://api.example.org/
```

| Setting | Default | Allowed | Security note |
|---|---|---|---|
| `GATEWAY_DISCOVERY_CLIENT_ACCESS` | `off` | `off`, `key`, `signup` | Off lists nothing for users. Needs `GATEWAY_DISCOVERY_ADVERTISE=on` |
| `GATEWAY_DISCOVERY_CLIENT_API_URL` | `GATEWAY_DISCOVERY_PUBLIC_URL` | public https URL | Users send prompts here; never a relay name |
| `GATEWAY_DISCOVERY_CLIENT_SIGNUP_URL` | empty | public https URL | Required for `signup`, refused for `key` |
| `GATEWAY_DISCOVERY_CLIENT_FEATURES` | `chat,openai_api` | `chat`, `openai_api`, `agent_runs` | `agent_runs` only with `GATEWAY_AGENT_RUNS=true` |
| `GATEWAY_DISCOVERY_CLIENT_TERMS_URL` | empty | public https URL | Shown to users |
| `GATEWAY_DISCOVERY_CLIENT_LOGS_PROMPTS` | not set | `true`, `false` | Required when client access is on; say what is true |
| `GATEWAY_DISCOVERY_CLIENT_RETENTION_DAYS` | `0` | 0-3650 | Must be 0 when prompts are not logged |

Check what is published with `GET /v1/admin/discovery` (admin key) or by reading your record from a directory.

## 5. Dependencies

No new dependency in any language. Go and Python use their standard libraries; the TypeScript protocol library has
only `typescript` and `@types/node` as dev dependencies (`npm ci` reported 0 vulnerabilities on 2026-11-17); Rust and
C++ use the crates and libraries they already had.

## 6. Limitations and known risks

* **Older parsers refuse the record.** Parsers older than 2026-11-17 reject unknown advert keys, so a gateway that turns
  client access on is not listed by older directories, and older nodes skip it in discovery. That is why it is off by
  default, as with `reach`.
* **Statements are not verified.** `logs_prompts` and `retention_days` are what the operator says. Clients show them
  as such.
* **The decentralized (TypeScript) gateway does not emit the block yet**, although its parsers accept it.
* **No relayed client access.** A gateway behind NAT can list itself for nodes through relays, but `api_url` must be a
  directly reachable public https URL.

## 7. Troubleshooting

| Symptom | Cause |
|---|---|
| Start-up error naming `GATEWAY_DISCOVERY_CLIENT_*` | The message names the rule; see the settings table |
| `...LOGS_PROMPTS must be set to true or false` | Client access is on and the statement is missing |
| `...needs GATEWAY_DISCOVERY_ADVERTISE=on` | Client access without advertising |
| A directory answers 400 to the advert | The directory runs a parser older than 2026-11-17; update it or turn client access off |
| Nodes no longer list the gateway | Those nodes run a parser older than 2026-11-17 |

## 8. Test evidence

Shared vectors: `decentralized/protocol/vectors/vectors.json` (`advert_client`, `advert_client_refused`). Runs on
commit `bfb5d13`, all pass:

* [protocol library 13/13](../../HistoryTest/runs/2026-11-17_051615Z_protocol_bfb5d13/RUN.md)
* [Go gateway package ok](../../HistoryTest/runs/2026-11-17_051616Z_gateway_bfb5d13/RUN.md)
* [Go node package ok](../../HistoryTest/runs/2026-11-17_051749Z_node-go_bfb5d13/RUN.md)
* [Python node 908 passed, 7 skipped](../../HistoryTest/runs/2026-11-17_051820Z_node-python_bfb5d13/RUN.md)
* [TypeScript node 327/327](../../HistoryTest/runs/2026-11-17_052058Z_node-ts_bfb5d13/RUN.md)
* [Rust node 188/188](../../HistoryTest/runs/2026-11-17_052113Z_node-rust_bfb5d13/RUN.md)
* [C++ node 164/164](../../HistoryTest/runs/2026-11-17_052133Z_node-cpp_bfb5d13/RUN.md)
