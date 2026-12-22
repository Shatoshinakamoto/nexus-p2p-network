# Node endpoint guard: where the gateway may call

Status: always on, since 2026-12-22. Code: `P2P-AI-Gateways/Go/internal/gateway/node_dial.go` (Go gateway),
`decentralized/gateway-core/src/node_dial.ts` (TypeScript gateway). Both follow the same rule and the same test data.

## 1. Overview

A node can join a gateway in two ways. Attached nodes open a connection **to** the gateway and need nothing from this
page. Nodes that register over HTTP (`POST /v1/nodes/register`) say "send my work to this address", and the gateway
then calls them.

That address is a claim. Whoever holds the enrollment token can write anything there, and the gateway stands inside
the operator's network, where many services trust every caller. The guard decides which claims the gateway follows, so
that a node can only ever point at itself and never at the operator's other machines, at the gateway's own host or at
the cloud's metadata service.

## 2. How it works

The rule is applied twice: to the text when the node registers, and to the real address on every connection.

```mermaid
flowchart LR
  N["node registers\nor is read from Redis"] --> T{"text: http(s),\nhost and port only?"}
  T -- no --> R1["400 with a fixed reason"]
  T -- yes --> S["node record"]
  S --> C["gateway calls the node"] --> D["name is resolved"]
  D --> A{"class of the address\nabout to be connected"}
  A -- public --> OK["connect"]
  A -- "private, and opened\nby the operator" --> OK
  A -- "never, or private\nand not opened" --> R2["no connection\nclient: node unreachable\nlog: names the settings"]
```

1. **The text** must be a scheme, a host and an optional port: `http://node.example:9000`. A path, a query, a fragment
   or a user name is refused, because the gateway writes the path of each call itself. The host is a name in a strict
   grammar or a complete IP address; shortened and numeric spellings of addresses are refused. The endpoint is stored
   in one normal form (lower case, no trailing slash).
2. **Stored nodes** are judged by the same function each time a record is read from Redis, so a node that was stored
   by an older version does not keep an endpoint that would be refused today.
3. **The connection.** A name says nothing about where it leads, and its owner can change the answer at any time. So
   the gateway judges the address the socket is about to connect to, after the lookup and before the first byte. That
   happens on every connection: the first call, a retry, and each address of a name that has several. Redirects are
   not followed, and no proxy from the environment is used for these calls.
4. **The classes** of addresses are the project's shared rule: [files/address-rule.md](../files/address-rule.md).
5. **A refused call** looks like a node that cannot be reached. The scheduler tries another node, and the gateway logs
   one line per minute at most, with the node's name and the two settings, never with the address.

The operator's own backend (`GATEWAY_OLLAMA_URL`) is not a claim. It may be private and is not judged.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A node makes the gateway call an internal service (server-side request forgery) | address class judged at connect time; private addresses closed by default | CWE-918, OWASP API7:2023, NIST SC-7, AC-4 |
| A name that resolves to another address after the check (DNS rebinding) | the check runs on the connected address of every connection | CWE-350, CWE-367 |
| IPv4 addresses written as IPv6 | judged as the IPv4 address that is reached | CWE-184 |
| Cloud credentials through the metadata service | those addresses are closed whatever the settings say | CWE-522 |
| A node picks more of the request than its destination | scheme, host and port only | CWE-20, CWE-441 |
| A redirect sends the prompt elsewhere | redirects are not followed | CWE-601 |
| Opening private addresses opens the whole network | `GATEWAY_NODE_PRIVATE_HOSTS` opens single `host:port` pairs | NIST AC-6, CM-7 |
| The refusal tells a node owner what is inside | clients see the ordinary "node unreachable"; the log leaves the address out | CWE-209, CWE-532 |

This follows the OWASP and NIST controls named above. It is not a formal compliance statement; that needs an
assessment.

## 4. How to use it

Nodes with a public address need no setting. For a node on a private address there are two switches:

| Setting | Default | Effect |
|---|---|---|
| `GATEWAY_NODE_PRIVATE_HOSTS` | empty | Up to 32 `host:port` pairs, separated by commas, that may lead to a private address. The host is a name or an IP address and must be written exactly as the node registers it. |
| `GATEWAY_ALLOW_PRIVATE_NODES` | `true`; `docker-compose.yml`, `deploy/compose.yml`, the gateway setup and the volunteer stack set `false` | `true` opens private addresses for every registered node. Use it only when every holder of the enrollment token is trusted. |

```bash
# One node on the local network, everything else private stays closed:
GATEWAY_ALLOW_PRIVATE_NODES=false
GATEWAY_NODE_PRIVATE_HOSTS=nas.example:11434,192.168.1.20:11434,[fd12:3456::7]:11434
```

Neither switch opens a cloud metadata address, link-local or multicast. A wrong entry (no port, a metadata address,
more than 32 entries) stops the gateway at start with a message that names the entry's number.

The volunteer stack's split sessions use this: `deploy/volunteer/compose.split.yml` opens exactly the host's helper
port ([split-sessions.md](split-sessions.md)).

## 5. Dependencies

The Go standard library and this repository's `netguard` package; in TypeScript only `node:http`, `node:https`,
`node:dns` and `node:net`. No third-party package, so nothing to check for CVEs beyond the Go and Node.js versions the
project pins.

## 6. Limitations and known risks

* A public address is allowed. Someone with the enrollment token can point a node at any public server; the gateway's
  signed requests then go there. Keep the token private, or use attached nodes with operator approval.
* A name that is listed in `GATEWAY_NODE_PRIVATE_HOSTS` may lead to **any** private address its DNS owner chooses, on
  that port. List IP addresses, or names that only you control.
* Both gateways refuse a name whose every address is closed. A name with one public and one private address connects
  to the public one.
* The guard is part of the gateway. The deprecated nodes in Python, TypeScript, Rust and C++ get no new hardening for
  the connections they open themselves ([DECISIONS.md](../DECISIONS.md), ADR-034); use the Go node.

## 7. Troubleshooting

| Message | Meaning and fix |
|---|---|
| `endpoint must be scheme, host and port only` | The node registered `http://host:port/something`. Leave everything after the port out. |
| `endpoint host must be a name or a full IP address` | A shortened address such as `127.1`, or characters a host name cannot have. |
| `private endpoints disabled` | The node has a private address. Add its `host:port` to `GATEWAY_NODE_PRIVATE_HOSTS`, or use an attached node. |
| `endpoint address not allowed` | A metadata, link-local, multicast or reserved address. No setting opens it. |
| Log: `node … was not called: its host leads to an address that nodes may not have here` | The node's name resolves to a private or closed address. Same fix as above; check the name's DNS entry first. |
| Split sessions stopped working after an update | An old `compose.split.yml` without the new line. Take the current file, or put the helper's `host:port` into `gateway-settings.env`. |

## 8. Test evidence

`node_dial_test.go` and `node_dial.test.ts` read the same cases from `P2P-AI-Gateways/conformance/node-endpoints.json`;
`netguard_test.go` covers the address classes. Run:
[2026-12-22_170548Z_node-address-guard_6726078](../../HistoryTest/runs/2026-12-22_170548Z_node-address-guard_6726078/RUN.md).
