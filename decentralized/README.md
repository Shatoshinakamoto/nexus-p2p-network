# decentralized/

> Part of [P2P-AI](../README.md). **Use it:** [tutorial part 8](../tutorial.md#8-run-the-decentralized-gateway-and-its-phone-app) · **API:** [decentralized gateway and directory](../docs/api/decentralized.md) · **Guide:** [quickstart](../docs/tutorials/decentralized-quickstart.md)

The opt-in, public-facing side of P2P AI: a gateway with a mobile web app that ordinary people can use, a way for gateways to
find each other (discovery), and the shared signing rules that hold it together. It works **with** the original project: the
original nodes in [`P2P-AI-Nodes/`](../P2P-AI-Nodes) attach to it unchanged, and the original Go gateway in
[`P2P-AI-Gateways/Go`](../P2P-AI-Gateways/Go) can be its federation hub or advertise in the same directories. Everything is off
by default.

**New here? Follow [the step-by-step tutorial](../docs/tutorials/decentralized-quickstart.md).** It takes about 15 minutes.

## The four parts

| Folder | What it is | Runs as | Details |
|---|---|---|---|
| [`gateway/`](gateway) | The main gateway: chat API, projects with files and memory, admin overview, node attachment, federation member, discovery advertising. Built on the original TypeScript gateway. | a server (`node dist/src/main.js`) | [features/decentralized-gateway.md](../docs/features/decentralized-gateway.md) |
| [`web/`](web) | The mobile-first React web app the gateway serves: Chat, Projects, Experimental, Admin. | static files inside the gateway | [features/decentralized-web.md](../docs/features/decentralized-web.md) |
| [`directory/`](directory) | A discovery directory: gateways publish signed adverts, nodes and gateways read them. | a small server | [features/decentralized-directory.md](../docs/features/decentralized-directory.md) |
| [`protocol/`](protocol) | The shared library: signed adverts, signed latency probes, canonical JSON, test vectors used by every language. | a library | [features/decentralized-protocol.md](../docs/features/decentralized-protocol.md) |

```mermaid
flowchart LR
  user[Phone or browser] -->|https| gw[decentralized gateway + web app]
  gw -->|signed commands| n1[original node: Python, Go, TypeScript, Rust or C++]
  n1 --> ol[Ollama]
  gw -.->|optional: member of| hub[original Go gateway as federation hub]
  gw -.->|optional: publishes signed advert| dir[discovery directory]
  n2[original node in discovery: auto] -.->|reads adverts, probes, picks the best| dir
```

## Run it (all commands from the repository root)

One script does everything: [`run.mjs`](run.mjs). It needs Node.js 22.22.2 or newer (the web tools set this) and runs the same on Linux, macOS and Windows.

```bash
node decentralized/run.mjs setup          # install and build all parts (once, and after every pull)
node decentralized/run.mjs test           # run every test suite
node decentralized/run.mjs start          # gateway + web app on http://127.0.0.1:8180
node decentralized/run.mjs start --ollama http://127.0.0.1:11434   # ...and use this machine's Ollama directly
node decentralized/run.mjs node-config --lang python               # config for an original node, prints how to run it
node decentralized/run.mjs check-nodes    # prove the original nodes attach (every language that is built)
node decentralized/run.mjs check-hub <federation-hub binary>       # prove it joins a real Go federation hub
node decentralized/run.mjs check-web      # prove the original web app P2P-Web works with it
node decentralized/run.mjs directory      # a local discovery directory on 127.0.0.1:8787
node decentralized/run.mjs help
```

`start` creates development secrets in `decentralized/.dev/` (git-ignored, owner-only files): `admin.key` (sign in with it),
`enroll.token` (nodes use it to attach) and `node-attach.key` (the gateway's signing key for nodes). Delete the folder to start
over. Everything listens on 127.0.0.1 only. To put it on a network, follow the production section of the tutorial: TLS is
required off this machine.

## How the original parts connect

| Original part | Connects how | Proof (run it yourself) |
|---|---|---|
| Nodes in all five languages (`P2P-AI-Nodes/`) | Signed node attachment (NODE-SPEC section 3) on the gateway's node port, `DGW_NODE_ATTACH=on`. Same `node.json` as for the Go gateway; set `mode` to `PUBLIC`. | `node decentralized/run.mjs check-nodes`: Python, Go, TypeScript, Rust and C++ each attach and answer a chat. |
| Nodes with `discovery: "auto"` | Read the same directories, verify the same signed adverts and pick a gateway by measured latency and reliability. | Protocol vectors shared by all languages (`protocol/vectors/`); node tests in each language. |
| Go gateway as federation hub (`P2P-AI-Gateways/Go`, `cmd/federation-hub`) | This gateway joins as a member (`DGW_FEDERATION=on`); hub users' requests are answered by this gateway's nodes. | `node decentralized/run.mjs check-hub <binary>` |
| Go gateway advertising (`GATEWAY_DISCOVERY_ADVERTISE=on`) | Publishes to the same directories; its adverts are byte-identical to the shared vectors, which this directory accepts. | `go test ./internal/gateway -run TestDiscoveryMatchesSharedVectors` and the directory test "store accepts the advert the original Go gateway signs". |
| Gateway core (`decentralized/gateway-core`, the former standalone TypeScript gateway; ADR-031) | It is the base library of this gateway (package `p2p-gateway`), so routing, keys, quotas and the OpenAI/Ollama APIs are the same. | `node decentralized/run.mjs test` |
| Original web app P2P-Web (`P2P-AI-Web/TypeScript`) | Set its `GATEWAY_URL` to this gateway and `GATEWAY_ADMIN_KEY` to its admin key. Chat, keys and usage work as with the other gateways; the admin page **Decentralized network** shows this gateway's nodes, other gateways with reputation, recommendations, attach-a-node settings and federation. The decentralized web app has P2P-Web's keys, usage, audit, getting started, connect, join and about pages. | `node decentralized/run.mjs check-web` |
| Python and Rust gateways | Not connected: they have no signed node port, discovery or federation (the Go gateway is the reference for those roles). They keep working on their own. | — |

## Where things are documented

* Tutorial: [docs/tutorials/decentralized-quickstart.md](../docs/tutorials/decentralized-quickstart.md)
* Design and threat model: [docs/features/decentralized-network-design.md](../docs/features/decentralized-network-design.md), [ADR-021](../docs/DECISIONS.md)
* Every gateway setting (`DGW_*`): [docs/features/decentralized-gateway.md](../docs/features/decentralized-gateway.md) section 4
* Nodes and discovery: [docs/features/node-discovery.md](../docs/features/node-discovery.md)
* The run script: [docs/commands/decentralized-run.md](../docs/commands/decentralized-run.md)
* Test evidence: [HistoryTest/](../HistoryTest/README.md)
