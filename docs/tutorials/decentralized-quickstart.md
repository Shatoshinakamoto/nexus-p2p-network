# Tutorial: run the decentralized gateway and connect the original nodes and gateways

This guide walks you from a fresh clone to a working decentralized gateway with its web app, an original node answering
chats through it, and (optionally) a link to an original Go gateway and to discovery. Every command is run from the
repository root and works the same on Linux, macOS and Windows unless a step says otherwise. Steps 1 to 4 take about 15
minutes; steps 5 to 7 are optional.

What you get, in one picture:

```mermaid
flowchart LR
  you[You, on a phone or browser] --> gw[decentralized gateway + web app<br/>127.0.0.1:8180]
  gw -->|signed commands, port 8091| node[an original node<br/>Python, Go, TypeScript, Rust or C++]
  node --> ollama[Ollama with a model]
  gw -.->|step 5, optional| hub[original Go gateway<br/>as federation hub]
  gw -.->|step 6, optional| dir[discovery directory]
```

## 0. What you need

| Need | Why | Check |
|---|---|---|
| Node.js 22.22.2 or newer (with npm) | every part of `decentralized/` is TypeScript | `node --version` |
| Ollama with one small model | answers the chats | `ollama list` shows e.g. `qwen2.5:3b` (`ollama pull qwen2.5:3b`) |
| Python 3.10+ | to run the Python node in step 3 (or use another language's node) | `python3 --version` |
| Go 1.22+, Rust, or a C++ compiler | only for the node in that language, and Go for step 5 | `go version`, `cargo --version` |

## 1. Build and test

```bash
node decentralized/run.mjs setup
node decentralized/run.mjs test
```

`setup` installs and builds the original TypeScript gateway (the decentralized gateway is built on it), then the protocol
library, the directory, the gateway and the web app. Run it again after every `git pull`. `test` runs every suite; it should
end with `all decentralized test suites passed`.

## 2. Start the gateway and sign in

```bash
node decentralized/run.mjs start --ollama http://127.0.0.1:11434
```

* Open **http://127.0.0.1:8180** in a browser.
* Sign in with the admin key: it is in `decentralized/.dev/admin.key` (open the file, copy the line). The script created it
  with a random value, owner-only. Never paste it into a chat or an issue.
* Go to **Chat**, pick your model and send a message. With `--ollama` the gateway uses this machine's Ollama directly.
* Go to **Admin**: you see this gateway's nodes, the **Attach a node** card (gateway id and public key) and recommendations.
* People sign in with an email and password: create an account for each under **Admin > Accounts** and give them the
  one-time password it shows (they change it under **More > Account**). `start --signup open` lets people register themselves.

Leave this terminal running. `Ctrl+C` stops the gateway. Without `--ollama` the gateway only uses attached nodes (step 3).

**On your phone:** the gateway listens on 127.0.0.1 only. To reach it from a phone on your network, put TLS in front of it
(step 7). Plain HTTP between machines is **INSECURE - DEV ONLY**.

## 3. Attach an original node

Open a second terminal. Ask the script for a node config:

```bash
node decentralized/run.mjs node-config --lang python
```

It writes `decentralized/.dev/node.json` with the gateway's address, id and **public** key (the node pins them, so a fake
gateway cannot command it) and the path of the enrollment token file. Then it prints the command for that language:

| Language | First time | Run |
|---|---|---|
| Python | `cd P2P-AI-Nodes/Python && python3 -m pip install -r requirements.txt` | `python3 -m p2pnode --config ../../decentralized/.dev/node.json` |
| Go | — | `cd P2P-AI-Nodes/Go && go run ./cmd/p2pnode --config ../../decentralized/.dev/node.json` |
| TypeScript | `cd P2P-AI-Nodes/TypeScript && npm ci && npm run build` | `node dist/src/cli.js --config ../../decentralized/.dev/node.json` |
| Rust | — | `cd P2P-AI-Nodes/Rust && cargo run --release -- --config ../../decentralized/.dev/node.json` |
| C++ | build it: see `P2P-AI-Nodes/CPP/README.md` | `./build/p2pnode --config ../../decentralized/.dev/node.json` |

Within a few seconds the node appears under **Admin > Your nodes** as online, and its models appear in **Chat**. The node
runs in `PUBLIC` mode: the decentralized gateway sends prompts marked as coming from the public side, and a node in
`TRUSTED` mode refuses them on purpose.

To attach a node on **another computer**, copy `node.json` there, change `gateway_url` to the gateway's address and put the
enrollment token in the file `enroll_token_file` points to (folder owner-only). Across machines the node port needs TLS
(`DGW_NODE_TLS_CERT` and `DGW_NODE_TLS_KEY`, step 7).

## 4. Prove every original node works with it

```bash
node decentralized/run.mjs check-nodes
```

For each node language that is built, this starts a throw-away gateway and a stub Ollama, starts the **real** node, waits
for it to attach and sends a chat through the gateway. Expected output:

```
original nodes attaching to the decentralized gateway:
  python      PASS
  go          PASS
  typescript  PASS
  rust        PASS
  cpp         PASS
```

`not built (skipped)` means that language's node is not built yet. Build the Go node with
`cd P2P-AI-Nodes/Go && go build -o p2pnode ./cmd/p2pnode`, the Rust node with `cargo build`, the TypeScript node with
`npm run build`, and the C++ node into `P2P-AI-Nodes/CPP/build/`. Run a single language with `check-nodes go`.

## 5. Optional: join an original Go gateway as its federation hub

A federation hub is a Go gateway that passes its users' requests to member gateways. The decentralized gateway can be a
member, so people using the Go gateway are served by your nodes.

First prove it works on one machine:

```bash
cd P2P-AI-Gateways/Go && go build -o federation-hub ./cmd/federation-hub && cd ../..
node decentralized/run.mjs check-hub P2P-AI-Gateways/Go/federation-hub
```

It ends with `OK: hub user request was answered through the TypeScript member`. (On Windows the binary is
`federation-hub.exe`. The check needs `openssl` for a throw-away certificate.)

For a real hub, the hub's operator gives you three things: the hub URL (https), its public key and an enrollment token. Put
the token in an owner-only file and start the gateway with:

| Setting | Value |
|---|---|
| `DGW_FEDERATION` | `on` |
| `DGW_FEDERATION_URL` | the hub's https URL |
| `DGW_FEDERATION_TOKEN_FILE` | path of the token file |
| `DGW_FEDERATION_KEY_FILE` | a path for this member's key (created on first start) |
| `DGW_FEDERATION_HUB_KEYS` | the hub's public key (64 hex) |

The hub's operator approves the member; then **Admin > Federation** shows "Connected to a hub". All settings:
[features/decentralized-gateway.md](../features/decentralized-gateway.md), "Federation member".

## 6. Optional: discovery (let nodes find gateways)

Discovery lets nodes with `"discovery": "auto"` pick a gateway themselves: they read signed adverts from directories, check
the signature, measure latency and how reliably each gateway answers, and join the best one.

* A directory: `node decentralized/run.mjs directory` runs one on 127.0.0.1:8787 for development. In public it needs https
  and a public address ([features/decentralized-directory.md](../features/decentralized-directory.md)).
* Advertising needs this gateway to have a **public https address**, because nodes refuse loopback, private addresses and plain
  http on purpose. Settings: `DGW_DISCOVERY_ADVERTISE=on`, `DGW_DISCOVERY_DIRECTORIES`, `DGW_DISCOVERY_KEY_FILE`,
  `DGW_DISCOVERY_PUBLIC_URL`. The original Go gateway advertises in the same directories with `GATEWAY_DISCOVERY_ADVERTISE=on`.
* Seeing other gateways in **Admin > Other gateways**: set `DGW_PEER_DIRECTORIES` (and `DGW_PEER_STATE_FILE` so "first seen"
  and "answered" survive restarts).
* A node: add `"discovery": "auto"` and `"discovery_directories": ["https://dir.example.org"]` to its `node.json`
  ([features/node-discovery.md](../features/node-discovery.md)).

Because of the address rules, a full discovery run needs real public machines; on one machine you can only test the parts.

## 6b. Optional: use the original web app P2P-Web with this gateway

P2P-Web (`P2P-AI-Web/TypeScript`) adds accounts, MFA and saved conversations on top of a gateway. Point it at this gateway:
`GATEWAY_URL=http://127.0.0.1:8180` and `GATEWAY_ADMIN_KEY` set from your secrets store (in development, the value in
`decentralized/.dev/admin.key`). Its admin menu then has **Decentralized network**. Prove it on one machine:

```bash
cd P2P-AI-Web/TypeScript && npm ci && npx next build && cd ../..
node decentralized/run.mjs check-web
```

It ends with `OK: P2P-Web works with the decentralized gateway`.

## 7. Production checklist

1. TLS on the API (`GATEWAY_TLS_CERT`/`GATEWAY_TLS_KEY` or a reverse proxy) and on the node port (`DGW_NODE_TLS_CERT`/`DGW_NODE_TLS_KEY`).
2. Real secrets in owner-only files: `GATEWAY_ADMIN_KEY_FILE`, `GATEWAY_ENROLL_TOKEN_FILE`. Never on a command line.
3. Admin second factor: `node decentralized/gateway/dist/src/totp_setup.js <file> <name>`, then `DGW_ADMIN_TOTP_FILE=<file>`.
4. Admin network allow-list: admin routes answer only from loopback unless `DGW_ADMIN_ALLOW` lists your network.
5. Data folders on a volume the gateway user owns: `DGW_PROJECTS_DIR`, `DGW_PEER_STATE_FILE`.
6. Optionally restrict which nodes may attach: `DGW_NODE_ALLOWED_PEERS` (their peer ids).

Running these settings does not by itself make a deployment compliant with any framework; that needs an assessment.

## Troubleshooting

| You see | Cause | Fix |
|---|---|---|
| `configuration error: GATEWAY_ADMIN_KEY is required` on `start` | the original TypeScript gateway was built before secrets-as-files existed | `node decentralized/run.mjs setup` |
| `not built yet` | `setup` has not run | `node decentralized/run.mjs setup` |
| Chat answers `node error 503` | the node's Ollama has no model loaded (`/api/ps` empty) or the model is not in `allowed_models` | `ollama run <model>` once on the node, or set `auto_load` / `allowed_models` in `node.json` |
| Node never appears in Admin | wrong token file, gateway id or key in `node.json`, or the node is in `TRUSTED` mode | re-run `node-config`; check the node's log |
| `EADDRINUSE` | port 8180 or 8091 is taken | `start --port 8280 --node-port 8191` (and `node-config --node-port 8191`) |
| `check-nodes` says `not built (skipped)` | that node has no build | build it (step 4) |
| `check-hub` fails with `openssl failed` | no `openssl` on PATH | install OpenSSL, or run on Linux/macOS |

More: [decentralized/README.md](../../decentralized/README.md), [commands/decentralized-run.md](../commands/decentralized-run.md).
