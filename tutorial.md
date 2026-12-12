# Tutorial: set up and use P2P-AI

This guide takes you from "what is this?" to a running network, a chat answer, and your first code change. Each part
gives the steps you need, then links to the page with every detail. Docker setups have their own guide,
[dockers.md](dockers.md). Unknown words are in the [glossary](docs/glossary.md). The full documentation index is
[docs/README.md](docs/README.md).

> **Want to see the screens first?** The [user guide](docs/user-guide.md) is a picture-by-picture tour of the desktop
> app and the website.

## Contents

1. [What P2P-AI is](#1-what-p2p-ai-is)
2. [Pick your path](#2-pick-your-path)
3. [Try the whole network on one machine](#3-try-the-whole-network-on-one-machine)
4. [Lend your computer to a network](#4-lend-your-computer-to-a-network)
5. [Run a gateway without Docker](#5-run-a-gateway-without-docker)
6. [Use the chat website](#6-use-the-chat-website)
7. [Call the API from your own code](#7-call-the-api-from-your-own-code)
8. [Run the decentralized gateway and its phone app](#8-run-the-decentralized-gateway-and-its-phone-app)
9. [Install a signed release](#9-install-a-signed-release)
10. [Set up a machine for development](#10-set-up-a-machine-for-development)
11. [Developer tutorials](#11-developer-tutorials)
12. [Troubleshooting](#12-troubleshooting)
13. [Where to go next](#13-where-to-go-next)

## 1. What P2P-AI is

P2P-AI pools the CPU and GPU power of many computers to run AI models, through one secure entry point. It speaks the
same API as Ollama and OpenAI, so existing apps can use it.

* **Nodes** run on the computers that lend power. Each node runs next to its own Ollama, which holds the models.
* A **gateway** takes requests from people and apps, checks their keys and limits, and hands each job to a node that
  has the model. Nodes are grouped into tiers by GPU memory, and a request can climb from smaller tiers to the strongest
  one, the apex.
* The **web app** is a chat and admin website in front of a gateway. The **decentralized gateway** is a second,
  phone-friendly gateway where gateways can find each other.
* The **sharded runtime** splits one large model across several machines. It is still being built.

```mermaid
flowchart LR
  User[You or your app] -->|API key| Gateway
  User --> Web[Web app] --> Gateway
  Node[Node on a volunteer's computer] -->|calls out| Gateway
  Gateway -.->|signed jobs in the answer| Node
  Node --> Ollama[(Ollama and its models)]
```

A node always calls the gateway, never the other way round, so a volunteer's computer opens no port. The gateway signs
every job, and the node checks the signature and runs only models its owner listed. A node never runs a shell command
from the network.

**Status.** P2P-AI is in development. The parts build and their tests pass, and a real model runs end to end in
Docker. What is still open is in [STATUS.md](STATUS.md) and [docs/production-readiness.md](docs/production-readiness.md).

## 2. Pick your path

| I want to... | Go to |
|---|---|
| See it work, on one machine | [Part 3](#3-try-the-whole-network-on-one-machine) |
| Lend my computer's CPU or GPU to someone's network | [Part 4](#4-lend-your-computer-to-a-network) |
| Run my own network for other people's nodes | [dockers.md section 5](dockers.md#5-host-a-network-the-peer-gateway) |
| Try the API quickly, without Docker | [Part 5](#5-run-a-gateway-without-docker) |
| Chat in a browser | [Part 6](#6-use-the-chat-website) |
| Use it from my own program | [Part 7](#7-call-the-api-from-your-own-code) |
| Install the signed release as a service | [Part 9](#9-install-a-signed-release) |
| Change the code | [Part 10](#10-set-up-a-machine-for-development) and [Part 11](#11-developer-tutorials) |

## 3. Try the whole network on one machine

You need Docker with Compose v2.17 or newer, Python 3, and about 10 GB of free disk. One command starts a gateway, a
node, the node's own Ollama and the web app, runs every check, and cleans up:

```bash
python scripts/p2p.py docker-p2p --model llama3.2:1b                   # the Python node
python scripts/p2p.py docker-p2p --model llama3.2:1b --node-lang go    # or rust, typescript, cpp
```

**Success:** the last lines report that every check passed. Your prompt went from the client to the gateway, to the
node, to the node's Ollama. The gateway never talked to Ollama itself.

To keep the stack running and use it yourself, add `--keep`, or follow
[dockers.md section 7](dockers.md#7-the-development-stack-with-a-real-ollama). Every option:
[docs/commands/p2p-docker-smoke.md](docs/commands/p2p-docker-smoke.md).

## 4. Lend your computer to a network

A node connects out to a gateway, so your machine needs no open port. You run two containers: the node and its own
Ollama. The full guide, with GPU options, is [dockers.md section 4](dockers.md#4-lend-your-computer-the-peer-node).

1. Ask the gateway's operator for the node address (`https://host:8090`), the gateway id, the gateway's public key and
   an enrollment token. The token is secret, so get it as a file.
2. Run the setup:

   ```bash
   cd deploy/peer-node
   ./setup.sh --gateway-url https://gw.example.org:8090 --gateway-id p2p-gateway \
     --pubkey <64 hex> --token-file ~/Downloads/enroll_token --name my-node --models llama3.2:1b
   ```

   On Windows, use `.\deploy\peer-node\setup.ps1` with `-GatewayUrl`, `-GatewayId`, `-PubKey`, `-TokenFile`, `-Name`
   and `-Models`.
3. Tell the gateway about your GPU, because the node container cannot see it: `--gpus "nvidia:RTX 4090:24"` with
   `--nvidia`, or `--gpus "amd:RX 7900 XT:20"` with `--amd` on Linux. On Windows with an AMD GPU, use the Ollama
   installed on your PC with `-HostOllama` ([dockers.md section 9](dockers.md#9-gpus-nvidia-amd-and-the-ollama-on-your-pc)).
4. Watch it attach: `docker compose logs -f p2p-node`. A public gateway approves new nodes by hand, so your node gets
   work after the operator approves it. GPU memory decides the tier your node serves. CPU-only nodes are welcome in the
   lowest tier.

**Privacy.** Your node sees the prompts it serves. Join only gateways you trust.

**New, experimental: one folder for everything.** `deploy/volunteer/setup.sh` sets up the node with Ollama for your
GPU, a Linux sandbox and web tools, either for a remote gateway (`--gateway-url ...` with the same values as above) or
with its own gateway on your machine. It checks after every start that no container can reach your LAN or your
computer. See the [all-in-one guide](docs/features/volunteer-all-in-one.md).

The node serves only the models you listed, and it never downloads a model because a job asked for one. To add a model,
list it, run the setup again, and restart the node.

## 5. Run a gateway without Docker

This is the quickest way to call the API on your own machine. The gateway uses your local Ollama directly here, which
is a development shortcut, not the network layout. You need Go 1.26 or newer and [Ollama](https://ollama.com) with one
small model.

```bash
ollama pull llama3.2:1b
cd P2P-AI-Gateways/Go
go build -o gateway ./cmd/gateway

# SECURITY: a real deployment takes the admin key from a secrets manager. This one is for your machine only.
export GATEWAY_ADMIN_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
export GATEWAY_OLLAMA_URL=http://127.0.0.1:11434    # development only: the gateway calls your Ollama itself
export GATEWAY_ATTACHMENT_DIR=./data/attachments    # writable folders; the defaults are container paths
export GATEWAY_WORKSPACE_DIR=./data/workspaces
./gateway                                           # listens on 127.0.0.1:8080
```

The gateway refuses to start without an admin key of at least 16 characters. It refuses plain HTTP on any address other
than loopback unless TLS is set up ([P2P-AI-Gateways/docs/TLS.md](P2P-AI-Gateways/docs/TLS.md)).

Check it in a second terminal:

```bash
H="Authorization: Bearer $GATEWAY_ADMIN_KEY"
curl -s http://127.0.0.1:8080/health                        # no key needed
curl -s -H "$H" http://127.0.0.1:8080/api/tags              # the models it can route to
```

**Make a key for everyday use.** Do not hand out the admin key. Make a normal key with a monthly token cap:

```bash
curl -s -H "$H" -X POST http://127.0.0.1:8080/v1/admin/keys -d '{"name":"me","monthly_token_cap":100000}'
```

The answer shows the new key once. Save it somewhere safe.

## 6. Use the chat website

You need Node.js 22 or newer.

```bash
cd P2P-AI-Web/TypeScript && npm ci && cp .env.example .env
npm run dev                                       # open http://localhost:3000
```

The example `.env` runs a **simulated** network, so you can click through without any model. For real answers, set
`GATEWAY_URL` to the gateway from Part 5, which turns on gateway mode. Then give the web app either the gateway's admin
key in `GATEWAY_ADMIN_KEY` plus a `WEB_DATA_KEY` (`openssl rand -base64 32`), so every user gets a gateway key of their
own, or one shared key in `GATEWAY_API_KEY`. These stay on the server and users never see them.

There are no default accounts. Put `ADMIN_EMAIL` and an `ADMIN_PASSWORD` of 12 or more characters in `.env` for the
first start, then remove both lines. Do not open the web app to other machines without HTTPS. Every setting:
[docs/configuration/web-env.md](docs/configuration/web-env.md).

## 7. Call the API from your own code

The gateway speaks both the Ollama API and the OpenAI API, with streaming and tool calls. Tools run in your code, never
on the gateway or the nodes.

```bash
K="Authorization: Bearer <your key>"

# Ollama style, one JSON answer
curl -s -H "$K" http://127.0.0.1:8080/api/chat -d '{"model":"llama3.2:1b","stream":false,
  "messages":[{"role":"user","content":"Hello, P2P network!"}]}'

# Ollama style, streamed as one JSON object per line
curl -N -H "$K" http://127.0.0.1:8080/api/chat -d '{"model":"llama3.2:1b",
  "messages":[{"role":"user","content":"Explain distributed GPU networks in 3 bullets"}]}'

# OpenAI style, streamed as server-sent events
curl -N -H "$K" http://127.0.0.1:8080/v1/chat/completions -d '{"model":"llama3.2:1b","stream":true,
  "messages":[{"role":"user","content":"Hi"}]}'
```

Any OpenAI-compatible client library works with the base URL `http://127.0.0.1:8080/v1` and your key. Every answer
carries an `X-Request-Id` header. Quote it when you report a problem.

Every route of every service, with what it needs and what it does, is in the developer API reference,
[docs/api/](docs/api/README.md).

## 8. Run the decentralized gateway and its phone app

The decentralized gateway is a gateway with a phone-friendly web app, optional email and password accounts, projects,
and discovery, where gateways publish signed adverts that nodes can read. You need Node.js 20 or newer and Ollama with
one small model.

```bash
node decentralized/run.mjs setup                                  # install and build every part
node decentralized/run.mjs test                                   # every suite; ends "all decentralized test suites passed"
node decentralized/run.mjs start --ollama http://127.0.0.1:11434  # then open http://127.0.0.1:8180
```

Sign in with the admin key in `decentralized/.dev/admin.key`, which the script made with a random value. Never paste it
into a chat or an issue. The full walk-through, including attaching a node, joining a hub and discovery, is
[docs/tutorials/decentralized-quickstart.md](docs/tutorials/decentralized-quickstart.md). Its API:
[docs/api/decentralized.md](docs/api/decentralized.md).

## 9. Install a signed release

Releases are signed with cosign. Check the signature before you run anything:

1. Get the maintainer's public key from two places and compare them.
2. Verify the download with cosign, or with the project's script, which also checks the images in the registry.
3. Run a peer node, a peer gateway or the everything bundle with the release images, which are pinned by digest.

Every step, including offline hosts and running the plain programs as a service:
[docs/tutorials/run-signed-release.md](docs/tutorials/run-signed-release.md).

## 10. Set up a machine for development

**Step 1. Read the rules.** [CLAUDE.md](CLAUDE.md) holds the project's secure development standards, and
[CONTRIBUTING.md](CONTRIBUTING.md) holds the workflow. Every change needs security comments, tests, a changelog entry,
and, for a security change, a security log entry. Every test run is archived in [HistoryTest](HistoryTest/README.md).

**Step 2. Get the code.**

```bash
git clone https://github.com/<you>/P2P-AI.git && cd P2P-AI
git remote add upstream https://github.com/Shatoshinakamoto/nexus-p2p-network.git
git switch -c my-change
```

**Step 3. Install the toolchains** for what you will change. A normal user account is enough. Only installing the
toolchains and Docker needs admin rights.

| You change | You need |
|---|---|
| The Go gateway, the Go node, `deploy/ingress` | Go 1.26 or newer, and a C compiler for `go test -race` |
| The Python gateway or node, scripts | Python 3.12 or newer |
| The TypeScript gateway or node, the decentralized gateway | Node.js 20 or newer |
| The web app | Node.js 22 or newer |
| The Rust gateway or node | Rust stable through rustup |
| The C++ node or the sharded runtime | CMake 3.20 or newer, Ninja, g++ 12 or newer, OpenSSL 3 for TLS |
| Anything in Docker | Docker with Compose v2.17 or newer |

```bash
bash scripts/setup-toolchains.sh            # Linux and macOS
.\scripts\setup-toolchains.ps1              # Windows 11; add -VerifyOnly to check without changing anything
python scripts/p2p.py doctor                # reports what is installed
```

**Step 4. Prove your setup** with the smallest useful check, then everything your machine can build:

```bash
cd P2P-AI-Gateways/Go && go vet ./... && go test ./... && cd ../..
bash scripts/build-all.sh && bash scripts/lint-all.sh && bash scripts/test-all.sh    # Windows: the .ps1 versions
```

The `*-all` scripts find each project by its build file and say what they skipped, so a missing toolchain skips that
project instead of failing the whole run. Full guides:
[docs/tutorials/contributor-setup.md](docs/tutorials/contributor-setup.md) and, per language,
[docs/tutorials/language-dev-guide.md](docs/tutorials/language-dev-guide.md).

## 11. Developer tutorials

### 11.1 Add an API route to the gateways

Add a route the same way in every gateway, so clients see one API whatever language the operator runs.

1. **Describe it in the spec.** Add the route to the endpoint table in
   [P2P-AI-Gateways/SPEC.md](P2P-AI-Gateways/SPEC.md) section 3: method, path, who may call it and the response.
2. **Build it in the Go reference gateway.** Add the route in `P2P-AI-Gateways/Go/internal/gateway/server.go` next to
   routes of the same kind. Authenticate first, then validate the input with allow-lists for type, length and range, then
   do the work. Return errors with `newErr(status, message, code)`. The message reaches the client, so it must never hold
   internals. If the route belongs to a metrics class, add it to `classifyRoute` in `metrics.go`.
3. **Test it.** Add the normal case and the hostile ones next to the existing tests: no key, a wrong key, a user key on an
   admin route, oversized and malformed bodies. Run `go test -race ./...`.
4. **Port it and document it.** Port the route to the Python, TypeScript and Rust gateways with the same tests, or mark it
   "Go gateway only" in SPEC.md. Add it to [docs/api/gateway.md](docs/api/gateway.md), then run
   `python3 scripts/check_api_docs.py`, which fails while any route is missing from the API reference. Update
   `docs/CHANGELOG.md`, and `docs/SECURITY-LOG.md` if the route changes who can do what.

### 11.2 Configure tiers and apex routing

You need the gateway from Part 5 and two or more nodes with different amounts of GPU memory, so that more than one tier
has a node.

```bash
export GATEWAY_CLUSTERS=edge:0,mid:16,apex:64   # name:min_vram_gb, ascending; the last one is the apex
export GATEWAY_APEX_MIN_VRAM_GB=80              # optional: raise the apex minimum
export GATEWAY_ROUTING_MODE=climb               # climb (default) or tiered
./gateway
```

Each node joins the highest tier whose minimum is at most its GPU memory. CPU nodes go to the lowest tier. With node
approval on, the gateway uses the GPU memory the admin approved, not the node's own claim. `GET /v1/status` with the
admin key shows each tier and its nodes.

* **Climb mode** tries nodes from the lowest suitable tier upwards, and the first success wins.
* **Tiered mode** sends a compressed copy of the conversation to each lower tier for short notes. The apex then gets the
  original messages plus those notes, marked as untrusted, and writes the answer. Pick it for one request with the
  header `X-P2P-Mode: tiered`.

```bash
curl -N -H "$H" -H "X-P2P-Mode: tiered" http://127.0.0.1:8080/v1/chat/completions -d '{"model":"llama3.2:1b",
  "stream":true,"messages":[{"role":"user","content":"Explain distributed GPU networks in detail"}]}'
```

The stream carries progress comments such as `: p2p {"job":"job-...","stage":"tier:edge",...}`. The header
`X-P2P-Job-Id` names the job, and `GET /v1/jobs/{id}` shows its stage, progress, ETA and the bytes before and after
compression. `GATEWAY_CONTEXT_BUDGET_TOKENS` sets the token budget for prompt compression, and
`GATEWAY_COMPRESS_MIN_BYTES` sets the size above which node request bodies are gzipped. The full rules are in
[P2P-AI-Gateways/SPEC.md](P2P-AI-Gateways/SPEC.md) section 4.

### 11.3 Run the sharded runtime's tests

The sharded runtime in `P2P-AI-Distributed/CPP` splits one model into stages on different machines. You need g++ 12 or
newer and make.

```bash
cd P2P-AI-Distributed/CPP
make test       # unit tests: framing, tensors, plan authorization, planner, sessions, credit window, channel
make smoke      # a two-stage pipeline whose output must equal a single backend's
```

Both end with a `PASS` line. CMake with Ninja is the supported build on Windows:
`cmake -S . -B build-ci -G Ninja && cmake --build build-ci && ctest --test-dir build-ci --output-on-failure`.

The data channel between stages sends framed messages over a `Transport` interface, and a `CreditWindow` caps the bytes
in flight on each channel (CWE-400). The code is in `runtime/include/p2pgpu/tcp_channel.hpp`.
**INSECURE - DEV ONLY:** `PlainTcpTransport` has no encryption and no authentication. Real runs use the mTLS transport.
The two-container test with a real model is `python scripts/p2p.py docker-sharded`
([dockers.md section 12](dockers.md#12-test-layouts)).

### 11.4 Contribute a change

1. Pick an item from [docs/MASTER-TODO.md](docs/MASTER-TODO.md). Items marked `TODO(security)` are the most valuable.
2. Branch, change one thing, and add a test, including a malicious-input test for anything that parses input.
3. Run the checks for the project you touched, then the lint script.
4. Update the docs: `docs/CHANGELOG.md` (newest first), the feature, command or configuration page, and
   `docs/README.md` for a new page. Security changes also go in `docs/SECURITY-LOG.md`.
5. Archive your test runs with `python3 scripts/history_test.py run ...` ([how](docs/commands/history-test.md)).
6. Scan before you push: `gitleaks git --config .gitleaks.toml --redact .`, plus `govulncheck`, `npm audit`,
   `pip-audit` or `cargo audit` for the project you changed.
7. Merge `main` into your branch, then open a pull request and say which checks you ran. CI does not run today because
   the GitHub Actions minutes are used up, so maintainers run the Docker suites by hand.

## 12. Troubleshooting

| Symptom | Fix |
|---|---|
| `configuration error: GATEWAY_ADMIN_KEY is required ...` | Set `GATEWAY_ADMIN_KEY` to at least 16 random characters. |
| `startup error: attachment store: ... permission denied` | Set `GATEWAY_ATTACHMENT_DIR` and `GATEWAY_WORKSPACE_DIR` to folders you can write (Part 5). |
| `/health` shows `"nodes_online":0` | Start Ollama and check `GATEWAY_OLLAMA_URL`, or read the node's logs. |
| `401 invalid or missing API key` | Send `Authorization: Bearer <key>`. |
| `503 no capacity for this model` | No node serves that model. Pull it into the node's Ollama and list it in the node's models. |
| `go: command not found` | Install Go from https://go.dev/dl/. |
| The web app shows made-up peers | It runs the simulated network. Set `GATEWAY_URL` and a gateway key (Part 6). |
| Anything in Docker | See [dockers.md section 16](dockers.md#16-troubleshooting). |

## 13. Where to go next

* [README.md](README.md): the map of the whole repository.
* [dockers.md](dockers.md): every Docker setup.
* [docs/api/](docs/api/README.md): every API route of every service.
* [DOCUMENTATION.md](DOCUMENTATION.md): all the documentation in one file, for reading offline or searching.
* [docs/architecture.md](docs/architecture.md) and [docs/security-model.md](docs/security-model.md): how it works and why
  it is safe.
* [docs/tutorials/](docs/tutorials/README.md): the longer guides this page links to.
