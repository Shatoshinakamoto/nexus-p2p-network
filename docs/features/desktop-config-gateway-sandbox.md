# Desktop app setup: shared sandboxes, public STUN by default, master gateway opt-in (ADR-037)

Status: plan accepted 2026-11-30 ([ADR-037](../DECISIONS.md)). Phase P1 (public STUN by default, master gateway opt
in) and P2 (container engine and "Windows jobs run in" pickers) are built; P3a (node roles, where tools run, the
gateway's own tools node), P3b (the tools node built into the gateway) and P3c (the signed `offers.sandbox` advert
field) are built 2026-12-01; P4 (joining gateways found through discovery, the public network) is built 2026-12-01
(EXPERIMENTAL); P5 and P6 are planned below.

## 1. Overview

The volunteer setup and the desktop app now cover more of what the network can do:

* **STUN works without the master gateway.** New setups ask the public STUN servers Google, Cloudflare and Nextcloud
  (the four TandemForge uses) unless the person picks their own list or turns STUN off.
* **The master gateway is opt in.** Nothing is sent to it, and nodes refuse its work, until the person turns sharing on.
* **The container engine is the first choice** after the role (Automatic, Docker, Podman), not hidden in Advanced.
* **"Windows jobs run in"** picks the Windows VM or this Windows computer through OpenAI Codex's sandbox; with Codex
  the app sets the sandbox up (administrator prompt) and starts and stops the runner.
* Planned: gateways and tool nodes host the sandbox for nodes that only lend models; nodes can auto-join a gateway that
  offers a sandbox; desktop pages for features that only had env settings; a native Windows mode with no containers.

## 2. How it works

### 2.1 STUN choice (P1, built)

`setup.sh --stun public|custom|off` decides which STUN servers the connectivity agent (gateway `reach-agent --stun`,
node `gateway-relay` `P2P_EGRESS_REACH_STUN`) and the desktop NAT check ask:

| `--stun` | Servers written to `P2P_REACH_STUN_SERVERS` | When |
| --- | --- | --- |
| `public` (default) | `stun.l.google.com:19302,stun.cloudflare.com:3478,stun1.l.google.com:19302,stun.nextcloud.com:3478` | nothing typed |
| `custom` | the `--stun-servers` list (1 to 4 `host:port`) | implied by `--stun-servers` |
| `off` | empty: relays only | chosen by the person |

Setup also writes `P2P_REACH_STUN_MODE` (read only by the desktop app) and prints which servers are asked. The app's
Connectivity page shows the source ("Public servers", "Your own list", "Off"). With the master gateway on, the signed
P2P-AI-Stuns list (ADR-032 phase 5, live after phase 6) can still be picked as a custom list.

### 2.2 Master gateway opt in (P1, built)

| Place | Before | Now |
| --- | --- | --- |
| `setup.sh --master` | `on` | `off` |
| Compose `GATEWAY_MASTER` / `P2P_NODE_SERVE_MASTER` fallbacks | `on` / `1` | `off` / `0` |
| Go gateway `GATEWAY_MASTER` default | `on` | `off` |
| Go node `serve_master` default (`P2P_NODE_SERVE_MASTER`) | `true` (`1`) | `false` (`0`) |
| Desktop app fetches the P2P-AI-Stuns list | unless `P2P_MASTER=off` | only when `P2P_MASTER=on` |
| Desktop Setup, choosing "On" | no prompt | second confirmation (it sends the gateway's advert to the master) |

```mermaid
flowchart LR
  S[Setup page] -->|--stun public| E[.env P2P_REACH_STUN_SERVERS]
  S -->|--master off default| M[.env P2P_MASTER=off]
  E --> A[reach-agent / gateway-relay]
  E --> N[desktop NAT check]
  A -->|STUN UDP| P[Google, Cloudflare, Nextcloud]
  M -->|nothing sent| X[master gateway]
```

### 2.3 Container engine and Windows jobs pickers (P2, built)

The Setup page's groups now start with **What this computer does**, then **Container engine** (`--engine`: Automatic,
Docker, Podman). A new group **Windows jobs** sits before the Windows VM group:

| "Windows jobs run in" | `--windows-jobs` | What setup does | Where |
| --- | --- | --- | --- |
| Windows VM (recommended) | `vm` (default) | nothing new: the Windows VM options below decide (`--windows-auto`) | any OS whose Docker has KVM |
| This computer, Codex sandbox (experimental) | `codex-elevated` | adds `compose.windows-host.yml` (+ `-remote` for a remote gateway, + `-local` for the own gateway, which accepts the runner's isolation `host-os`), writes `P2P_WINDOWS_JOBS`, `P2P_WINDOWS_HOST_RUNNER_PORT=7400`, prints `setup: windows-jobs: ready\|missing` | Windows with Docker Desktop |

With `codex-elevated` the Windows VM options are switched off (`requires: windows-jobs = vm`) and not sent, and the
Setup page shows **Windows jobs on this computer**:

```mermaid
flowchart LR
  P[Setup page panel] -- "check / setup / uninstall (allow-list)" --> C[core winjobs.rs]
  C -- "fixed args" --> H["winbox-bin/p2p-winbox-codex.exe\n--check | --setup | --uninstall --yes"]
  H -. "UAC prompt (setup, remove)" .-> W[(Codex accounts,\nfirewall + WFP rules)]
  P -- "Start runner" --> R["winbox-bin/p2psandbox.exe\ncodex-elevated, 127.0.0.1:7400"]
  N["p2p-node-windows-host\n(container)"] -- "bridge, host.docker.internal" --> R
```

* **Programs:** `p2psandbox.exe`, `p2p-winbox-codex.exe` and Codex's `codex-command-runner.exe` and
  `codex-windows-sandbox-setup.exe` go in the setup folder's `winbox-bin/` (built as in
  [codex-windows-sandbox.md](codex-windows-sandbox.md) section 4; git-ignored). The release archive will carry them
  once releases resume.
* **Set up (needs admin)** runs `p2p-winbox-codex.exe --setup`: Codex's accounts, firewall rules and P2P-AI's WFP
  loopback block, through Windows' UAC prompt. **Check again** runs `--check` (setup state and backends).
  **Remove** stops the runner and runs `--uninstall --yes`.
* **Start runner** starts `p2psandbox.exe` with `P2P_SANDBOX_BACKEND=codex-elevated`, the setup's gateway id and
  `gateway/gateway_public_key_hex`, the helper's path, the work folder `%LOCALAPPDATA%\P2P-AI\codex-work`,
  `P2P_SANDBOX_LISTEN=127.0.0.1:<port>` and the log `winbox-bin/runner.log` (last lines shown). The app stops it when
  it closes.

AppContainer and Codex restricted are not offered here: the runner serves only `vm` and `codex-elevated`, and Codex
restricted never runs gateway work (ADR-036); both come with the native Windows mode (P6).

### 2.4 Node roles and the gateway's own sandbox (P3a and P3b, built 2026-12-01, EXPERIMENTAL)

The maintainer chose both ways for "the gateway runs a sandbox" (2026-11-30, "Both A and B"). **A** (P3a): a second
node with role `tools` beside the gateway. **B** (P3b): the gateway drives a runner directly; for B the maintainer
picked a built-in tools node (2026-12-01): the gateway runs the Go node's code inside its own process, so every tool
feature keeps one code path and the runner keeps its own locked-down container.

| Setup page | `setup.sh` | Writes | What it does |
| --- | --- | --- | --- |
| What this computer does: "Work this node takes" | `--node-role both\|models\|tools` | `P2P_NODE_ROLE` | `models`: answers with its models, no sandbox. `tools`: sandbox and copies only, never asks Ollama (no Ollama is set up) |
| Your own gateway: "Gateway's own sandbox" | `--gateway-sandbox off\|local\|tools-node` | `P2P_GATEWAY_SANDBOX`; for tools-node also `P2P_GATEWAY_TOOLS_VOLUME`, `GATEWAY_LOCAL_TOOL_PEERS` | a Linux runner with no network (`compose.gateway-sandbox.yml`) and a tools node: **Built into the gateway** (`local`, `compose.gateway-sandbox-local.yml`, `GATEWAY_SANDBOX=local`; the gateway lists the node itself) or **Separate tools node** (`tools-node`, `compose.gateway-sandbox-node.yml`; key made now by `p2pnode --keygen`) |
| Your own gateway: "Where the gateway runs tools" | `--tool-host any\|tools-node\|gateway` | `GATEWAY_TOOL_HOST` | `any`: every node with a sandbox (as before); `tools-node`: tools nodes and its own; `gateway`: only its own tools node |

```mermaid
flowchart LR
  subgraph PC["gateway computer"]
    G[gateway] -- "trust private,\nno approval needed" --- T["p2p-node-gateway-tools\nrole tools"]
    T -- socket --> S["gateway-sandbox\nnetwork none"]
  end
  M1["models node (GPU)\nrole models"] -- "model steps" --- G
  M2["node, role both"] -. "tools only if\nGATEWAY_TOOL_HOST=any" .- G
```

* **Gateway (Go, `tool_host.go`):** when a node's capabilities arrive, a node that may not host tools under
  `GATEWAY_TOOL_HOST` is treated as having no sandbox, web or compose runner and no workspace, so every tool path
  (copies, runs, workspace tools, sessions, web, compose tests) skips it. A node reporting role `models` never hosts
  tools; loaded models from a role `tools` node are ignored. The peers in `GATEWAY_LOCAL_TOOL_PEERS` get trust
  `private` and need no approval. Trust levels still apply on top.
* **Node (Go, `role.go`):** the role is checked before any handler; refused commands get `permission_denied` /
  `role_denied`. A tools node never calls Ollama. Only the Go node takes a role other than `both`.
* **Built-in node (Go gateway, `gateway_sandbox.go`; Go node package `builtin`):** with `GATEWAY_SANDBOX=local` the
  gateway makes (or reads) the node's key in `GATEWAY_SANDBOX_DATA_DIR`, adds its peer id to the local tool peers at
  start-up, and starts the node after its node listener opens. The node attaches over TLS with the enrollment token
  like any node (no shortcut inside the process) and stops, draining its jobs, when the gateway stops. The gateway
  imports the node module through a `replace` directive, so its image now also copies `P2P-AI-Nodes/Go`.
* **Advert (P3c):** a gateway with its own sandbox adds the signed field `offers: {"sandbox": true}` to its discovery
  advert ([decentralized-protocol.md](decentralized-protocol.md)). Every verifier (protocol reference, Go gateway, and
  the Go, Python, TypeScript, Rust and C++ nodes) accepts exactly that shape and refuses any other. P4 uses it for
  auto-join.
* **Setup:** `--node-role models` turns the Linux sandbox off; `--node-role tools` chooses no Ollama. The gateway
  options are for this computer's own gateway only (refused with `--gateway-url`).

### 2.5 Joining a gateway found for you, and the public network (P4, built 2026-12-01, EXPERIMENTAL)

Pheonix's choices (2026-12-01): the gateway **pins its certificate in its signed advert**, so it works without a
domain or a public CA; and the node **picks its gateway during setup**, once, then stays locked to it as with a join
file ("Find again" or setup again picks anew).

```mermaid
sequenceDiagram
  participant S as setup.sh --join auto
  participant P as node image (p2pnode --join-pick)
  participant D as Directory
  participant G as Gateway (--open-enrollment)
  G->>D: signed advert (enrollment open, offers.sandbox, tls_pin_sha256)
  S->>P: config on stdin (directories, want_sandbox)
  P->>D: GET /v1/adverts
  P->>P: verify signature, filters (open, sandbox)
  P->>G: GET /v1/probe?nonce (TLS checked against the advert pin)
  P-->>S: attach, gateway_id, public_key, tls_pin, relays
  S->>S: re-check every value, remote-mode checks, relay locked to the pick
  Note over S,G: the node then attaches with no token, pin-only TLS, trust public
```

* **Gateway, "Let nodes from the public network join"** (`--open-enrollment --advertise-to LIST`, roles both and
  gateway; needs `--serve-nodes` and a public `--public-host`): sets `GATEWAY_NODE_OPEN_ENROLLMENT=true`,
  `GATEWAY_DISCOVERY_ADVERTISE=on`, `GATEWAY_DISCOVERY_ENROLLMENT=open`, `GATEWAY_DISCOVERY_TLS_PIN=auto` and the
  advert's addresses `https://<public-host>:8090`. Nodes that join this way are always trust `public`, capped
  (`GATEWAY_NODE_OPEN_MAX`, 20) and still wait for approval ([open-enrollment.md](open-enrollment.md)). The volunteer
  gateway's API stays on 127.0.0.1, so the gateway now answers the signed probe on its node port as well, and the
  advert names the node port for `api`, `attach` and `probe`.
* **Signed certificate pin** (`tls_pin_sha256`, protocol field, 64 lowercase hex): with `GATEWAY_DISCOVERY_TLS_PIN=auto`
  the gateway puts the SHA-256 of the leaf in `GATEWAY_TLS_CERT` into every advert, read again each time so a renewed
  certificate is advertised on the next publication. An unreadable certificate stops the advert (fail closed). Every
  verifier accepts exactly that form (shared vectors `advert_tls_pin`, 6 refused cases); the deprecated nodes only
  accept it (ADR-034).
* **Node, pin-only trust** (Go node `tls.pin_only`): trust by the pinned leaf alone, with no certificate chain, for a
  gateway with its own private CA. Needs `pin_sha256`, refuses `ca_file`. In `discovery: "auto"` the node takes the
  pin from the chosen advert (an operator pin is refused there); discovery probes check the same pin.
* **`p2pnode --join-pick`**: one auto-mode pick (open gateways only, `discovery_want_sandbox` honoured, latency the
  node measures), printed as seven `key=value` lines, each checked against an exact pattern before it is printed.
  Exit 0 picked, 1 none qualifies, 2 bad config.
* **Setup, node** (`--join auto --directories LIST [--want-sandbox]`, role node): runs `--join-pick` once in the node
  image (no capabilities, read-only root, no mounts, config on stdin), checks every value again, then runs the usual
  remote-gateway checks (`check_remote`) and writes the relay for that one gateway. No token exists: the token secret
  is an empty file and the entrypoint's `P2P_NODE_OPEN_JOIN=1` refuses any other. With a pin, `P2P_NODE_TLS_PIN_ONLY=1`.
  Exit 6 when no gateway qualifies.
* **Serve the public network** (`--serve-public-network`, roles both and node): writes `serve_public_network: true`
  for the Go node; off by default.
* **Desktop app:** "How to find the gateway" (From a join file / Find one for me), "Discovery directories", "Only
  gateways that run tools", "Let nodes from the public network join" with its own "Discovery directories", and "Run
  requests from the public network". The join-file fields are switched off for "Find one for me". A node that found
  its gateway shows a **Find again** button (setup again with Replace). All choices come back from `.env` on Open.

### 2.6 Planned phases

| Phase | What | Depends on |
| --- | --- | --- |
| P5 | Desktop pages for env-only features: public network, reputation and canaries, credits, MCP clients, flow limits, per-key internet tools, self-training | none |
| P6 | Native Windows mode: Go gateway and node as programs, Codex or AppContainer for Windows jobs, native Ollama guard | P2 |

## 3. How it is secure

| Threat | Control | Reference |
| --- | --- | --- |
| A new setup shares data with the master without the person knowing | Off by default in setup, compose, gateway and node; turning it on needs a second confirmation; the app fetches nothing unless `P2P_MASTER=on` (a damaged value counts as off) | NIST CM-7, CWE-359, CWE-1188 |
| Master work runs on a node whose operator did not agree | Node `serve_master` defaults to false and is enforced on the node before any handler | NIST AC-3, CWE-636 |
| Windows jobs reach the person's files or network | `codex-elevated` only (separate offline account, WFP block, ADR-036); `codex-restricted`/`appcontainer` refused by setup and the app; the VM and the host runner cannot both be chosen | NIST AC-6, SC-7; ADR-036 |
| A setting or the webview changes what the app runs | Programs only from `<setup>/winbox-bin/` with fixed names; fixed argument lists; a fixed runner settings list after removing inherited `P2P_SANDBOX_*`; port 1024-65535 or refused; gateway id and key from the setup | CWE-426, CWE-78, CWE-88, CWE-526, CWE-20 |
| Elevation without the person knowing | Set up and Remove are confirmed in the app and elevate only in Windows' UAC prompt; no credentials stored | NIST AC-6, CWE-250 |
| The runner outlives the app | One runner at a time, owned by the app, stopped on exit and before Remove | CWE-404 |
| A node runs work its operator did not offer (tools on a GPU box, models on a tools box) | The node checks its `role` before any handler (`role_denied`); the gateway also stops routing it there | NIST AC-3, AC-6, CWE-636 |
| Tools run on a node the gateway operator did not choose | `GATEWAY_TOOL_HOST` applied at capability intake: such a node has no runner as far as every tool path knows; never below the call's trust level | NIST AC-4, AC-6 |
| A stranger poses as the gateway's own tools node | Local peers are matched by peer id (the Ed25519 key made by setup in the node's own volume) and still need the enrollment token and the signed attach handshake; at most 16 ids, 40 hex each | NIST IA-3, CWE-290, CWE-20 |
| The gateway's sandbox reaches the network or the host | `gateway-sandbox`: `network_mode: none`, own UID, no capabilities, read-only root, signed jobs only; the tools node is on `gw_internal` only | NIST SC-7, CWE-345, CIS Docker 5.x |
| The built-in node becomes a back door into the gateway | It runs the normal node code with role `tools`, attaches through the same signed, token-checked handshake and TLS, and only forwards gateway-signed jobs to a runner with no network; the token and key stay in memory; a changed key file at start refuses to start | NIST AC-6, CWE-345, CWE-295, CWE-798 |
| The tools node's key leaks during setup | Made inside the node image with no network, no capabilities and a read-only root; only the public id is printed | NIST SC-12, CWE-732 |
| A directory or network attacker sends auto-joining nodes to a fake gateway (P4) | The advert is Ed25519-signed and verified before use; its certificate pin is inside the signed body; the node trusts that one leaf only (pin-only), and the probe must answer with the advertised key and a fresh nonce | CWE-345, CWE-295, CWE-294 |
| The operator's token reaches a gateway found by discovery (P4) | `--join auto` refuses every token option; the token secret is an empty file; the entrypoint refuses a token with `P2P_NODE_OPEN_JOIN=1`; Go auto mode refuses `enroll_token_file` | CWE-522, NIST IA-5 |
| A hostile pick result injects values into setup (P4) | `--join-pick` prints only values matching exact patterns; setup checks them again, refuses unknown lines, then applies the remote-gateway checks (public address, https, relay names) | CWE-93, CWE-20, CWE-918 |
| Pin-only trust accepts any certificate (P4) | Refused without a pin (node config, entrypoint and setup), refused next to a CA file; the pin hook runs on every handshake | CWE-295, CWE-636 |
| Strangers' nodes flood or misuse an open gateway (P4) | Opt in only; trust `public` only; `GATEWAY_NODE_OPEN_MAX` and per-address limits; approval stays on; the probe on the node port sits behind the same pre-auth limits and answers 404 while discovery is off | NIST AC-6, SC-5, CWE-770 |
| Discovery is pointed at this machine's network (P4) | Directories must be public https (setup check, node dialer refuses private addresses after resolution, no redirects) | CWE-918 |
| STUN operators learn the computer's public address | Disclosed in the option hint, the setup output and the Connectivity page; `--stun off` asks nobody | CWE-359 (disclosed trade-off, ADR-037 D3) |
| Option smuggling or a malformed server list | `--stun` allow-list; `stun_list_re` for servers; a list with `--stun public` or `off` is refused (exit 1), never silently dropped | CWE-20, CWE-88, NIST CM-6 |
| Set up again quietly changes the STUN choice | The app reads `P2P_REACH_STUN_MODE` back; the public list never comes back as a typed list | NIST CM-3 |

## 4. How to use it

Command line:

```sh
./setup.sh --role both                          # public STUN, master off (defaults)
./setup.sh --role gateway --public-host gw.example.org --stun off
./setup.sh --role node --stun-servers 203.0.113.7:3478 ...   # your own STUN server (custom)
./setup.sh --role gateway --public-host gw.example.org --master on   # opt in to the master
./setup.sh --role both --engine docker --windows-jobs codex-elevated # Windows jobs on this Windows computer (Codex)
./setup.sh --role gateway --public-host gw.example.org --gateway-sandbox local --tool-host gateway
                                                # gateway-only computer runs its own sandbox; only it runs tools
./setup.sh --role gateway --public-host gw.example.org --gateway-sandbox tools-node   # the same, as a second node container
./setup.sh --role node --gateway-url https://gw.example.org:8090 ... --node-role models   # a GPU box: models only
./setup.sh --role gateway --public-host gw.example.org --open-enrollment --advertise-to https://dir.example.org
                                                # let nodes from the public network join (P4)
./setup.sh --role node --join auto --directories https://dir.example.org --want-sandbox --node-role models
                                                # find an open gateway that runs tools, once (P4)
./setup.sh --role node --join auto --directories https://dir.example.org --force   # "Find again"
```

Desktop app: Setup page, Connectivity group. "STUN servers" (Public, Your own, Off); "Your STUN servers" is enabled
only for "Your own" and keeps the **Use TandemForge template** and **Use P2P-AI-Stuns** buttons. "Share with the
P2P-AI master gateway" is Off by default; choosing On asks for confirmation.

Windows jobs on this computer (Windows with Docker Desktop):

1. Build or copy `p2psandbox.exe`, `p2p-winbox-codex.exe` and Codex's two programs into the setup folder's
   `winbox-bin/` ([codex-windows-sandbox.md](codex-windows-sandbox.md) section 4).
2. Setup page: Container engine **Docker**; Windows jobs run in **This computer, Codex sandbox**; confirm; Set up.
3. In **Windows jobs on this computer**: **Set up (needs admin)** and accept the Windows prompt, then **Start
   runner**. Start the stack (Start). The node `<name>-winhost` joins and takes Windows jobs.

## 5. Dependencies

No new dependencies. Public STUN servers used by default: `stun.l.google.com`, `stun1.l.google.com` (Google),
`stun.cloudflare.com` (Cloudflare), `stun.nextcloud.com` (Nextcloud); they only answer STUN Binding requests.

## 6. Limitations and known risks

* Public STUN by default discloses the computer's public address to those operators (accepted, ADR-037 D3).
* Setups made before ADR-037 keep `P2P_MASTER=on` when run again from the app, because the old default cannot be told
  apart from a choice. Turn it off on the Setup page if you never meant to share.
* The deprecated Python, TypeScript, Rust and C++ nodes default `serve_master` to false since 2026-12-26; setup does not offer them.
* `setup.ps1` passes `--stun` and `--master` straight to `setup.sh` (it is a launcher), so the same defaults apply.
* P4: a node that joined with `--join auto` is pinned to the gateway's certificate at that moment. When that gateway
  renews or replaces its certificate (`setup.sh --force` on the gateway makes a new one), the node can no longer
  connect until it picks again (Find again). The Go node in `discovery: "auto"` mode (no container) follows the new
  pin on its next 15-minute check.
* P4: nodes that join an open gateway are trust `public` and get only calls that allow public nodes; the gateway
  operator still approves each one. `--open-enrollment` does not work with `--relay` yet (the advert names
  `--public-host`).
* P4: the P2P-AI-IDE, TandemForge and Nexus Engine discovery parsers do not know `offers` (P3c) or `tls_pin_sha256`,
  so they list such a gateway as refused; directories and the master registry use the shared protocol package and
  accept them once rebuilt.

## 7. Troubleshooting

| Message | Fix |
| --- | --- |
| `--stun-servers sets --stun custom; it cannot be used with --stun public` | Drop `--stun public` (or `off`), or drop the list |
| `--stun custom needs --stun-servers` | Give 1 to 4 `host:port` entries |
| `--stun: public, custom or off` | Use one of the three words |
| Connectivity page: "Not asked: master gateway sharing is off" | Expected by default; STUN still works through the servers listed above it |
| `--windows-jobs codex-elevated needs Windows with Docker Desktop` | Run it on Windows, or keep the Windows VM |
| `--windows-jobs codex-elevated needs Docker Desktop; Podman cannot reach the runner` | Choose Docker as the container engine |
| Panel: Programs in winbox-bin "Missing" | Put the four programs in `winbox-bin/`, then Check again |
| Runner stops at once | Read the log lines in the panel: the runner refuses an elevated start, a work folder Everyone may write, or a failed network check ([commands/p2psandbox.md](../commands/p2psandbox.md)) |
| "the gateway's public key is not in gateway/ yet" | Start the stack first: setup (and Start runner, with your own gateway) copies the key from the running gateway; then Start runner again |
| `setup: no open gateway qualified in ...` (exit 6) | No listed gateway is open, answered its probe, or (with `--want-sandbox`) runs tools. Run `p2pnode --discover` with the same directories to see why each was refused |
| `--join auto finds the gateway: leave out --gateway-url ...` | Use either a join file or `--join auto`, not both |
| `--open-enrollment needs a public --public-host` | Give the public DNS name or address nodes reach this gateway by |
| Node log: `certificate pin mismatch` after the gateway was set up again | The gateway has a new certificate: press Find again (or `setup.sh --join auto ... --force`) |
| `--tool-host gateway needs --gateway-sandbox tools-node or local` | Add `--gateway-sandbox local` (or `tools-node`), or use `--tool-host any` |
| Gateway log: `built-in sandbox (GATEWAY_SANDBOX=local): ...` and the gateway stops | A setting is missing or malformed (see [gateway-compose.md](../configuration/gateway-compose.md), `GATEWAY_SANDBOX*`), or the data folder cannot be written; fix it and start again |
| Built-in node attached but tools never run | Check that `gateway-sandbox` is healthy; the node reports the sandbox once the runner's socket answers |
| `--gateway-sandbox and --tool-host set up this computer's own gateway` | They are the gateway operator's choices; leave them out with `--gateway-url` |
| `--node-role models runs no tools` | Drop the tool options, or use role `both` |
| `--node-role tools uses no Ollama` / `needs a work environment` | Drop `--ollama`; keep `--linux` (default) or add another environment |
| `the gateway tools node's key gave no peer id` | The node image is too old for `--keygen`; rebuild `p2p-ai/node:go` (setup builds it when missing) |
| Tools never run with `--tool-host gateway` | Check that `p2p-node-gateway-tools` and `gateway-sandbox` are healthy and that the node shows as attached; models-only nodes never run tools |
| NAT check says no STUN server answered | UDP may be blocked on your network; use a relay (`--relay`) or try `--stun-servers` with another server |

## 8. Test evidence

* Cloud run for P1: see [HistoryTest](../../HistoryTest/README.md) (`*_p1-stun-master_*` run folders).
* PC local-ci for P1: [2026-11-30_194722Z_local-ci-pr640_0fcddd2](../../HistoryTest/runs/2026-11-30_194722Z_local-ci-pr640_0fcddd2/RUN.md).
* Cloud run for P2: [2026-11-30_200528Z_p2-pickers_5825737](../../HistoryTest/runs/2026-11-30_200528Z_p2-pickers_5825737/RUN.md)
  (273 passed); PC local-ci: [2026-11-30_210519Z_local-ci-pr641_fab44c4](../../HistoryTest/runs/2026-11-30_210519Z_local-ci-pr641_fab44c4/RUN.md) (4/4). 
* PC click-through of P2 (Windows 11 Pro, Docker Desktop): [2026-11-30_231532Z_p2-click-through_b023622](../../HistoryTest/runs/2026-11-30_231532Z_p2-click-through_b023622/RUN.md)
  (7/7: pickers, Set up, panel, Start runner, a Windows job run as the Codex sandbox account); fixes found there:
  [2026-11-30_231433Z_p2-runner-key_b023622](../../HistoryTest/runs/2026-11-30_231433Z_p2-runner-key_b023622/RUN.md).
* Cloud run for P3a (setup 12/12 and the other setup suites, entrypoint, Go gateway and node, desktop core): [2026-12-01_000517Z_p3a-node-roles_5f6fe4c](../../HistoryTest/runs/2026-12-01_000517Z_p3a-node-roles_5f6fe4c/RUN.md)
* Cloud run for P3b (built-in node attaches at trust private; full Go gateway and node suites; setup 13/13): [2026-12-01_002633Z_p3b-gateway-sandbox_3de32af](../../HistoryTest/runs/2026-12-01_002633Z_p3b-gateway-sandbox_3de32af/RUN.md) (an earlier run, [2026-12-01_002247Z_p3b-gateway-sandbox_3971da4](../../HistoryTest/runs/2026-12-01_002247Z_p3b-gateway-sandbox_3971da4/RUN.md), failed only the setup bundle list check, fixed before this one)
* Cloud run for P3c (shared offers vectors in the reference, Go gateway, Go, Python, TypeScript and Rust nodes; the C++ node is deprecated and was not built, Pheonix 2026-12-01: Go nodes only): [2026-12-01_003428Z_p3c-offers-sandbox_535e8b4](../../HistoryTest/runs/2026-12-01_003428Z_p3c-offers-sandbox_535e8b4/RUN.md)
* PC stack run of P3b (`setup.sh --role gateway --gateway-sandbox local`, images built from `b568d431`): 10/10, the
  built-in node attaches with no models, runs `/v1/runs` jobs as uid 10002, holds a project copy and runs
  `linux.exec.run_command`: [2026-12-01_010503Z_p3b-pc-stack_b568d43](../../HistoryTest/runs/2026-12-01_010503Z_p3b-pc-stack_b568d43/RUN.md)
  (two earlier passes are marked invalid because of harness bugs:
  [2026-12-01_005812Z_p3b-pc-stack_b568d43](../../HistoryTest/runs/2026-12-01_005812Z_p3b-pc-stack_b568d43/RUN.md),
  [2026-12-01_010418Z_p3b-pc-stack_b568d43](../../HistoryTest/runs/2026-12-01_010418Z_p3b-pc-stack_b568d43/RUN.md)).
* PC local checks on `ee7b6ca0`: 3 of 4, desktop failed on the option layout:
  [2026-12-01_010431Z_p3-pc-local-ci_ee7b6ca](../../HistoryTest/runs/2026-12-01_010431Z_p3-pc-local-ci_ee7b6ca/RUN.md);
  fixed and re-run: [2026-12-01_010839Z_desktop-options-fix_573b6ea](../../HistoryTest/runs/2026-12-01_010839Z_desktop-options-fix_573b6ea/RUN.md).
* PC local checks on `f0f7d1bc`: 3 of 4, two P3b gateway tests failed on Windows (socket path rule):
  [2026-12-01_012735Z_p3-pc-local-ci_f0f7d1b](../../HistoryTest/runs/2026-12-01_012735Z_p3-pc-local-ci_f0f7d1b/RUN.md); fixed and re-run:
  [2026-12-01_012928Z_p3b-windows-fix_9781b68](../../HistoryTest/runs/2026-12-01_012928Z_p3b-windows-fix_9781b68/RUN.md).
* Cloud run for P4 (protocol 16/16, Go node and gateway suites, setup join 11, entrypoint 26, options 20, desktop core, app 25/25): [2026-12-01_031011Z_p4-cloud_69a4244](../../HistoryTest/runs/2026-12-01_031011Z_p4-cloud_69a4244/RUN.md)
* PC local checks on `58206b73`: the deprecated Rust node failed to compile (array size after the compat edit):
  [2026-12-01_033146Z_p4-pc-local-ci_58206b7](../../HistoryTest/runs/2026-12-01_033146Z_p4-pc-local-ci_58206b7/RUN.md); fixed and re-run:
  [2026-12-01_033214Z_p4-rust-fix_bf0df04](../../HistoryTest/runs/2026-12-01_033214Z_p4-rust-fix_bf0df04/RUN.md).
* PC local checks on the merged head `217e48f2`: 4 of 4 ([2026-12-01_044534Z_p4-pc-local-ci_217e48f](../../HistoryTest/runs/2026-12-01_044534Z_p4-pc-local-ci_217e48f/RUN.md));
  manual re-runs started with a wrong PATH are marked invalid: [2026-12-01_044536Z_p4-pc-manual-rerun_217e48f](../../HistoryTest/runs/2026-12-01_044536Z_p4-pc-manual-rerun_217e48f/RUN.md).
* PC local checks on `11562a9b`: the built-in node's key-mode test failed on Windows (no POSIX modes):
  [2026-12-01_014423Z_p3-pc-local-ci_11562a9](../../HistoryTest/runs/2026-12-01_014423Z_p3-pc-local-ci_11562a9/RUN.md); fixed and re-run:
  [2026-12-01_014508Z_node-go-windows-fix_162a513](../../HistoryTest/runs/2026-12-01_014508Z_node-go-windows-fix_162a513/RUN.md).
* PC local checks on `2d462eba` (all P3 fixes): 4 of 4 passed:
  [2026-12-01_021005Z_p3-pc-local-ci_2d462eb](../../HistoryTest/runs/2026-12-01_021005Z_p3-pc-local-ci_2d462eb/RUN.md).
