#!/usr/bin/env bash
# deploy/volunteer/setup.sh -- one-command setup of the all-in-one volunteer stack (EXPERIMENTAL).
#
# Purpose: look at this host (GPU, operating system, an Ollama already running here), pick the parts that
# fit, write .env, secrets/, gateway/ and tls/ in this folder, build, download the model once, start
# deploy/volunteer/compose.yml and run the isolation probes. Two modes:
#   own gateway (default)   node + volunteer gateway on this machine; the API is on https://127.0.0.1:8080
#   remote gateway          --gateway-url ...: the node works for a gateway on another machine
#   gateway only            --role gateway: a gateway that other machines' nodes join (port 8090 on all
#                           addresses, approval of new nodes on), no node, Ollama or environments here
# Guide: docs/features/volunteer-all-in-one.md. Every option: docs/commands/volunteer-setup.md.
#
# Synopsis:
#   deploy/volunteer/setup.sh [--linux base|dev-core-debian12|dev-core-ubi9|dev-core-ubuntu2604|
#       dev-data-debian12|dev-systems-debian12|dev-web-debian12|desktop-commander-debian12|dev-all-debian12|off]
#       [--web off|docs|open] [--gpu auto|nvidia|amd|none] [--ollama auto|host|bundled] [--models LIST] [--dev-tools]
#       [--docker-tests] [--spaces N [--spaces-vm] [--spaces-packages]] [--serve-spaces] [--universal] [--windows [--windows-version 11|11e|11l|2025] [--windows-ram GB] [--windows-cpus N]
#       [--windows-disk GB] [--windows-prepare-minutes N] [--windows-git] [--windows-python] [--windows-node]
#       [--windows-pwsh]] [--windows-jobs vm|codex-elevated] [--node-role both|models|tools]
#       [--gateway-sandbox off|tools-node|local] [--tool-host any|gateway|tools-node] [--serve-public-network]
#       [--open-enrollment --advertise-to LIST]
#   deploy/volunteer/setup.sh --join auto --directories LIST [--want-sandbox] [options]
#   deploy/volunteer/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id GW \
#       --pubkey <64 hex> --token-file ./enroll_token [options]
#
# Inputs (trust boundaries): command-line options and the token file (operator input, allow-list
# validated with the same patterns as deploy/node-native-entrypoint.sh; CWE-20, OWASP ASVS V5.1); host
# facts read from nvidia-smi, /dev/kfd, getent and the routing table (local, trusted).
# Outputs: .env (no secret), secrets/ (owner-only folder), gateway/ (public files), tls/ (own gateway:
# a local CA and a server certificate; the CA key never leaves tls/ca), then the running Compose project.
#
# Security:
#   - Secrets are made here from the OS CSPRNG (/dev/urandom), written only into secrets/ (0700), never
#     printed and never put on a command line (CWE-214, CWE-522, CWE-532). A remote gateway's token comes
#     from a file or stdin, never from an option.
#   - The own gateway runs TLS on both ports with a certificate from a fresh local CA; the node checks it
#     against that CA (CWE-295, CWE-319, NIST SC-8). The CA key stays in tls/ca and is never mounted.
#   - Remote gateways must be https:// (CWE-319). In remote mode the node stays on internal networks; its only
#     way out is the gateway relay, which tunnels to the gateway's host:port and nothing else. A gateway on a
#     private address (the LAN, this host) needs --gateway-on-lan, which opens private ranges for that one
#     target; loopback, link-local and cloud metadata stay closed (NIST SC-7, CWE-918).
#   - Ports are published on 127.0.0.1 only unless --serve-nodes (node port) is given (CIS Docker 5.13).
#   - Every optional part is off unless chosen or detected (NIST CM-7). The probes must pass after start;
#     a failed probe stops the stack and the script exits 5 (NIST SC-7, fail closed).
#   - Runs as the invoking user; needs only permission to use Docker, never sudo (NIST AC-6).
#   - --docker-tests (opt-in) adds the compose broker, the one container that holds this machine's Docker socket
#     (an accepted risk, docs/SECURITY-LOG.md 2026-11-12): it has no network, no capabilities and a read-only
#     root, and runs only tests signed by this node's gateway. Setup refuses an engine that is not Linux or older
#     than 26 (CVE-2024-29018) and reads the socket's group with the broker itself, in a container with no
#     network and the socket mounted read-only (docs/features/compose-broker.md).
#   - --windows (opt-in, the "with Windows" release) adds a Windows 11 VM (dockur/windows, QEMU with KVM). Setup first
#     checks, in a throw-away container of the VM image with no network and no capabilities, that the engine gives
#     containers a writable /dev/kvm and a CPU with VT-x or AMD-V, and stops with a clear message when not. The VM's
#     admin password comes from the CSPRNG into secrets/windows_password. The one-time download goes through a proxy
#     that allows Microsoft's hosts only; the running VM sits on an internal network with no way out
#     (docs/features/volunteer-windows-vm.md, docs/SECURITY-LOG.md 2026-11-12 "Windows VM container").
#   - Files are written to a temporary name and renamed (CWE-367); existing files are kept unless --force.
# Exit codes: 0 done; 1 usage; 2 bad value or host check failed (also: no KVM for --windows); 3 tool missing;
#   4 a Docker step failed (also: the Windows VM's preparation did not finish); 5 an isolation probe failed;
#   6 --join auto found no gateway that qualifies, or the pick gave values in an unexpected form.
# Dependencies: bash 4+, Docker with Compose 2.24 or newer, or Podman 5+ with Docker Compose 2.24+ as its compose
# provider (--engine, P2P_CONTAINER_ENGINE; docs/features/container-engines.md); curl (optional, to find a host Ollama); ss (optional,
# to warn about a host Ollama on all addresses). Works in Git
# Bash on Windows (paths are converted for Docker with cygpath).
set -euo pipefail
# SECURITY: byte-wise character classes so the allow-lists mean the same in every locale.
export LC_ALL=C
umask 077

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly here

# Same patterns as deploy/node-native-entrypoint.sh and deploy/peer-node/setup.sh (keep them in step).
readonly name_re='^[A-Za-z0-9._-]{1,64}$'
readonly https_re='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/?$'
# A relay URL may name a volunteer relay's self-signed certificate by its SHA-256 pin (2026-12-07,
# docs/features/volunteer-relay.md): https://host[:port]/pin/<64 hex>. Nothing else may follow the host.
readonly relay_url_re='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/|/pin/[0-9a-f]{64})?$'
readonly relay_list_re='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/|/pin/[0-9a-f]{64})?(,https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/|/pin/[0-9a-f]{64})?){0,3}$'
readonly hex64_re='^[0-9a-f]{64}$'
readonly email_re='^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}$'
readonly pin_list_re='^[0-9a-f]{64}(,[0-9a-f]{64}){0,3}$'
readonly models_re='^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}(,[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}){0,7}$'
readonly gpus_re='^((nvidia|amd|intel|apple|other):[A-Za-z0-9 ._()+-]{1,64}:[0-9]{1,4}(\.[0-9]{1,2})?|none)$'
# SECURITY: the token's 16-512 length is checked with ${#...} (token_ok), not with a {16,512} bound: POSIX only
# guarantees RE_DUP_MAX 255, and Git Bash's (and musl's) regex engine refuses larger bounds as an invalid pattern,
# which stopped setup on Windows (PC run rd20). Keep every repeat bound in this file at 255 or below.
readonly token_re='^[!-~]+$'
readonly host_re='^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'
# A relay name (ADR-026): <40 hex gateway id>.reach.p2p-ai.invalid; ".invalid" never resolves (RFC 6761).
readonly reach_name_re='^[0-9a-f]{40}\.reach\.p2p-ai\.invalid$'
readonly reach_volume_re='^p2p-reach-key-[0-9a-f]{8}$'
# The volunteer relay's certificate volume (setup.sh --offer-relay): kept across --force so its pinned URL holds.
readonly relay_volume_re='^p2p-relay-state-[0-9a-f]{8}$'
readonly gwtools_volume_re='^p2p-gateway-tools-[0-9a-f]{8}$'
# ADR-037 P4: 1 to 8 discovery directory URLs (--directories); each is also checked to be public below.
readonly directories_re='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/?(,https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/?){0,7}$'
readonly https_list_re='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/?(,https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/?){0,3}$'
# STUN servers (ADR-032 phase 1): 1-4 host:port entries, comma separated; a host is a DNS name or IPv4 address.
# Account services the own gateway trusts (--accounts-homes, ADR-030 A3): 1-8 entries of
# https://host[:port][/path]|<Ed25519 public key, 43 base64url characters>, comma separated (the gateway checks the
# key length and the rest again; CWE-20, CWE-345).
readonly accounts_homes_re='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._-]{1,64}){0,4}/?[|][A-Za-z0-9_-]{43}(,https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._-]{1,64}){0,4}/?[|][A-Za-z0-9_-]{43}){0,7}$'
# Split model (--split-at, --split-gpus): the first tail layer or auto, and the head and tail GPU indexes.
readonly split_at_re='^(auto|[1-9][0-9]{0,3})$'
readonly gpu_pair_re='^[0-9]{1,2},[0-9]{1,2}$'
# ADR-039 M4: --slots, 1-8 comma separated POOL=N entries (each pool and N re-checked in section 1b).
readonly slots_re='^[a-z-]{4,16}=[0-9]{1,3}(,[a-z-]{4,16}=[0-9]{1,3}){0,7}$'
# The master's root public keys (--master-root-keys): one or two canonical base64 Ed25519 keys (ADR-039 follow-up).
readonly root_keys_re='^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=(,[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=)?$'
# NR-18 "Sign this gateway in" (--operator-issuer, --operator-audience): the account service's https issuer (the gateway
# sends the operator's refresh token nowhere else; CWE-918, CWE-319) and the directories' token audience.
readonly issuer_re='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(/[A-Za-z0-9._-]{1,64}){0,4}/?$'
readonly audience_re='^[a-z0-9][a-z0-9._:-]{2,127}$'
# The public STUN servers used when the person names none (--stun public, the default since ADR-037 / 2026-11-30):
# the same four TandemForge asks (tandemforge/rooms/stun.py). Their operators see this computer's public address.
readonly public_stun="stun.l.google.com:19302,stun.cloudflare.com:3478,stun1.l.google.com:19302,stun.nextcloud.com:3478"
readonly stun_list_re='^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?:[0-9]{1,5}(,[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?:[0-9]{1,5}){0,3}$'

gateway_url="" gateway_id="volunteer-gw" pubkey="" pubkey_file="" token_file="" token_stdin=0 ca_file="" pin=""
nexus=0
# ADR-038 E1b: the nexus-engine commit compose.nexus.yml builds (full 40-hex id, never a branch: SLSA, CWE-494).
# Raise it only after the new commit passed the PC run of docs/features/nexus-model-engine.md section 8.
nexus_ref="6f1bf532c5a1c5eb75319c2f0e27a8431a68361b"
node_name="volunteer-node" models="llama3.2:1b" gpu="auto" ollama_mode="auto" linux="base" web="off" dev_tools=0
serve_nodes=0 public_host="" website=0 tracing=0 website_email="" gpus="" mock=0 start=1 build=1 images_mode=auto probe=1 force=0 gateway_on_lan=0 browser=0
docker_tests=0 spaces=0 spaces_vm=0 spaces_packages=0 serve_spaces=0 universal=0 offline_lab=0 lab_engines="native" role="" linux_set=0 hardware="auto" apply_ollama=0 models_set=0 relay="" offer_relay="" gateway_relays="" rendezvous="" gateway_rendezvous="" stun_servers="" stun_mode="" master="off" accounts_homes=""
win_git=0 win_python=0 win_node=0 win_pwsh=0
split_model=0 split_file="" split_at="auto" split_gpus="0,1" split_backend="vulkan"
node_role="both" gateway_sandbox="off" tool_host="any" serve_public=0
# ADR-037 P4: how a node finds its gateway (file = the operator's join details, auto = discovery once at setup), the
# discovery directories, whether only gateways that run tools qualify, and the gateway switch for strangers' nodes.
join="file" directories="" advertise_to="" dir_flag="--directories" want_sandbox=0 open_enrollment=0 pin_only=0 open_join=0
# ADR-039 M1c: extra upstreams for this node (--also-join, repeatable: a join file or auto), how the node shares its
# slots between them (--upstream-mode) and the owner's opt-in for Dev-Orchestrators (--help-dev-orchestrators).
also_joins=() upstream_mode="main-first" help_dev="off" master_root_keys="" operator_issuer="" operator_audience=""
# ADR-039 M4: --role dev-orchestrator (orch=1, then handled as role gateway plus the Dev-Orchestrator settings) and its
# lower-only slot caps (--slots).
orch=0 orch_flag=0 slots=""
windows_jobs="vm" windows=0 windows_auto=0 windows_version="11" windows_ram=8 windows_cpus=4 windows_disk=64 windows_minutes=240
# Container engine (docs/features/container-engines.md): auto | docker | podman; --engine wins over the variable.
engine_choice="${P2P_CONTAINER_ENGINE:-auto}" ctr_cmd=""

die() { local code="$1"; shift; echo "setup: $*" >&2; exit "$code"; }
match() { [[ "$1" =~ $2 ]]; }
# token_ok TOKEN: true when TOKEN is 16-512 printable ASCII characters without spaces (CWE-20).
token_ok() { [ "${#1}" -ge 16 ] && [ "${#1}" -le 512 ] && match "$1" "$token_re"; }

usage() {
    cat <<'EOF'
Usage: deploy/volunteer/setup.sh [options]

Sets up and starts the all-in-one volunteer stack in deploy/volunteer (EXPERIMENTAL).
Default: node + its own volunteer gateway on this machine, one Linux environment, Ollama chosen for this host.

What runs:
  --linux KIND         Linux environment: base (default), dev-core-debian12, dev-core-ubi9, dev-core-ubuntu2604,
                       dev-data-debian12, dev-systems-debian12, dev-web-debian12, desktop-commander-debian12,
                       dev-all-debian12 (everything in one image, about 5 GB), off
  --web MODE           web tools: off (default), docs (documentation sites only), open (any public site)
  --browser            with --web: a headless browser in the web runner for web_browse (Playwright MCP,
                       Chromium; about 1 GB of memory)
  --docker-tests       compose tests: a broker starts tested compose stacks on this machine's Docker with no
                       network and removes them afterwards (it holds the Docker socket; Linux engine, Docker 26+;
                       with --dev-tools the own gateway offers compose_up_test to admin keys)
  --spaces N           lend this machine for workspaces (0-32, default 0): up to N people at a time get a closed
                       container or Compose project here, with files, commands and a web preview, no internet and
                       no access to this machine (turns on --docker-tests, the broker that starts them; role both
                       also turns on --serve-spaces; docs/features/peer-spaces.md)
  --spaces-vm          with --spaces: also small virtual machines for kernel work (builds a 1.5 GB image; x86-64)
  --spaces-packages    with --spaces: a workspace whose owner asks for it may install packages (PyPI, npm, Go,
                       crates.io, Debian, Ubuntu, Alpine) through a proxy with a fixed list
  --serve-spaces       own gateway: people with a key may open workspaces on nodes that lend them (roles both and
                       gateway; web previews at http://<workspace>.localhost:8095, this computer only)
  --universal          the universal sandbox (ADR-035): a second node with a runner in the universal image
                       (every Debian 12 toolkit plus language servers, gitleaks, osv-scanner; about 6 GB) that
                       holds projects' universal copies; no network, like the Linux environment
  --offline-lab        the offline security lab (ADR-063, EXPERIMENTAL): a second node and a no-network lab runner
                       that scan a copy of your OWN code (POST /v1/labs). Own gateway only; turns GATEWAY_EXEC on.
                       No egress of any kind: there is no field to aim it at an external host (docs/features/
                       offline-security-lab.md)
  --windows-auto       like --windows, but when this engine cannot run the VM (no KVM, too little memory, not a
                       Linux engine) setup goes on without it and prints how to turn virtualization on
                       (docs/features/volunteer-windows-vm.md, Turn on virtualization). The app's default.
  --windows            the "with Windows" release: an optional Windows 11 VM (needs KVM: Linux with KVM, or
                       Windows 11 with nested virtualization for Docker Desktop). Setup checks KVM first and
                       stops when it is missing. The first run downloads Windows from Microsoft and installs
                       it (30-90 minutes, about 64 GB of disk); after that the VM runs with no network way out
  --windows-version V  11 (Windows 11 Pro, default; your licence), 11e or 11l (Enterprise or LTSC evaluation,
                       90 days), 2025 (Windows Server 2025 evaluation)
  --windows-ram GB     VM memory, 4-256 (default 8)
  --windows-cpus N     VM cores, 1-64 (default 4)
  --windows-disk GB    VM disk, 64-2048 (default 64; grows as Windows writes)
  --windows-prepare-minutes N   time limit of the one-time download and install, 30-1440 (default 240)
  --windows-git, --windows-python, --windows-node, --windows-pwsh
                       toolkits installed in the VM at its first install: Git for Windows, Python 3.14,
                       Node.js 26 LTS, PowerShell 7. Setup downloads them while it builds the VM image, each
                       checked against its pinned SHA-256 (windows/toolkits.lock); the VM installs them once
  --windows-jobs WHERE where this computer runs Windows jobs (ADR-037 P2): vm (default: the Windows VM above, when
                       it is on) or codex-elevated (this Windows computer itself, through OpenAI Codex's sandbox:
                       a second node, <name>-winhost, and the runner p2psandbox.exe started by the desktop app;
                       Windows with Docker Desktop only, not with --windows; docs/features/codex-windows-sandbox.md)
  --node-role ROLE     which work this computer's node takes (ADR-037 P3, EXPERIMENTAL): both (default), models
                       (inference only; no Linux environment, web, compose or Windows jobs) or tools (the work
                       environments and project copies only; no Ollama is used or started)
  --serve-public-network  let this node run requests that reached its gateway from the public network (ADR-037
                       P4, opt in; off by default). Without it the node refuses them (origin_denied) whatever the
                       gateway says. Its sandbox, mode and limits still apply
  --nexus              run the NEXUS Engine proxy in front of this node's Ollama (ADR-038 E1b, EXPERIMENTAL): the
                       node sends chats, embeddings and eval jobs through it while it answers, and to Ollama
                       otherwise (docs/features/nexus-model-engine.md). Built once from a pinned nexus-engine commit
                       (a large build: Rust and Node.js); about 512 MB of memory. Node role both or models
  --gpu KIND           auto (default), nvidia, amd (Linux only), none (CPU)
  --ollama MODE        auto (default): the Ollama already on this host when it answers where containers can
                       reach it (127.0.0.1 on Docker Desktop, the Docker bridge address on Linux), else the
                       bundled one; host: always the host's Ollama; bundled: always the bundled container
  --host-ollama        the same as --ollama host (kept for one release)
  --hardware PROFILE   auto (default), cpu, gpu-small, gpu-large, unified-64, unified-128 (experimental):
                       the coding model, context per task, tasks at once, flash attention, KV cache type and
                       an embedding model; auto picks from the GPU memory the chosen Ollama can use
  --apply-ollama-settings  also set those on your own (host) Ollama and restart it when idle (Windows,
                       macOS); your old values are saved and put back on a later run without this option
  --models LIST        comma list of models to serve (default: the hardware profile's model)
  --gpus CLAIM         GPU claim for the gateway, vendor:model:vram_gb or none (setup fills it for NVIDIA)
  --name NAME          node name (default volunteer-node)
What this computer does:
  --role ROLE          both (default without --gateway-url): a node and its own gateway; node (default with
                       --gateway-url): a node for a gateway on another machine; gateway: a gateway only, that
                       other machines' nodes join (implies --serve-nodes; no node, Ollama or environments here);
                       dev-orchestrator: your own private hub for your IDE and agents (ADR-039, EXPERIMENTAL): a
                       gateway only, locked to you, that holds helpers' nodes in capped slots and measures each
                       one's model class before it gets work (docs/features/dev-orchestrator.md)
Dev-Orchestrator (role dev-orchestrator, EXPERIMENTAL):
  --dev-orchestrator   with --role gateway: the same as --role dev-orchestrator (the desktop app's switch)
  --slots LIST         lower the slot caps, comma separated POOL=N: big-nexus (10), big-ollama (5), medium-nexus
                       (20), medium-ollama (10), small-nexus (40), small-ollama (20), tools (12), tools-per-os (3);
                       the defaults in brackets are also the most allowed (e.g. --slots big-ollama=2,tools=4)
Own gateway (roles both and gateway):
  --gateway-id ID      the gateway's id (default volunteer-gw)
  --dev-tools          turn on workspace sync, workspace tools, agent runs, code runs for admin keys
                       (and web_fetch for admin keys with --web)
  --gateway-sandbox WHAT  off (default), tools-node or local (ADR-037 P3, EXPERIMENTAL): the gateway runs a
                       sandbox itself (a Linux runner and project copies, no models), so nodes with only models can
                       use toolkits. tools-node: a second node container next to it; local: a tools node built into
                       the gateway's own process. Routed at trust private, no approval needed
  --tool-host WHERE    where the own gateway runs tools (copies, runs, web, compose): any (default: every node
                       with a sandbox), gateway (only its own tools node; needs --gateway-sandbox) or
                       tools-node (only nodes set to --node-role tools, and its own). Never below a call's trust level
  --public-host NAME   add a DNS name to the gateway certificate (for clients on other machines)
  --serve-nodes        publish the node port 8090 on all addresses and require approval of new nodes
  --website            also run the P2P-AI website (accounts, chat, results) at http://localhost:3000, this
                       computer only; about 1 GB of memory. Needs --website-admin-email
  --website-admin-email EMAIL  the website's first admin account; its password is made into
                       secrets/website_admin_password
  --tracing            record where each request's time goes (gateway, node attempts, model stages) in a local
                       trace viewer at http://localhost:16686, this computer only; about 512 MB of memory.
                       Never records prompts, answers, keys or tokens (docs/features/request-tracing.md)
  --split-model        split one big model across this computer's GPUs (EXPERIMENTAL; docs/features/split-sessions.md):
                       the gateway serves it as a split session, and the split helper (p2psplit run, started by the
                       desktop app) runs the two stages natively. Needs --split-model-file and the helper programs in
                       split-bin/ (or the folder in P2P_SPLIT_BIN): p2psplit, p2pshard, p2p_stage_head, p2p_stage_worker
  --split-model-file FILE  the GGUF file to split (it stays where it is; setup hashes it once)
  --split-at N         first layer of the second GPU (1-9999), or auto (default: about 70% on the first GPU)
  --split-gpus H,T     GPU indexes of the first and second stage (default 0,1; vulkaninfo lists them)
  --split-backend B    vulkan (default), cuda, rocm, hip, metal or cpu
  --accounts-homes LIST  let people sign in to this gateway with a universal P2P-AI account (ADR-030): 1-8
                       account services as https://host|KEY, comma separated, where KEY is the x value of the
                       service's /v1/keys. Pin only services you trust: each can sign anyone in here. Needs a
                       --gateway-id of your own (not volunteer-gw). Makes secrets/accounts_key, kept by --force
  --relay URL          no port forwarding: nodes reach this gateway through this relay (https URL; EXPERIMENTAL,
                       ADR-026). Needs --serve-nodes (role gateway has it). The gateway is then named
                       <id>.reach.p2p-ai.invalid, and --public-host becomes optional
  --offer-relay PORT   volunteer relay (EXPERIMENTAL, docs/features/volunteer-relay.md): carry the relay traffic of
                       gateways behind NAT on this public TCP+UDP PORT (1024-65535; forward it on your router when
                       this computer is behind NAT). Needs --public-host (this computer's public name or IP). Setup
                       prints the pinned relay URL https://HOST:PORT/pin/<sha256> to give to those gateways
  --rendezvous LIST    1-4 https rendezvous URLs, comma separated, that carry the hole-punch signaling (EXPERIMENTAL,
                       ADR-026 phase 3b). With --relay a fallback when the relay cannot; alone (rendezvous-only)
                       nodes reach this gateway by hole punching only, with no relay fallback: needs --serve-nodes
                       and STUN (not --stun off), and fails when either side is behind a symmetric NAT
  --open-enrollment    "Let nodes from the public network join" (ADR-037 P4, EXPERIMENTAL; roles both and gateway,
                       needs --serve-nodes and a public --public-host): nodes attach without the token, always at
                       trust public, at most 20 at a time and still behind your approval; the gateway publishes a
                       signed advert (with its certificate's fingerprint) to the --advertise-to directories
  --advertise-to LIST  with --open-enrollment: 1-8 public https discovery directory URLs, comma separated
  --operator-issuer URL  with --open-enrollment (NR-18, EXPERIMENTAL): name you, the signed-in operator, on every
                       advert. URL is your account service's https issuer; sign the gateway in afterwards from the
                       desktop app's Account page ("Sign this gateway in"), which needs a passkey or authenticator code
  --operator-audience AUD  with --operator-issuer: the directories' token audience (for example p2p-ai-directory)
Remote gateway found for you (role node, ADR-037 P4, EXPERIMENTAL):
  --join auto          find the best open gateway once, now, in the --directories (signed adverts, latency this
                       computer measures), then lock this node's relay to it, as with --gateway-url. No token is
                       used or sent; the node is public trust there and checks the gateway's certificate against
                       the fingerprint in its signed advert. Run setup again ("Find again") to pick anew
  --join file          (default) the gateway's details come from the options below
  --directories LIST   with --join auto: 1-8 public https discovery directory URLs, comma separated
  --want-sandbox       with --join auto: only gateways that run tools themselves (their advert says so)
More gateways for the same node (role node, ADR-039, EXPERIMENTAL):
  --also-join FILE|auto|auto-orch  serve one more gateway too: FILE is its join file (p2p-join/1, from its
                       operator), auto finds one more open gateway in the --directories, auto-orch finds a
                       Dev-Orchestrator with a free place for this node that a signed-in person runs (needs
                       --help-dev-orchestrators auto). Repeat for up to 7. Each one gets its own
                       connection, certificate pin, node key and work folder; all share this node's job limit
  --upstream-mode MODE main-first (default): the first gateway always comes first, the others get work only while
                       it is quiet; parallel: all share the slots evenly
  --help-dev-orchestrators off|ask|auto  help Dev-Orchestrators as extra upstreams (default off): ask = only those
                       whose join file you give, auto = also ones found with --also-join auto-orch
  --master-root-keys K[,K]  the P2P-AI master's root public keys (base64, one or two): --also-join auto-orch then
                       trusts only the master-signed verified-hub list, and the desktop checks the
                       P2P-AI-Stuns list with them (written as P2P_MASTER_ROOT_KEYS)
Remote gateway (role node, instead of the own gateway):
  --gateway-url URL    the gateway's https node address, e.g. https://gw.example.org:8090
  --gateway-id ID      the gateway's id, from its operator
  --pubkey HEX | --pubkey-file FILE   the gateway's public node key (64 hex)
  --token-file FILE | --token-stdin   the enrollment token (never on the command line)
  --ca-file FILE       CA certificate for a gateway with a private CA
  --pin HEX[,HEX...]   SHA-256 pin of the gateway's leaf certificate; up to four separated by
                       commas (the current certificate plus backups for a rotation)
  --gateway-on-lan     the gateway has a private address (your LAN, a VPN, this host): let the gateway
                       relay connect to that one address (default: public addresses only)
  --gateway-relays LIST  the relays of a gateway behind NAT, 1-4 https URLs separated by commas; needed when
                       --gateway-url is https://<id>.reach.p2p-ai.invalid:PORT (EXPERIMENTAL, ADR-026)
  --gateway-rendezvous LIST  the gateway's rendezvous services, 1-4 https URLs (phase 3b): beside --gateway-relays a
                       fallback; alone, for a rendezvous-only gateway, this node punches to it (needs STUN, not
                       --stun off)
Connectivity (any role):
  --master on|off      share this computer with the P2P-AI master gateway (default off: opt in, ADR-037). on: this
                       gateway registers with the master, is auto-discoverable through it, and its nodes may run
                       master work (serve_master). off: nothing is sent to the master; STUN still works through
                       the public STUN servers (--stun public).
  --stun public|custom|off  which STUN servers the connectivity agent and the NAT check ask for this computer's
                       public address, beside the relays (default public, ADR-037). public: Google, Cloudflare and
                       Nextcloud (the TandemForge set; their operators see that address). custom: the --stun-servers
                       list (implied by --stun-servers). off: no STUN server, relays only.
  --stun-servers LIST  1-4 STUN servers host:port, comma separated (sets --stun custom). Public set:
                       stun.l.google.com:19302,stun.cloudflare.com:3478,stun1.l.google.com:19302,stun.nextcloud.com:3478
Other:
  --engine E           container engine: auto (default: Docker if it runs, else Podman), docker or podman;
                       also P2P_CONTAINER_ENGINE (docs/features/container-engines.md)
  --no-start           write the files only
  --no-build           use images that already exist (a release archive)
  --images MODE        auto (default): pull each image named in images.lock (pinned by digest), build it from
                       the sources next to this folder when the pull fails or no image is listed; pull: pull
                       only, stop when one cannot be pulled; build: always build from the sources
  --no-probe           skip the isolation probes after start (not recommended)
  --force              overwrite existing .env, secrets/, gateway/ and tls/
  --mock-ollama        TEST-ONLY: a mock Ollama instead of a model (cloud checks, comparison runs)
  -h, --help           this text
Exit codes: 0 done, 1 usage, 2 bad value or host check, 3 tool missing, 4 Docker step failed, 5 probe failed,
6 --join auto found no gateway.
EOF
}

# Every option below is also listed in options.json (the desktop app's controls and hints). When you add or change
# one, update options.json and run: python3 -I scripts/volunteer_options.py check && python3 -I scripts/volunteer_options.py render
while [ $# -gt 0 ]; do
    need() { [ $# -ge 2 ] || die 1 "$1 needs a value"; }
    case "$1" in
        --linux) need "$@"; linux="$2"; linux_set=1; shift 2 ;;
        --web) need "$@"; web="$2"; shift 2 ;;
        --browser) browser=1; shift ;;
        --docker-tests) docker_tests=1; shift ;;
        --spaces) need "$@"; spaces="$2"; shift 2 ;;
        --spaces-vm) spaces_vm=1; shift ;;
        --spaces-packages) spaces_packages=1; shift ;;
        --serve-spaces) serve_spaces=1; shift ;;
        --universal) universal=1; shift ;;
        --offline-lab) offline_lab=1; shift ;;
        --windows) windows=1; shift ;;
        # The app's default (2026-11-23): the VM when KVM works, else setup goes on without it and says how to fix it.
        --windows-auto) windows=1; windows_auto=1; shift ;;
        --windows-version) need "$@"; windows_version="$2"; shift 2 ;;
        --windows-ram) need "$@"; windows_ram="$2"; shift 2 ;;
        --windows-cpus) need "$@"; windows_cpus="$2"; shift 2 ;;
        --windows-disk) need "$@"; windows_disk="$2"; shift 2 ;;
        --windows-prepare-minutes) need "$@"; windows_minutes="$2"; shift 2 ;;
        --windows-git) win_git=1; shift ;;
        --windows-python) win_python=1; shift ;;
        --windows-node) win_node=1; shift ;;
        --windows-pwsh) win_pwsh=1; shift ;;
        --windows-jobs) need "$@"; windows_jobs="$2"; shift 2 ;;
        --node-role) need "$@"; node_role="$2"; shift 2 ;;
        --serve-public-network) serve_public=1; shift ;;
        --join) need "$@"; join="$2"; shift 2 ;;
        --directories) need "$@"; directories="$2"; shift 2 ;;
        --also-join) need "$@"; also_joins+=("$2"); shift 2 ;;
        --upstream-mode) need "$@"; upstream_mode="$2"; shift 2 ;;
        --help-dev-orchestrators) need "$@"; help_dev="$2"; shift 2 ;;
        --master-root-keys) need "$@"; master_root_keys="$2"; shift 2 ;;
        --slots) need "$@"; slots="$2"; shift 2 ;;
        --dev-orchestrator) orch_flag=1; shift ;;
        --advertise-to) need "$@"; advertise_to="$2"; shift 2 ;;
        --operator-issuer) need "$@"; operator_issuer="$2"; shift 2 ;;
        --operator-audience) need "$@"; operator_audience="$2"; shift 2 ;;
        --want-sandbox) want_sandbox=1; shift ;;
        --open-enrollment) open_enrollment=1; shift ;;
        --gateway-sandbox) need "$@"; gateway_sandbox="$2"; shift 2 ;;
        --tool-host) need "$@"; tool_host="$2"; shift 2 ;;
        --gpu) need "$@"; gpu="$2"; shift 2 ;;
        --role) need "$@"; role="$2"; shift 2 ;;
        --ollama) need "$@"; ollama_mode="$2"; shift 2 ;;
        --host-ollama) ollama_mode="host"; shift ;;  # alias of --ollama host, kept for one release
        --models) need "$@"; models="$2"; models_set=1; shift 2 ;;
        --hardware) need "$@"; hardware="$2"; shift 2 ;;
        --apply-ollama-settings) apply_ollama=1; shift ;;
        --gpus) need "$@"; gpus="$2"; shift 2 ;;
        --name) need "$@"; node_name="$2"; shift 2 ;;
        --gateway-id) need "$@"; gateway_id="$2"; shift 2 ;;
        --dev-tools) dev_tools=1; shift ;;
        --public-host) need "$@"; public_host="$2"; shift 2 ;;
        --website) website=1; shift ;;
        --tracing) tracing=1; shift ;;
        --nexus) nexus=1; shift ;;
        --split-model) split_model=1; shift ;;
        --split-model-file) need "$@"; split_file="$2"; shift 2 ;;
        --split-at) need "$@"; split_at="$2"; shift 2 ;;
        --split-gpus) need "$@"; split_gpus="$2"; shift 2 ;;
        --split-backend) need "$@"; split_backend="$2"; shift 2 ;;
        --website-admin-email) need "$@"; website_email="$2"; shift 2 ;;
        --serve-nodes) serve_nodes=1; shift ;;
        --relay) need "$@"; relay="$2"; shift 2 ;;
        --offer-relay) need "$@"; offer_relay="$2"; shift 2 ;;
        --gateway-relays) need "$@"; gateway_relays="$2"; shift 2 ;;
        --rendezvous) need "$@"; rendezvous="$2"; shift 2 ;;
        --accounts-homes) need "$@"; accounts_homes="$2"; shift 2 ;;
        --gateway-rendezvous) need "$@"; gateway_rendezvous="$2"; shift 2 ;;
        --stun-servers) need "$@"; stun_servers="$2"; shift 2 ;;
        --master) need "$@"; master="$2"; shift 2 ;;
        --stun) need "$@"; stun_mode="$2"; shift 2 ;;
        --gateway-url) need "$@"; gateway_url="$2"; shift 2 ;;
        --pubkey) need "$@"; pubkey="$2"; shift 2 ;;
        --pubkey-file) need "$@"; pubkey_file="$2"; shift 2 ;;
        --token-file) need "$@"; token_file="$2"; shift 2 ;;
        --token-stdin) token_stdin=1; shift ;;
        --token|--enroll-token) die 1 "$1 is not accepted: the token would show in ps and shell history (use --token-file or --token-stdin)" ;;
        --ca-file) need "$@"; ca_file="$2"; shift 2 ;;
        --pin) need "$@"; pin="$2"; shift 2 ;;
        --gateway-on-lan) gateway_on_lan=1; shift ;;
        --no-start) start=0; shift ;;
        --no-build) build=0; shift ;;
        --images) [ $# -ge 2 ] || die 1 "--images needs auto, pull or build"; images_mode="$2"; shift 2 ;;
        --no-probe) probe=0; shift ;;
        --force) force=1; shift ;;
        --mock-ollama) mock=1; shift ;;
        --engine) need "$@"; engine_choice="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die 1 "unknown option (see --help)" ;;  # SECURITY: never echo the input (CWE-117)
    esac
done

# ---- Images: pull, else build (2026-11-23, bundled setup; docs/features/bundled-setup.md) --------------------------
# images.lock names, per local image tag, a published image pinned by its SHA-256 digest. The lock ships inside the
# signed desktop app (or a release archive), so the digest is the trust anchor: a registry can only serve exactly that
# content (SLSA, NIST SI-7, CWE-494). An image the lock does not list, or one that cannot be pulled, is built from the
# sources next to this folder (unless --images pull). Lines: "<local tag> <registry/repo@sha256:<64 hex>>", # comments.
case "$images_mode" in auto | pull | build) ;; *) die 1 "--images must be auto, pull or build" ;; esac
images_lock="$here/images.lock"
if [ -f "$images_lock" ]; then
    while read -r lock_tag lock_ref lock_rest; do
        case "$lock_tag" in '' | '#'*) continue ;; esac
        # SECURITY: both fields allow-listed before either reaches a command (CWE-20, CWE-88); digest form only, never a
        # floating tag (CWE-494).
        match "$lock_tag" '^p2p-ai/[a-z0-9][a-z0-9-]{0,40}:[a-z0-9][a-z0-9._-]{0,40}$' \
            && match "$lock_ref" '^[a-z0-9][a-z0-9.-]{0,100}(:[0-9]{1,5})?/[a-z0-9][a-z0-9._/-]{0,200}@sha256:[0-9a-f]{64}$' \
            && [ -z "$lock_rest" ] || die 2 "images.lock has a line that is not '<p2p-ai/name:tag> <registry/repo@sha256:digest>'"
    done < "$images_lock"
fi
# need_build TAG: 0 when TAG must be built here, 1 when it already came from a pull (or --no-build).
need_build() {
    [ "$build" = 1 ] || return 1
    [ "$images_mode" = build ] && return 0
    local ref=""
    [ -f "$images_lock" ] && ref="$(awk -v t="$1" '$1 == t { print $2; exit }' "$images_lock")"
    if [ -n "$ref" ]; then
        if ${ctr_cmd} pull -q "$ref" >/dev/null 2>&1 && ${ctr_cmd} tag "$ref" "$1" >/dev/null 2>&1; then
            echo "setup: pulled $1 (pinned by digest)"
            return 1
        fi
        [ "$images_mode" = pull ] && die 4 "--images pull: $1 could not be pulled"
        echo "setup: $1 could not be pulled; building it from the bundled sources"
    else
        [ "$images_mode" = pull ] && die 4 "--images pull: images.lock lists no published image for $1"
    fi
    return 0
}

# ---- 1. Validate every value (CWE-20) ------------------------------------------------------------
case "$join" in file|auto) ;; *) die 2 "--join: file or auto" ;; esac
mode="local"; { [ -n "$gateway_url" ] || [ "$join" = auto ]; } && mode="remote"
# Role (restructure step 2, docs/restructure/docker-consolidation.md): both | node | gateway. The mode follows it:
# node = remote gateway, both and gateway = own gateway on this machine.
if [ -z "$role" ]; then if [ "$mode" = remote ]; then role="node"; else role="both"; fi; fi
# ADR-039 M4: a Dev-Orchestrator is a gateway-only setup with the Dev-Orchestrator mode on (GATEWAY_ROLE). Every
# gateway rule below applies to it; section 1b adds its own lock-down. (--role dev-orchestrator is the same as
# --role gateway --dev-orchestrator, the desktop app's switch.)
if [ "$role" = dev-orchestrator ]; then orch=1 role="gateway"; fi
case "$role" in both|node|gateway) ;; *) die 2 "--role: both, node, gateway or dev-orchestrator" ;; esac
if [ "$orch_flag" = 1 ]; then
    [ "$role" = gateway ] || die 1 "--dev-orchestrator goes with --role gateway (or use --role dev-orchestrator)"
    orch=1
fi
[ -z "$slots" ] || [ "$orch" = 1 ] || die 1 "--slots is for --role dev-orchestrator"
# SECURITY: the engine name is allow-listed before it is ever run as a command (CWE-78, CWE-88).
case "$engine_choice" in auto|docker|podman) ;; *) die 2 "--engine: auto, docker or podman (also the variable P2P_CONTAINER_ENGINE)" ;; esac
[ "$role" = node ] && [ "$mode" != remote ] && die 1 "--role node needs --gateway-url or --join auto (the gateway this node works for)"
[ "$role" != node ] && [ "$mode" = remote ] && die 1 "--gateway-url is for --role node; roles both and gateway run their own gateway"
# The website (Pheonix's choice, 2026-11-17: opt-in, this computer only) sits next to this machine's own gateway.
# SECURITY: the admin e-mail is allow-listed before it reaches .env (CWE-20, CWE-93); deny by default for role node.
if [ "$website" = 1 ]; then
    [ "$mode" = local ] || die 1 "--website is for roles both and gateway (it runs next to this machine's own gateway)"
    [ -n "$website_email" ] || die 1 "--website needs --website-admin-email (the website's first admin account)"
fi
# Request tracing (opt-in, this computer only): the trace viewer sits next to this machine's own gateway.
if [ "$tracing" = 1 ]; then
    [ "$mode" = local ] || die 1 "--tracing is for roles both and gateway (it traces this machine's own gateway)"
fi
# Split model (opt-in, EXPERIMENTAL): this machine's own gateway serves it; the stages run natively here.
# SECURITY: every value is allow-listed before it reaches .env or an argument (CWE-20, CWE-88).
if [ "$split_model" = 1 ]; then
    [ "$mode" = local ] || die 1 "--split-model is for roles both and gateway (it is served by this machine's own gateway)"
    [ -n "$split_file" ] || die 1 "--split-model needs --split-model-file (the GGUF file to split)"
    case "$split_file" in -*) die 2 "--split-model-file: not a file" ;; esac
    [ -f "$split_file" ] || die 2 "--split-model-file: not a file"
    match "$split_at" "$split_at_re" || die 2 "--split-at: auto or a layer number 1-9999"
    match "$split_gpus" "$gpu_pair_re" || die 2 "--split-gpus: two GPU indexes such as 0,1"
    case "$split_backend" in vulkan|cuda|rocm|hip|metal|cpu) ;; *) die 2 "--split-backend: vulkan, cuda, rocm, hip, metal or cpu" ;; esac
elif [ -n "$split_file" ] || [ "$split_at" != auto ] || [ "$split_gpus" != 0,1 ] || [ "$split_backend" != vulkan ]; then
    die 1 "--split-model-file, --split-at, --split-gpus and --split-backend go with --split-model"
fi
# Universal account sign-in (ADR-030 A3, opt-in): only for this machine's own gateway.
if [ -n "$accounts_homes" ]; then
    [ "$mode" = local ] || die 1 "--accounts-homes is for roles both and gateway (it sets this machine's own gateway)"
    # SECURITY: allow-listed before it reaches .env (CWE-20, CWE-93); the gateway checks each key again at start.
    match "$accounts_homes" "$accounts_homes_re" \
        || die 2 "--accounts-homes: 1-8 entries https://host|KEY (KEY: 43 base64url characters), separated by commas"
    # SECURITY: an account token names one gateway by its id. The shipped id is shared by every volunteer, so a token
    # for one of them would be good on all (CWE-287); require an id of the operator's own.
    [ "$gateway_id" != volunteer-gw ] || die 1 "--accounts-homes needs --gateway-id with an id of your own (tokens name the gateway by id)"
fi
if [ -n "$website_email" ]; then
    [ "$website" = 1 ] || die 1 "--website-admin-email goes with --website"
    match "$website_email" "$email_re" \
        || die 2 "--website-admin-email: an e-mail address such as admin@example.org"
fi
if [ "$role" = gateway ]; then
    # SECURITY: a gateway-only machine runs no node, so nothing that only a node uses may be turned on here: deny by
    # default, and say so instead of silently ignoring an option the operator asked for (NIST CM-7).
    [ "$linux_set" = 1 ] && [ "$linux" != off ] && die 1 "--role gateway runs no node: --linux is for roles both and node"
    [ "$web" = off ] && [ "$browser" = 0 ] && [ "$docker_tests" = 0 ] && [ "$windows" = 0 ] && [ "$mock" = 0 ] \
        && [ "$universal" = 0 ] && [ "$offline_lab" = 0 ] && [ "$windows_jobs" = vm ] \
        && [ "$spaces" = 0 ] || die 1 "--role gateway runs no node: --web, --browser, --docker-tests, --spaces, --universal, --offline-lab, --windows, --windows-jobs and --mock-ollama are for roles both and node"
    [ "$ollama_mode" = auto ] || die 1 "--role gateway runs no node: --ollama is for roles both and node"
    [ "$node_role" = both ] || die 1 "--role gateway runs no node: --node-role is for roles both and node"
    [ "$serve_public" = 0 ] || die 1 "--role gateway runs no node: --serve-public-network is for roles both and node"
    [ "$hardware" = auto ] && [ "$apply_ollama" = 0 ] \
        || die 1 "--role gateway runs no node: --hardware and --apply-ollama-settings are for roles both and node"
    # Nodes on other machines check the certificate's names; behind NAT (--relay, or --rendezvous alone for a gateway
    # reached by hole punching only) the relay name is added instead.
    [ -n "$public_host" ] || [ -n "$relay$rendezvous" ] \
        || die 1 "--role gateway needs --public-host (the DNS name or IPv4 address nodes will connect to), --relay or --rendezvous"
    linux="off" serve_nodes=1
fi
case "$linux" in base|dev-core-debian12|dev-core-ubi9|dev-core-ubuntu2604|dev-data-debian12|dev-systems-debian12|dev-web-debian12|desktop-commander-debian12|dev-all-debian12|off) ;; *) die 2 "--linux: base, dev-core-debian12, dev-core-ubi9, dev-core-ubuntu2604, dev-data-debian12, dev-systems-debian12, dev-web-debian12, desktop-commander-debian12, dev-all-debian12 or off" ;; esac
case "$web" in off|docs|open) ;; *) die 2 "--web: off, docs or open" ;; esac
# SECURITY: allow-listed switch (CWE-20); "off" is honoured end to end: the gateway never contacts the master and the
# node refuses origin "master" (ADR-032, NIST CM-7).
case "$master" in on|off) ;; *) die 2 "--master: on or off" ;; esac
# SECURITY: the browser exists only inside the web runner, behind the egress proxy (fail closed).
[ "$browser" = 1 ] && [ "$web" = off ] && die 1 "--browser needs --web docs or --web open"
case "$gpu" in auto|nvidia|amd|none) ;; *) die 2 "--gpu: auto, nvidia, amd or none" ;; esac
case "$ollama_mode" in auto|host|bundled) ;; *) die 2 "--ollama: auto, host or bundled" ;; esac
[ "$mock" = 1 ] && [ "$ollama_mode" != auto ] && die 1 "--mock-ollama cannot be combined with --ollama"
case "$hardware" in auto|cpu|gpu-small|gpu-large|unified-64|unified-128) ;; *) die 2 "--hardware: auto, cpu, gpu-small, gpu-large, unified-64 or unified-128" ;; esac
[ "$apply_ollama" = 1 ] && [ "$ollama_mode" = bundled ] && die 1 "--apply-ollama-settings is for your own (host) Ollama; the bundled one gets the settings by itself"
[ "$apply_ollama" = 1 ] && [ "$mock" = 1 ] && die 1 "--apply-ollama-settings cannot be combined with --mock-ollama"
# in_range VALUE LOW HIGH: VALUE is a decimal number (no sign, no leading zero) from LOW to HIGH (CWE-20).
in_range() { match "$1" '^(0|[1-9][0-9]{0,4})$' && [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]; }
case "$windows_version" in 11|11e|11l|2025) ;; *) die 2 "--windows-version: 11, 11e, 11l or 2025" ;; esac
in_range "$spaces" 0 32 || die 2 "--spaces: 0-32 (workspaces at a time)"
[ "$spaces_vm" = 0 ] || [ "$spaces" != 0 ] || die 1 "--spaces-vm goes with --spaces N"
[ "$spaces_packages" = 0 ] || [ "$spaces" != 0 ] || die 1 "--spaces-packages goes with --spaces N"
if [ "$mode" = local ]; then
    # Your own node and gateway: lending workspaces is only useful when the gateway hands them out.
    [ "$spaces" = 0 ] || serve_spaces=1
else
    [ "$serve_spaces" = 0 ] || die 1 "--serve-spaces needs your own gateway (roles both and gateway); with a remote gateway its operator decides"
fi
in_range "$windows_ram" 4 256 || die 2 "--windows-ram: 4-256 (GB)"
in_range "$windows_cpus" 1 64 || die 2 "--windows-cpus: 1-64"
in_range "$windows_disk" 64 2048 || die 2 "--windows-disk: 64-2048 (GB)"
in_range "$windows_minutes" 30 1440 || die 2 "--windows-prepare-minutes: 30-1440"
# The Windows toolkits: a fixed list of names built from fixed flags, so no free text reaches the image build
# (CWE-20); fetch-toolkits.sh checks the list again and every file's pinned SHA-256 (CWE-494).
win_toolkits=""
[ "$win_git" = 1 ] && win_toolkits="${win_toolkits:+$win_toolkits,}git"
[ "$win_python" = 1 ] && win_toolkits="${win_toolkits:+$win_toolkits,}python"
[ "$win_node" = 1 ] && win_toolkits="${win_toolkits:+$win_toolkits,}node"
[ "$win_pwsh" = 1 ] && win_toolkits="${win_toolkits:+$win_toolkits,}pwsh"
[ -z "$win_toolkits" ] || [ "$windows" = 1 ] || die 1 "--windows-git, --windows-python, --windows-node and --windows-pwsh need --windows"
# Where Windows jobs run (ADR-037 P2, ADR-036). SECURITY: allow-list (CWE-20). Only the two backends a volunteer node
# can serve from containers: AppContainer and codex-restricted have no runner here (p2psandbox.exe refuses them; they
# come with the native Windows mode, P6), and codex-restricted never runs gateway work (ADR-036, NIST AC-6).
case "$windows_jobs" in vm|codex-elevated) ;; *) die 2 "--windows-jobs: vm or codex-elevated" ;; esac
# One place for Windows jobs: the VM and the host runner are two different answers to the same question.
[ "$windows_jobs" = vm ] || [ "$windows" = 0 ] || die 1 "--windows-jobs codex-elevated runs Windows jobs on this computer itself; leave out --windows and --windows-auto (the VM)"
# The node's role and the gateway's sandbox (ADR-037 P3). SECURITY: allow-lists (CWE-20); a choice that would run
# nothing it asked for is refused rather than ignored (NIST CM-7, fail closed).
case "$node_role" in both|models|tools) ;; *) die 2 "--node-role: both, models or tools" ;; esac
case "$gateway_sandbox" in off|tools-node|local) ;; *) die 2 "--gateway-sandbox: off, tools-node or local" ;; esac
case "$tool_host" in any|gateway|tools-node) ;; *) die 2 "--tool-host: any, gateway or tools-node" ;; esac
if [ "$node_role" = models ]; then
    # A models node runs no work environment: the Linux default is turned off, any other one is a contradiction.
    [ "$linux_set" = 1 ] && [ "$linux" != off ] && die 1 "--node-role models runs no tools: leave out --linux (or use --linux off)"
    [ "$web" = off ] && [ "$browser" = 0 ] && [ "$docker_tests" = 0 ] && [ "$universal" = 0 ] && [ "$offline_lab" = 0 ] && [ "$windows" = 0 ] \
        && [ "$windows_auto" = 0 ] && [ "$windows_jobs" = vm ] \
        && [ "$spaces" = 0 ] || die 1 "--node-role models runs no tools: --web, --browser, --docker-tests, --spaces, --universal, --offline-lab, --windows and --windows-jobs need role both or tools"
    linux="off"
fi
if [ "$nexus" = 1 ]; then
    # NEXUS Engine sits between this computer's node and its Ollama (compose.nexus.yml).
    [ "$role" != gateway ] || die 1 "--role gateway runs no node: --nexus is for roles both and node"
    [ "$node_role" != tools ] || die 1 "--node-role tools uses no Ollama: --nexus needs node role both or models"
    match "$nexus_ref" '^[0-9a-f]{40}$' || die 4 "the pinned nexus-engine commit is not a full commit id"
fi
if [ "$offline_lab" = 1 ]; then
    # Offline security lab (ADR-063, EXPERIMENTAL): a second node + a no-network lab runner (compose.lab.yml).
    # SECURITY: the lab's chat-only model broker answers with this node's local Ollama, so the lab node needs a
    # model backend; it runs with the default role (both). The lab runner itself never reaches Ollama.
    [ "$role" != gateway ] || die 1 "--role gateway runs no node: --offline-lab is for roles both and node"
    [ "$node_role" != tools ] || die 1 "--node-role tools uses no Ollama, which the lab model broker needs: --offline-lab needs node role both"
    [ "$mode" = local ] || die 1 "--offline-lab runs with your own gateway (not --gateway/--token-file); a remote-gateway lab is a follow-up"
fi
if [ "$node_role" = tools ]; then
    # A tools node never asks Ollama, so none is chosen or started for it.
    [ "$ollama_mode" = auto ] && [ "$mock" = 0 ] || die 1 "--node-role tools uses no Ollama: leave out --ollama and --mock-ollama"
    [ "$linux" != off ] || [ "$spaces" != 0 ] || [ "$universal" = 1 ] || [ "$windows" = 1 ] || [ "$windows_auto" = 1 ] || [ "$windows_jobs" != vm ] \
        || die 1 "--node-role tools needs a work environment: --linux, --universal, --spaces, --windows or --windows-jobs"
fi
if [ "$gateway_sandbox" != off ] || [ "$tool_host" != any ]; then
    # Both are settings of the gateway on this computer.
    [ -z "$gateway_url" ] || die 1 "--gateway-sandbox and --tool-host set up this computer's own gateway; a remote gateway's operator chooses them"
fi
[ "$tool_host" != gateway ] || [ "$gateway_sandbox" != off ] \
    || die 1 "--tool-host gateway needs --gateway-sandbox tools-node or local (the gateway's own tools node)"
match "$node_name" "$name_re" || die 2 "--name: 1-64 of A-Z a-z 0-9 . _ -"
match "$gateway_id" "$name_re" || die 2 "--gateway-id: 1-64 of A-Z a-z 0-9 . _ -"
match "$models" "$models_re" || die 2 "--models: up to 8 comma-separated model names"
[ -z "$gpus" ] || match "$gpus" "$gpus_re" || die 2 "--gpus: vendor:model:vram_gb (vendor nvidia, amd, intel, apple, other) or none"
[ -z "$public_host" ] || match "$public_host" "$host_re" || die 2 "--public-host: a DNS name or an IPv4 address"
# SECURITY: relay URLs are https host[:port] only, no user info or path (CWE-918, CWE-319); the agents check them
# again and verify the relay's certificate (CWE-295).
# check_https_list NAME VALUE: 1 to 4 https://host[:port] URLs separated by commas, none a relay name.
check_https_list() {
    match "$2" "$https_list_re" || die 2 "$1: 1 to 4 https://host[:port] URLs separated by commas"
    local u
    for u in ${2//,/ }; do
        match "${u#https://}" "$reach_name_re" && die 2 "$1: an entry cannot be a relay name"
    done
    return 0
}
# SECURITY: rendezvous URLs follow the relay rules (https host[:port] only, CWE-918, CWE-319). Beside a relay they are a
# fallback for the punch signaling (ADR-026 phase 3b). Alone (rendezvous-only, 2026-12-07) they are the only signaling
# and the gateway is reached by hole punching only, with no relay fallback; that needs STUN servers, checked below once
# --stun is resolved, so a setup never ends up with a gateway nothing can reach (fail closed, NIST CM-6).
if [ -n "$rendezvous" ]; then
    check_https_list --rendezvous "$rendezvous"
fi
if [ -n "$gateway_rendezvous" ]; then
    check_https_list --gateway-rendezvous "$gateway_rendezvous"
fi
# SECURITY: STUN servers are host:port only (allow-list, CWE-20, CWE-88): no scheme, user info or path; at most 4,
# the agents' own limit. A STUN answer only ever becomes this computer's own address candidate. Asking a server
# shows it this computer's public address (CWE-359): ADR-037 (Pheonix, 2026-11-30) makes the public set the default so
# connectivity works without the master gateway; --stun off keeps every STUN server away, and setup prints which
# servers are asked so the choice is visible.
# SECURITY: --stun is an allow-listed switch (CWE-20); a typed list with --stun off or public is a contradiction and is
# refused instead of silently dropping one of them (fail closed, NIST CM-6).
# Not given: a typed list means custom, otherwise the public set. Then the allowed values, in the one-line form
# scripts/volunteer_options.py reads to keep options.json in step.
if [ -z "$stun_mode" ]; then
    if [ -n "$stun_servers" ]; then stun_mode=custom; else stun_mode=public; fi
fi
case "$stun_mode" in public|custom|off) ;; *) die 2 "--stun: public, custom or off" ;; esac
case "$stun_mode" in
    custom) [ -n "$stun_servers" ] || die 1 "--stun custom needs --stun-servers" ;;
    public|off) [ -z "$stun_servers" ] || die 1 "--stun-servers sets --stun custom; it cannot be used with --stun $stun_mode" ;;
esac
if [ "$stun_mode" = public ]; then stun_servers=$public_stun; fi
if [ -n "$stun_servers" ]; then
    match "$stun_servers" "$stun_list_re" || die 2 "--stun-servers: 1 to 4 host:port entries separated by commas"
    for stun_e in ${stun_servers//,/ }; do
        stun_p="${stun_e##*:}"
        [ "$stun_p" -ge 1 ] && [ "$stun_p" -le 65535 ] || die 2 "--stun-servers: port of $stun_e must be 1-65535"
    done
fi
# punch_only: this machine's own gateway is behind NAT with no relay, only rendezvous services (2026-12-07). Nodes
# reach it by hole punching through both NATs; a symmetric NAT on either side means no connection.
punch_only=0
if [ -n "$rendezvous" ] && [ -z "$relay" ]; then
    punch_only=1
    [ "$mode" = local ] || die 1 "--rendezvous is for this machine's own gateway; a node for a remote gateway uses --gateway-rendezvous"
    [ "$serve_nodes" = 1 ] || die 1 "--rendezvous without --relay needs --serve-nodes (other machines' nodes punch to this gateway)"
    # SECURITY: the agent learns its public address only from STUN; --stun off would leave nodes nothing to punch to.
    [ -n "$stun_servers" ] || die 1 "--rendezvous without --relay needs STUN servers (--stun public or --stun-servers), not --stun off"
fi
if [ -n "$relay" ]; then
    [ "$mode" = local ] || die 1 "--relay is for this machine's own gateway; a node for a remote gateway uses --gateway-relays"
    [ "$serve_nodes" = 1 ] || die 1 "--relay needs --serve-nodes (other machines' nodes reach this gateway through the relay)"
    match "$relay" "$relay_url_re" || die 2 "--relay must be https://host[:port] (or a volunteer relay's https://host:port/pin/<sha256>)"
    relay_hostport="${relay#https://}"; relay_hostport="${relay_hostport%%/*}"
    match "${relay_hostport%:*}" "$reach_name_re" && die 2 "--relay cannot be a relay name"
fi
# SECURITY: the volunteer relay (2026-12-07) is opt-in, on its own port above 1024 (no capability needed), named by a
# public host so the self-signed certificate and the pinned URL name what other gateways dial (CWE-918). It only
# carries gateways that register with a signed message, so it is not an open proxy (CWE-441).
if [ -n "$offer_relay" ]; then
    match "$offer_relay" '^[1-9][0-9]{3,4}$' && [ "$offer_relay" -ge 1024 ] && [ "$offer_relay" -le 65535 ] \
        || die 2 "--offer-relay: a port from 1024 to 65535"
    case "$offer_relay" in 8080|8090|8443|8444|11434) die 2 "--offer-relay: port $offer_relay is used by the stack; pick another" ;; esac
    [ -n "$public_host" ] || die 1 "--offer-relay needs --public-host (the public name or IP other gateways reach this relay by)"
    if [ "$public_host" = localhost ] || match "$public_host" '^(127\.|169\.254\.|0\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)'; then
        die 2 "--offer-relay needs a public --public-host, not $public_host"
    fi
fi
# check_remote validates the remote gateway's details: given by the operator (--join file, here) or found by discovery
# (--join auto, after the one-shot pick in section 2b). Same rules either way (CWE-20, CWE-319, CWE-918).
check_remote() {
    match "$gateway_url" "$https_re" || die 2 "--gateway-url must be https://host[:port] (plain http is refused, CWE-319)"
    [ "$dev_tools" = 0 ] && [ "$serve_nodes" = 0 ] && [ -z "$public_host" ] || die 1 "--dev-tools, --serve-nodes and --public-host are for the own gateway only"
    if [ -n "$pubkey_file" ]; then
        [ -f "$pubkey_file" ] || die 2 "--pubkey-file: not a file"
        pubkey="$(tr -d ' \r\n' < "$pubkey_file")"
    fi
    match "$pubkey" "$hex64_re" || die 2 "--pubkey: 64 lowercase hex characters"
    # SECURITY: one to four lowercase digests, comma-separated (backup pins); fail closed (CWE-20).
    [ -z "$pin" ] || match "$pin" "$pin_list_re" || die 2 "--pin: 64 lowercase hex characters, or up to four separated by commas"
    [ -z "$ca_file" ] || [ -f "$ca_file" ] || die 2 "--ca-file: not a file"
    # An open join (--join auto) carries no token at all (ADR-037 P4).
    [ "$join" = auto ] || [ -n "$token_file" ] || [ "$token_stdin" = 1 ] || die 1 "a remote gateway needs --token-file or --token-stdin"
    # The gateway relay's one target: host:port of the gateway URL (port 443 when the URL names none).
    relay_host="${gateway_url#https://}"; relay_host="${relay_host%/}"
    case "$relay_host" in *:*) relay_target="$relay_host" ;; *) relay_target="$relay_host:443" ;; esac
    relay_name="${relay_target%:*}" relay_port="${relay_target##*:}"
    [ "$relay_port" -ge 1 ] && [ "$relay_port" -le 65535 ] || die 2 "--gateway-url: the port must be 1-65535"
    # A gateway behind NAT (ADR-026): its URL names it by relay name, reached through --gateway-relays, or (rendezvous-
    # only, 2026-12-07) by hole punching with --gateway-rendezvous and this computer's STUN servers.
    if match "$relay_name" "$reach_name_re"; then
        [ -n "$gateway_relays$gateway_rendezvous" ] || die 1 "--gateway-url names a gateway behind NAT (.reach.p2p-ai.invalid): add --gateway-relays (or --gateway-rendezvous for a rendezvous-only gateway)"
        [ "$gateway_on_lan" = 0 ] || die 1 "--gateway-on-lan does not apply to a gateway reached through relays"
        # SECURITY: with no relay the node sidecar learns its public address only from STUN; without one it could
        # never punch, so refuse here rather than start a node that cannot connect (fail closed).
        [ -n "$gateway_relays" ] || [ -n "$stun_servers" ] \
            || die 1 "--gateway-rendezvous without --gateway-relays needs STUN servers (--stun public or --stun-servers), not --stun off"
    fi
    if match "$relay_name" "$reach_name_re" && [ -n "$gateway_relays" ]; then
        match "$gateway_relays" "$relay_list_re" || die 2 "--gateway-relays: 1 to 4 https://host[:port] URLs (or pinned volunteer relay URLs) separated by commas"
        n=0
        for r in ${gateway_relays//,/ }; do
            n=$((n + 1))
            match "$r" "$relay_url_re" || die 2 "--gateway-relays: each entry must be https://host[:port] or https://host:port/pin/<sha256>"
            r_host="${r#https://}"; r_host="${r_host%%/*}"
            match "${r_host%:*}" "$reach_name_re" && die 2 "--gateway-relays: a relay cannot be a relay name"
        done
        [ "$n" -ge 1 ] && [ "$n" -le 4 ] || die 2 "--gateway-relays: 1 to 4 URLs"
    elif ! match "$relay_name" "$reach_name_re"; then
        [ -z "$gateway_relays$gateway_rendezvous" ] || die 1 "--gateway-relays and --gateway-rendezvous need a --gateway-url of the form https://<id>.reach.p2p-ai.invalid:PORT"
    fi
    if match "$relay_name" '^(127\.|169\.254\.|0\.)' || [ "$relay_name" = localhost ]; then
        die 2 "--gateway-url: a loopback or link-local gateway cannot be reached from the stack; use the host's own address with --gateway-on-lan"
    fi
    if [ "$gateway_on_lan" = 0 ] && match "$relay_name" '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)'; then
        die 2 "--gateway-url has a private address; add --gateway-on-lan if the gateway really is on your LAN or this host"
    fi
}
# ADR-037 P4: --directories, --want-sandbox, --join auto and --open-enrollment.
# SECURITY: every directory is a public https URL (no private, loopback or relay-name host), 1-8 of them, so discovery
# cannot be pointed at this machine's network (CWE-918); allow-listed before it reaches .env or a command (CWE-20, CWE-93).
# One flag per side, so the app never passes the same flag twice: --directories for a node's --join auto, and
# --advertise-to for an own gateway's --open-enrollment. Both land in $directories (P2P_DISCOVERY_DIRECTORIES).
also_auto=0
for aj in "${also_joins[@]}"; do case "$aj" in auto|auto-orch) also_auto=1 ;; esac; done
[ -z "$directories" ] || [ "$join" = auto ] || [ "$also_auto" = 1 ] \
    || die 1 "--directories goes with --join auto or --also-join auto / auto-orch (an own gateway uses --advertise-to)"
if [ -n "$advertise_to" ]; then
    [ "$open_enrollment" = 1 ] || die 1 "--advertise-to goes with --open-enrollment"
    directories="$advertise_to" dir_flag="--advertise-to"
fi
if [ -n "$directories" ]; then
    match "$directories" "$directories_re" || die 2 "$dir_flag: 1 to 8 https://host[:port] URLs separated by commas"
    for d in ${directories//,/ }; do
        d_host="${d#https://}"; d_host="${d_host%/}"; d_host="${d_host%:*}"
        match "$d_host" "$reach_name_re" && die 2 "$dir_flag: a directory cannot be a relay name"
        if [ "$d_host" = localhost ] || match "$d_host" '^(127\.|169\.254\.|0\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)'; then
            die 2 "$dir_flag: $d is not a public address"
        fi
    done
fi
[ "$want_sandbox" = 0 ] || [ "$join" = auto ] || die 1 "--want-sandbox goes with --join auto"
if [ "$join" = auto ]; then
    # SECURITY: the gateway, its key, its certificate trust and the relays all come from the signed advert; an
    # operator value next to them would contradict it, and a token must never reach a gateway found by discovery
    # (CWE-522, CWE-636).
    [ -z "$gateway_url$pubkey$pubkey_file$token_file$ca_file$pin$gateway_relays$gateway_rendezvous" ] && [ "$token_stdin" = 0 ] \
        && [ "$gateway_on_lan" = 0 ] || die 1 "--join auto finds the gateway: leave out --gateway-url, --pubkey*, --token-*, --ca-file, --pin, --gateway-relays, --gateway-rendezvous and --gateway-on-lan"
    [ -n "$directories" ] || die 1 "--join auto needs --directories (where gateways publish their signed adverts)"
    [ "$role" = node ] || die 1 "--join auto is for --role node"
fi
# ADR-039 M1c: extra upstreams. SECURITY: at most 7 (the node's max_upstreams cap is 8 with the main one, CWE-770);
# each is a join file read only by the node image's checker or an auto pick from the --directories above; the mode and
# the Dev-Orchestrator opt-in are fixed words (CWE-20). Only a node for a remote gateway has the relay that can be
# locked to an exact list of gateways, so roles both and gateway cannot use it yet (NIST SC-7).
case "$upstream_mode" in main-first|parallel) ;; *) die 2 "--upstream-mode: main-first or parallel" ;; esac
case "$help_dev" in off|ask|auto) ;; *) die 2 "--help-dev-orchestrators: off, ask or auto" ;; esac
# SECURITY: one or two canonical base64 Ed25519 public keys, nothing else (CWE-20); the value goes into JSON and .env.
[ -z "$master_root_keys" ] || match "$master_root_keys" "$root_keys_re" \
    || die 2 "--master-root-keys: one or two base64 public keys (44 characters each), separated by a comma"
if [ "${#also_joins[@]}" -gt 0 ]; then
    [ "${#also_joins[@]}" -le 7 ] || die 2 "--also-join: at most 7 more gateways"
    [ "$role" = node ] || die 1 "--also-join is for --role node (a node for a remote gateway) for now"
    for aj in "${also_joins[@]}"; do
        if [ "$aj" = auto ] || [ "$aj" = auto-orch ]; then
            [ -n "$directories" ] || die 1 "--also-join $aj needs --directories (where gateways publish their signed adverts)"
            # SECURITY: a hub found by discovery is helped only with the owner's explicit "auto" (NIST AC-6).
            [ "$aj" = auto ] || [ "$help_dev" = auto ] || die 1 "--also-join auto-orch needs --help-dev-orchestrators auto"
        else
            [ -f "$aj" ] || die 2 "--also-join: a join file given is not a file"
        fi
    done
else
    [ "$upstream_mode" = main-first ] && [ "$help_dev" = off ] || die 1 "--upstream-mode and --help-dev-orchestrators need --also-join"
fi
# ---- 1b. Dev-Orchestrator lock-down (--role dev-orchestrator, ADR-039 M4) ---------------------------------------
# SECURITY: a Dev-Orchestrator serves its owner only (NIST AC-6, AC-3). Anything that would let other people use it
# is refused here, before any file is written, with the same rules the gateway enforces again at start
# (orchestrator.go): no open enrollment or advert of it (helpers' nodes come in through slots), no master sharing,
# no website (accounts for other people), no account services (other people signing in). Slot caps can only be
# lowered: POOL=N with N from 0 to that pool's default (CWE-20; the gateway re-checks, CWE-1188).
orch_env=""
if [ "$orch" = 1 ]; then
    [ "$open_enrollment" = 0 ] || die 1 "--role dev-orchestrator: helpers' nodes come in through slots, not --open-enrollment"
    [ "$master" = off ] || die 1 "--role dev-orchestrator serves only you: --master is not available"
    [ "$website" = 0 ] || die 1 "--role dev-orchestrator serves only you: --website (accounts for other people) is not available"
    [ -z "$accounts_homes" ] || die 1 "--role dev-orchestrator serves only you: --accounts-homes is not available"
    orch_caps=" big-nexus=10 big-ollama=5 medium-nexus=20 medium-ollama=10 small-nexus=40 small-ollama=20 tools=12 tools-per-os=3 "
    orch_seen=" "
    if [ -n "$slots" ]; then
        match "$slots" "$slots_re" || die 2 "--slots: comma separated POOL=N entries, at most 8 (for example big-ollama=2)"
        IFS=',' read -r -a orch_items <<< "$slots"
        for it in "${orch_items[@]}"; do
            match "$it" '^[a-z-]{4,16}=[0-9]{1,3}$' || die 2 "--slots: each entry is POOL=N (for example big-ollama=2)"
            k="${it%%=*}" v="${it#*=}"
            case "$orch_caps" in *" $k="*) ;; *) die 2 "--slots: unknown pool $k (big-nexus, big-ollama, medium-nexus, medium-ollama, small-nexus, small-ollama, tools, tools-per-os)" ;; esac
            case "$orch_seen" in *" $k "*) die 2 "--slots: $k is listed twice" ;; esac
            orch_seen="$orch_seen$k "
            d="${orch_caps#* $k=}"; d="${d%% *}"
            v=$((10#$v))
            [ "$v" -le "$d" ] || die 2 "--slots: $k can only be lowered (at most $d)"
            orch_caps="${orch_caps/ $k=$d / $k=$v }"
        done
    fi
    cap() { local c="${orch_caps#* $1=}"; printf '%s' "${c%% *}"; }
    orch_env="# Dev-Orchestrator (setup.sh --role dev-orchestrator, ADR-039; docs/features/dev-orchestrator.md): the owner's
# private hub. The gateway refuses to start if anything opens it to other people. Slot caps (--slots, lower only).
# Helpers' nodes come in with a slot invitation (no token, public trust, measured before work), so they need no
# approval: the measurement, the caps, the leases and the block list are the gate. Owner nodes use the token.
GATEWAY_ROLE=dev-orchestrator
GATEWAY_ORCH_SLOTS_BIG_NEXUS=$(cap big-nexus)
GATEWAY_ORCH_SLOTS_BIG_OLLAMA=$(cap big-ollama)
GATEWAY_ORCH_SLOTS_MEDIUM_NEXUS=$(cap medium-nexus)
GATEWAY_ORCH_SLOTS_MEDIUM_OLLAMA=$(cap medium-ollama)
GATEWAY_ORCH_SLOTS_SMALL_NEXUS=$(cap small-nexus)
GATEWAY_ORCH_SLOTS_SMALL_OLLAMA=$(cap small-ollama)
GATEWAY_ORCH_SLOTS_TOOLS=$(cap tools)
GATEWAY_ORCH_SLOTS_TOOLS_PER_OS=$(cap tools-per-os)
# Read by the desktop app (owner files and slot invitations, and the form on Open); not read by any container.
P2P_GATEWAY_ROLE=dev-orchestrator
P2P_ORCH_SLOTS=$slots"
fi
if [ "$open_enrollment" = 1 ]; then
    [ "$mode" = local ] || die 1 "--open-enrollment is for roles both and gateway (it opens this machine's own gateway)"
    [ -n "$directories" ] || die 1 "--open-enrollment needs --advertise-to (the directories where the gateway publishes its advert)"
    [ -z "$relay$rendezvous" ] || die 1 "--open-enrollment does not work with --relay or --rendezvous yet: nodes find the gateway at --public-host"
    [ "$serve_nodes" = 1 ] || die 1 "--open-enrollment needs --serve-nodes (nodes from other machines attach to this gateway)"
    # The advert names https://<public-host>:8090; the gateway refuses a private or loopback address in it, so fail here
    # first with a clear message (CWE-918).
    [ -n "$public_host" ] || die 1 "--open-enrollment needs --public-host (the public name nodes reach this gateway by)"
    if [ "$public_host" = localhost ] || match "$public_host" '^(127\.|169\.254\.|0\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)'; then
        die 2 "--open-enrollment needs a public --public-host, not $public_host"
    fi
fi
# NR-18: the operator identity on adverts. Both values or neither; only for a gateway that publishes adverts. The refresh
# token itself never passes through setup: the desktop app hands it to the gateway's admin API, which keeps it in an
# owner-only file in the gateway's data volume (CWE-522, CWE-732).
if [ -n "$operator_issuer$operator_audience" ]; then
    [ -n "$operator_issuer" ] && [ -n "$operator_audience" ] || die 1 "--operator-issuer and --operator-audience go together"
    [ "$open_enrollment" = 1 ] || die 1 "--operator-issuer goes with --open-enrollment (only a gateway that publishes adverts names its operator)"
    match "$operator_issuer" "$issuer_re" || die 2 "--operator-issuer: the account service's https address, for example https://accounts.example.org"
    match "$operator_audience" "$audience_re" || die 2 "--operator-audience: 3-128 characters of a-z 0-9 . _ : -"
fi
if [ "$mode" = remote ]; then
    [ "$join" = auto ] || check_remote
else
    [ -z "$pubkey$pubkey_file$token_file$ca_file$pin$gateway_relays" ] && [ "$token_stdin" = 0 ] && [ "$gateway_on_lan" = 0 ] \
        || die 1 "--pubkey, --token-*, --ca-file, --pin, --gateway-relays and --gateway-on-lan need --gateway-url"
fi

# ---- 2. Tools and host facts --------------------------------------------------------------------
# Container engine: Docker or Podman (docs/features/container-engines.md). auto = the first one that answers, Docker
# before Podman (owner's choice E1, 2026-11-21), so existing Docker setups see no change. A `docker` command that is
# really Podman's shim (podman-docker) counts as Podman. ctr_cmd is always one of the two fixed names.
engine_is_podman() { "$1" --version 2>/dev/null | grep -qi podman; }
case "$engine_choice" in
    auto)
        for c in docker podman; do
            if command -v "$c" >/dev/null 2>&1 && "$c" info >/dev/null 2>&1; then ctr_cmd="$c"; break; fi
        done
        if [ -z "$ctr_cmd" ]; then  # none answers: take the installed one, so its own error message shows below
            for c in docker podman; do command -v "$c" >/dev/null 2>&1 && { ctr_cmd="$c"; break; }; done
        fi
        [ -n "$ctr_cmd" ] || die 3 "neither docker nor podman is installed (docs/features/container-engines.md)" ;;
    *) command -v "$engine_choice" >/dev/null 2>&1 || die 3 "$engine_choice is not installed"; ctr_cmd="$engine_choice" ;;
esac
engine_flavor="docker"
if [ "$ctr_cmd" = podman ] || engine_is_podman "$ctr_cmd"; then engine_flavor="podman"; fi
# Rootless Podman maps container uids to sub-uids, so a helper that runs as this user (--user uid:gid) could not
# write into this user's folders. --userns=keep-id maps this user's uid to the same uid inside (NIST AC-6: the
# helpers still run as this user, never as root). Docker and rootful Podman need nothing extra.
engine_userns=""
# podman machine (Windows, macOS): the engine runs in a VM and this folder is a host drive shared into it.
engine_vm=0
if [ "$engine_flavor" = podman ] && [ "$(${ctr_cmd} info --format '{{.Host.Security.Rootless}}' 2>/dev/null || true)" = true ]; then
    engine_userns="--userns=keep-id"
fi
if [ "$engine_flavor" = podman ] && [ "$(${ctr_cmd} info --format '{{.Host.ServiceIsRemote}}' 2>/dev/null || true)" = true ]; then
    engine_vm=1
fi
# SECURITY: the stack's memory, CPU and process limits are part of its isolation (CWE-400, NIST SC-6). Rootless
# Podman can set them only when the memory, pids and cpu cgroup controllers are delegated to it. Podman's WSL machine
# on Windows has none (cgroupfs, controllers [], "crun: open memory.max", PC run 2026-11-22), and cgroup v1 drops
# them with only a warning. Stop here, before anything is built, instead of starting a stack without its limits.
if [ -n "$engine_userns" ]; then
    controllers=" $(${ctr_cmd} info --format '{{range .Host.CgroupControllers}}{{.}} {{end}}' 2>/dev/null || true) "
    for c in memory pids cpu; do
        case "$controllers" in *" $c "*) ;; *)
            die 3 "this rootless Podman cannot set the stack's resource limits (cgroup controller $c is not delegated). On Windows, Podman's WSL machine has none: use Docker Desktop (--engine docker). On Linux, use cgroup v2 with systemd's user delegation. See docs/features/container-engines.md" ;;
        esac
    done
fi
if [ "$engine_flavor" = podman ]; then
    # `podman compose` runs the Docker Compose v2 provider (owner's choice E2) against Podman's API socket; this
    # keeps its "executing external compose provider" banner off every call (Podman 5 and newer).
    export PODMAN_COMPOSE_WARNING_LOGS=false
fi
echo "setup: container engine: $ctr_cmd ($engine_flavor)"
cv="$(${ctr_cmd} compose version --short 2>/dev/null || true)"
if [ "$engine_flavor" = podman ]; then
    match "$cv" '^v?[0-9]+\.[0-9]+' || die 3 "podman compose needs Docker Compose v2.24 or newer as its provider and Podman's API socket (Linux: systemctl --user enable --now podman.socket; Windows/macOS: podman machine start). See docs/features/container-engines.md"
fi
match "$cv" '^v?[0-9]+\.[0-9]+' || die 3 "Docker Compose v2.24 or newer is needed (${ctr_cmd} compose version)"
major="$(printf '%s' "$cv" | sed -E 's/^v?([0-9]+)\..*/\1/')" minor="$(printf '%s' "$cv" | sed -E 's/^v?[0-9]+\.([0-9]+).*/\1/')"
# depends_on `required: false` needs Compose 2.20; 2.24 is the tested floor.
[ "$major" -gt 2 ] || { [ "$major" = 2 ] && [ "$minor" -ge 24 ]; } || die 3 "Docker Compose 2.24 or newer is needed"

os="$(uname -s)"
win=0; case "$os" in MINGW*|MSYS*|CYGWIN*) win=1 ;; esac
# Docker on Windows needs Windows paths for bind mounts; Git Bash must not rewrite /paths in arguments.
hostpath() { if [ "$win" = 1 ]; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
if [ "$win" = 1 ]; then export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'; fi
# --windows-jobs codex-elevated: the runner is a Windows program on this computer, reached through Docker Desktop's
# host.docker.internal, which forwards to the host's loopback (compose.windows-host.yml). Podman on Hyper-V does not
# forward to loopback, so it is refused rather than left to fail at the first job (fail closed, NIST SI-10).
if [ "$windows_jobs" = codex-elevated ]; then
    [ "$win" = 1 ] || die 2 "--windows-jobs codex-elevated needs Windows with Docker Desktop (the runner is a Windows program on this computer)"
    [ "$ctr_cmd" = docker ] || die 2 "--windows-jobs codex-elevated needs Docker Desktop; Podman cannot reach the runner on this computer's loopback (docs/features/codex-windows-sandbox.md section 6)"
fi

# Ollama path (restructure step 1, docs/restructure/docker-consolidation.md section 3): the host's own Ollama
# first, through ollama-guard, whenever it answers where containers can reach it; the bundled Ollama container
# (CPU, NVIDIA, AMD on Linux) only when there is none, or on --ollama bundled. The host Ollama already sees the GPU
# (NVIDIA, AMD, Apple or the CPU), so using it is never more restrictive, and models are not stored twice.
ollama="bundled" overlay_gpu="" render_gid="" video_gid="" host_url="" host_version=""
# Version of the bundled image (compose.yml); a host Ollama older than this gets a warning, not a stop.
readonly ollama_tested_major=0 ollama_tested_minor=40
# ollama_answers URL: true when an Ollama answers GET URL/api/version within 3 s; its version is left in
# host_version. SECURITY: only fixed loopback or Docker-bridge addresses are ever passed here (never user input),
# and the answer is reduced to digits and dots before use (CWE-20, CWE-117).
ollama_answers() {
    local body
    command -v curl >/dev/null 2>&1 || return 1
    body="$(curl -fsS -m 3 "$1/api/version" 2>/dev/null)" || return 1
    host_version="$(printf '%s' "$body" | sed -nE 's/.*"version"[[:space:]]*:[[:space:]]*"([0-9][0-9.]{0,30}).*/\1/p' | head -n1)"
    return 0
}
# find_host_ollama: sets host_url to where this host's Ollama answers in the way containers reach it, or leaves
# it empty. Docker Desktop (Windows, macOS) forwards host.docker.internal to the host's loopback, so 127.0.0.1
# counts. A native Linux engine maps host.docker.internal to the bridge address (host-gateway), so an Ollama on
# 127.0.0.1 only is NOT reachable from containers; there it must answer on the bridge address.
engine_kind=""
find_host_ollama() {
    local bridge_gw=""
    host_url=""
    if [ "$engine_flavor" = podman ]; then
        # Podman: a "machine" (Windows, macOS) forwards host.containers.internal / host.docker.internal to the host's
        # loopback like Docker Desktop; a local Linux Podman reaches the host on its network's gateway.
        case "$(${ctr_cmd} info --format '{{.Host.ServiceIsRemote}}' 2>/dev/null || true)" in
            true) engine_kind="Docker Desktop-like (podman machine)" ;;
            *) engine_kind="podman" ;;
        esac
    else
        engine_kind="$(${ctr_cmd} info --format '{{.OperatingSystem}}' 2>/dev/null || true)"
    fi
    case "$engine_kind" in
        *"Docker Desktop"*) ollama_answers "http://127.0.0.1:11434" && host_url="http://127.0.0.1:11434" ;;
        *)
            if [ "$os" = Linux ]; then
                if [ "$engine_flavor" = podman ]; then
                    bridge_gw="$(${ctr_cmd} network inspect podman --format '{{range .Subnets}}{{.Gateway}}{{end}}' 2>/dev/null || true)"
                else
                    bridge_gw="$(${ctr_cmd} network inspect bridge --format '{{range .IPAM.Config}}{{.Gateway}}{{end}}' 2>/dev/null || true)"
                fi
                # SECURITY: use the engine's answer only when it is a private IPv4 address (CWE-20, CWE-918).
                if match "$bridge_gw" '^(10\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}$' \
                    && ollama_answers "http://$bridge_gw:11434"; then
                    host_url="http://$bridge_gw:11434"
                elif ollama_answers "http://127.0.0.1:11434"; then
                    echo "setup: an Ollama answers on 127.0.0.1 only, which containers on this Linux engine cannot reach."
                    echo "setup:   To share it, let it listen on the Docker bridge address too: OLLAMA_HOST=${bridge_gw:-172.17.0.1}:11434"
                    echo "setup:   (never 0.0.0.0, which opens it to your network). Using the bundled Ollama for now."
                fi
            else
                ollama_answers "http://127.0.0.1:11434" && host_url="http://127.0.0.1:11434"
            fi ;;
    esac
    return 0
}
# check_host_ollama: warnings about the host Ollama that setup is about to use. Warnings only: the volunteer
# owns that Ollama, and the guard limits what the node may ask of it either way.
# host_ollama_listens_everywhere: true when something listens on port 11434 on every address (0.0.0.0, [::], *).
# Linux uses ss. Windows and macOS have no ss, so their netstat is read instead (PC run rs3, 2026-11-15: the
# check was skipped on Windows although the PC's Ollama listened on 0.0.0.0). Windows' netstat prints the local
# address in the second column ("TCP 0.0.0.0:11434 0.0.0.0:0 LISTENING", the state word is translated, so only
# the address is matched: a local 0.0.0.0 address only exists for a listener); macOS prints "*.11434".
# SECURITY: read-only, fixed commands with no outside input (CWE-78); a failure just skips the warning.
host_ollama_listens_everywhere() {
    if [ "$win" != 1 ] && command -v ss >/dev/null 2>&1; then
        ss -ltnH 2>/dev/null | grep -Eq '(^|[[:space:]])(0\.0\.0\.0|\*|\[::\]):11434([[:space:]]|$)'
    elif [ "$win" = 1 ]; then
        netstat -an -p TCP 2>/dev/null | tr -d '\r' | grep -Eq '^[[:space:]]*TCP[[:space:]]+(0\.0\.0\.0|\[::\]):11434[[:space:]]' \
            || netstat -an -p TCPv6 2>/dev/null | tr -d '\r' | grep -Eq '^[[:space:]]*TCP[[:space:]]+\[::\]:11434[[:space:]]'
    elif command -v netstat >/dev/null 2>&1; then
        netstat -an -p tcp 2>/dev/null | grep -Eq '^tcp[46]*[[:space:]].*[[:space:]]\*\.11434[[:space:]].*LISTEN'
    else
        return 1
    fi
}
check_host_ollama() {
    local tags m vmaj vmin missing=""
    if [ -n "$host_version" ]; then
        vmaj="${host_version%%.*}" vmin="${host_version#*.}"; vmin="${vmin%%.*}"
        if match "$vmaj" '^[0-9]{1,4}$' && match "$vmin" '^[0-9]{1,4}$'; then
            if [ "$vmaj" -lt "$ollama_tested_major" ] || { [ "$vmaj" -eq "$ollama_tested_major" ] && [ "$vmin" -lt "$ollama_tested_minor" ]; }; then
                echo "setup: WARNING: the host Ollama is $host_version; this stack is tested with $ollama_tested_major.$ollama_tested_minor or newer"
            fi
        fi
    fi
    [ -n "$host_url" ] || return 0
    tags="$(curl -fsS -m 5 "$host_url/api/tags" 2>/dev/null || true)"
    for m in $(printf '%s' "$models" | tr ',' ' '); do
        # A model without a tag is stored as name:latest.
        case "$m" in *:*) ;; *) m="$m:latest" ;; esac
        case "$tags" in *"\"$m\""*) ;; *) missing="${missing:+$missing }$m" ;; esac
    done
    if [ -n "$missing" ]; then
        # SECURITY: the guard refuses pull from containers on purpose, so the volunteer pulls on the host.
        echo "setup: WARNING: the host Ollama does not have: $missing. Pull it on this machine: ollama pull <model>"
    fi
    # SECURITY: an Ollama that listens on every address is open to the LAN (NIST SC-7). Setup cannot close it,
    # so it says so plainly; the stack itself only ever reaches the host through the guard.
    if host_ollama_listens_everywhere; then
        echo "setup: WARNING: the host Ollama listens on all addresses (OLLAMA_HOST=0.0.0.0), so your network can reach it. Bind it to 127.0.0.1 (Docker Desktop) or the Docker bridge address (Linux)."
    fi
    return 0
}

# GPU: found the same way for both paths. For the bundled Ollama it picks the overlay; for the host Ollama it
# only fills the GPU claim the gateway sees.
if [ "$mock" = 0 ] && [ "$role" != gateway ] && [ "$gpu" = auto ]; then
    if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi -L >/dev/null 2>&1; then gpu=nvidia
    elif [ "$os" = Linux ] && [ -e /dev/kfd ]; then gpu=amd
    else gpu=none
    fi
fi
if [ "$gpu" = nvidia ] && [ -z "$gpus" ] && command -v nvidia-smi >/dev/null 2>&1; then
    # First GPU's name and memory as the claim, cleaned to the allowed characters.
    g="$(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits 2>/dev/null | head -n1 || true)"
    gname="$(printf '%s' "${g%%,*}" | tr -cd 'A-Za-z0-9 ._()+-' | cut -c1-64)"
    gmem="$(printf '%s' "${g##*,}" | tr -cd '0-9')"
    [ -n "$gname" ] && [ -n "$gmem" ] && gpus="nvidia:${gname}:$(( (gmem + 512) / 1024 ))"
    match "${gpus:-none}" "$gpus_re" || gpus=""
fi

if [ "$role" = gateway ] || [ "$node_role" = tools ]; then
    ollama="none"
elif [ "$mock" = 1 ]; then
    ollama="mock"
elif [ "$ollama_mode" = host ]; then
    ollama="host"
    find_host_ollama
    [ -n "$host_url" ] || echo "setup: WARNING: --ollama host: no Ollama answered where containers can reach it; ollama-guard will wait for it"
elif [ "$ollama_mode" = auto ]; then
    find_host_ollama
    if [ -n "$host_url" ]; then
        ollama="host"
        echo "setup: an Ollama ${host_version:+$host_version }answers on this host: using it through ollama-guard (--ollama bundled for the bundled one)"
    fi
fi
if [ "$ollama" = bundled ]; then
    case "$gpu" in
        nvidia) overlay_gpu="compose.nvidia.yml" ;;
        amd) [ "$os" = Linux ] || die 2 "--gpu amd works on Linux only; on Windows and macOS install Ollama on the host (setup then uses it)"
            [ -e /dev/kfd ] || die 2 "--gpu amd: /dev/kfd not found (amdgpu/ROCm driver missing?)"
            overlay_gpu="compose.amd.yml"
            render_gid="$(getent group render | cut -d: -f3 || true)"
            video_gid="$(getent group video | cut -d: -f3 || true)"; video_gid="${video_gid:-44}"
            match "$render_gid" '^[0-9]{1,10}$' || die 2 "--gpu amd: cannot read the host render group id (getent group render)" ;;
        none) ;;
    esac
fi

# Hardware profile (measured in the GPU optimization work, PR #496; decided by Pheonix 2026-11-15): one choice that sets the coding
# model, the context per task, answer slots, flash attention, the KV cache type and an optional embedding model.
# auto picks from the largest GPU memory the chosen Ollama can use, or from total memory on unified-memory Macs.
# SECURITY: every value comes from the fixed table below, never from outside input; hardware facts are read from
# nvidia-smi, sysfs, sysctl or a fixed PowerShell query and reduced to digits before use (CWE-20, CWE-78).
# vram_gb / ram_gb: whole GB, 0 when unknown.
digits() { printf '%s' "$1" | tr -cd '0-9' | cut -c1-8; }
detect_vram_gb() {
    local best=0 v f
    if command -v nvidia-smi >/dev/null 2>&1; then
        for v in $(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | tr -cd '0-9\n'); do
            v=$(( (v + 512) / 1024 )); [ "$v" -gt "$best" ] && best=$v
        done
    fi
    if [ "$os" = Linux ]; then
        for f in /sys/class/drm/card*/device/mem_info_vram_total; do
            [ -r "$f" ] || continue
            v="$(digits "$(cat "$f" 2>/dev/null)")"; [ -n "$v" ] || continue
            v=$(( v / 1073741824 )); [ "$v" -gt "$best" ] && best=$v
        done
    fi
    if [ "$win" = 1 ] && command -v powershell.exe >/dev/null 2>&1; then
        # Display adapters' memory from the registry (AdapterRAM stops at 4 GB). Fixed query, no outside input.
        v="$(digits "$(powershell.exe -NoProfile -NonInteractive -Command '$m=0; Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}" -ErrorAction SilentlyContinue | ForEach-Object { $q=(Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue)."HardwareInformation.qwMemorySize"; if ($q -gt $m) { $m=$q } }; [math]::Round($m/1GB)' 2>/dev/null)")"
        [ -n "$v" ] && [ "$v" -gt "$best" ] && best=$v
    fi
    printf '%s' "$best"
}
detect_ram_gb() {
    local v=""
    case "$os" in
        Darwin) v="$(digits "$(sysctl -n hw.memsize 2>/dev/null)")"; [ -n "$v" ] && v=$(( v / 1073741824 )) ;;
        Linux) v="$(digits "$(sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\).*/\1/p' /proc/meminfo 2>/dev/null)")"; [ -n "$v" ] && v=$(( v / 1048576 )) ;;
        *) [ "$win" = 1 ] && command -v powershell.exe >/dev/null 2>&1 \
               && v="$(digits "$(powershell.exe -NoProfile -NonInteractive -Command '[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB)' 2>/dev/null)")" ;;
    esac
    printf '%s' "${v:-0}"
}
prof_model="" prof_ctx="" prof_par="" prof_fa="" prof_kv="" prof_embed="" prof_mem="" profile_from=""
if [ "$role" != gateway ] && [ "$mock" = 0 ]; then
    unified=0; [ "$os" = Darwin ] && [ "$(uname -m)" = arm64 ] && unified=1
    ram_gb="$(detect_ram_gb)"
    # A GPU counts only when the chosen Ollama can use it: the host Ollama sees every GPU; the bundled one only
    # an NVIDIA or AMD GPU passed in by the overlay.
    vram_gb=0
    if [ "$ollama" = host ] || [ -n "$overlay_gpu" ]; then vram_gb="$(detect_vram_gb)"; fi
    if [ "$hardware" = auto ]; then
        profile_from="picked by setup"
        if [ "$unified" = 1 ] && [ "$ollama" = host ]; then
            if [ "$ram_gb" -ge 128 ]; then hardware=unified-128
            elif [ "$ram_gb" -ge 64 ]; then hardware=unified-64
            elif [ "$ram_gb" -ge 16 ]; then hardware=gpu-small
            else hardware=cpu; fi
        elif [ "$vram_gb" -ge 16 ]; then hardware=gpu-large
        elif [ "$vram_gb" -ge 8 ]; then hardware=gpu-small
        else hardware=cpu; fi
    else
        profile_from="chosen with --hardware"
    fi
    # model | context per task | answer slots | flash attention | KV cache | embedding model | bundled Ollama memory (GB)
    case "$hardware" in
        cpu)         prof_model="qwen2.5-coder:7b" prof_ctx=8192  prof_par=2 prof_fa=""  prof_kv=""     prof_embed=""                 prof_mem=10 ;;
        gpu-small)   prof_model="qwen2.5-coder:7b" prof_ctx=16384 prof_par=2 prof_fa=1   prof_kv=q8_0   prof_embed=""                 prof_mem=10 ;;
        gpu-large)   prof_model="qwen2.5-coder:7b" prof_ctx=16384 prof_par=2 prof_fa=1   prof_kv=q8_0   prof_embed="embeddinggemma:latest" prof_mem=12 ;;
        unified-64)  prof_model="qwen3-coder:30b"  prof_ctx=32768 prof_par=2 prof_fa=1   prof_kv=q8_0   prof_embed="embeddinggemma:latest" prof_mem=32 ;;
        unified-128) prof_model="qwen3-coder-next:q4_K_M" prof_ctx=32768 prof_par=2 prof_fa=1 prof_kv=q8_0 prof_embed="qwen3-embedding:8b" prof_mem=64 ;;
    esac
    # unified-128 falls back to qwen3-coder:30b when memory is short (the 52 GB model plus context needs 128 GB)
    # or when the host Ollama has the fallback but not the large model.
    if [ "$hardware" = unified-128 ] && [ "$models_set" = 0 ]; then
        fb=""
        if [ "$ram_gb" -gt 0 ] && [ "$ram_gb" -lt 128 ]; then fb="only ${ram_gb} GB of memory"
        elif [ "$ollama" = host ] && [ -n "$host_url" ]; then
            tags="$(curl -fsS -m 5 "$host_url/api/tags" 2>/dev/null || true)"
            case "$tags" in *'"qwen3-coder-next:q4_K_M"'*) ;; *'"qwen3-coder:30b"'*) fb="the host Ollama has qwen3-coder:30b but not qwen3-coder-next:q4_K_M" ;; esac
        fi
        [ -n "$fb" ] && { prof_model="qwen3-coder:30b"; echo "setup: hardware profile unified-128: using qwen3-coder:30b ($fb)"; }
    fi
    # --models wins over the profile's model; the embedding model is added only with the own gateway, whose
    # context pool uses it (a remote gateway chooses its own).
    [ "$models_set" = 0 ] && models="$prof_model"
    [ "$mode" = local ] || prof_embed=""
    if [ -n "$prof_embed" ]; then
        case ",$models," in *",$prof_embed,"*) ;; *) models="$models,$prof_embed" ;; esac
    fi
    echo "setup: hardware profile $hardware ($profile_from; GPU memory ${vram_gb} GB, memory ${ram_gb} GB): model ${models}, context ${prof_ctx} per task, ${prof_par} at once${prof_fa:+, flash attention}${prof_kv:+, KV cache $prof_kv}"
    case "$hardware" in unified-*) echo "setup: the unified-memory profiles are experimental" ;; esac
    if [ "$ollama" = host ] && [ "$apply_ollama" = 0 ]; then
        echo "setup: your own Ollama keeps its settings. For this profile set: OLLAMA_NUM_PARALLEL=$prof_par${prof_fa:+ OLLAMA_FLASH_ATTENTION=$prof_fa}${prof_kv:+ OLLAMA_KV_CACHE_TYPE=$prof_kv}"
        echo "setup:   (or let setup do it with --apply-ollama-settings; the context per task is set through ollama-guard either way)"
    fi
fi
# Every model name as Ollama stores it (name:tag; no tag = :latest). The node, the gateway and /api/ps compare names
# exactly, so "embeddinggemma" in the node's list never matched the loaded "embeddinggemma:latest" and the model was
# never served (PC run rs4, 2026-11-15). Duplicates are dropped.
# SECURITY: the names already passed the allow-list above (CWE-20); only ":latest" is appended, never outside text.
norm_models=""
for m in $(printf '%s' "$models" | tr ',' ' '); do
    case "$m" in *:*) ;; *) m="$m:latest" ;; esac
    case ",$norm_models," in *",$m,"*) ;; *) norm_models="${norm_models:+$norm_models,}$m" ;; esac
done
models="$norm_models"
# Host Ollama checks (version, models, listening address) after the profile chose the models.
[ "$ollama" = host ] && check_host_ollama

# Workspaces run behind the same broker as compose tests, so --spaces turns it on.
[ "$spaces" = 0 ] || docker_tests=1
# Compose tests: the broker needs a Linux engine (Docker Desktop's counts) that has the fix of CVE-2024-29018.
# SECURITY: checked before anything is written; the broker checks the engine again at every start (fail closed).
if [ "$docker_tests" = 1 ]; then
    engine_os="" engine_ver=""
    read -r engine_os engine_ver <<EOT || true
$(${ctr_cmd} version --format '{{.Server.Os}} {{.Server.Version}}' 2>/dev/null || true)
EOT
    # The broker talks to Docker Engine's API and its CVE-2024-29018 check reads Docker's version: Docker only for now.
    [ "$engine_flavor" = docker ] || die 2 "--docker-tests needs Docker (the compose broker is not tested on Podman yet); run with --engine docker"
    [ "$engine_os" = linux ] || die 2 "--docker-tests needs a Linux Docker engine (Docker Desktop in Linux containers mode counts)"
    engine_major="${engine_ver%%.*}"
    case "$engine_major" in '' | *[!0-9]*) engine_major=0 ;; esac
    [ "$engine_major" -ge 26 ] || die 2 "--docker-tests needs Docker Engine 26 or newer (older engines let an internal network resolve outside names, CVE-2024-29018)"
fi

# The "with Windows" release: KVM, checked where the VM will run (on Docker Desktop that is Docker's own VM, not
# the Windows host). SECURITY: checked before anything is written, in a throw-away container with no network, no
# capabilities, no privilege gain and a read-only root; only /dev/kvm is passed in (NIST AC-6). The check runs in
# the stack's small probe image (p2p-ai/ollama-guard:dev, which setup needs anyway), so a machine without KVM stops
# before the 1 GB Windows VM image is downloaded (PC run rd29, 2026-11-12). It runs as UID 0 like dockur does, so
# the device's owner permissions are tested the way the VM will use them.
windows_image="p2p-ai/windows-vm:dev"
kvm_image="p2p-ai/ollama-guard:dev"
kvm_help="Turn on virtualization (Intel VT-x or AMD-V/SVM) in the firmware. Linux: load the kvm module (kvm_intel or kvm_amd) and let your user use /dev/kvm. Windows 11 with Docker Desktop: Docker's WSL 2 engine must expose /dev/kvm (nested virtualization; make sure 'nestedVirtualization' is not false in %UserProfile%\\.wslconfig, then run 'wsl --shutdown' and restart Docker Desktop); not every Windows 11 machine does. Windows 10, macOS and Docker Desktop on Linux cannot give containers KVM: use the standard release or a Linux host with KVM. See docs/features/volunteer-windows-vm.md"
# --windows-auto: a reason the VM cannot run here ends the Windows part, not setup. SECURITY: only the VM is left out;
# every other check still fails closed (NIST SI-10). The line "setup: windows-skipped: <code>" is read by the app to
# show its "Turn on virtualization" steps; <code> is one of kvm-missing, kvm-unwritable, kvm-nocpu, engine, memory.
windows_skip() {
    [ "$windows_auto" = 1 ] || die 2 "$2"
    echo "setup: windows-skipped: $1"
    echo "setup: the Windows VM is left out on this computer: $2"
    windows=0
}
if [ "$windows" = 1 ]; then
    engine_os="$(${ctr_cmd} version --format '{{.Server.Os}}' 2>/dev/null || true)"
    [ "$engine_os" = linux ] || windows_skip engine "--windows needs a Linux Docker engine (Docker Desktop in Linux containers mode counts)"
fi
if [ "$windows" = 1 ]; then
    if need_build "$kvm_image"; then
        ${ctr_cmd} build -q -t "$kvm_image" -f "$(hostpath "$here/../Dockerfile.ollama-guard")" "$(hostpath "$here/../..")" >/dev/null \
            || die 4 "building the probe image (p2p-ai/ollama-guard:dev) for the KVM check failed"
    fi
    ${ctr_cmd} image inspect "$kvm_image" >/dev/null 2>&1 || die 3 "--windows: the image p2p-ai/ollama-guard:dev is missing (build it, or leave out --no-build)"
    # The same three tests as dockur's own start: the device exists, it opens for writing, the CPU has VT-x/AMD-V.
    # The open runs in a child shell: a failed redirection on `:` would end the outer shell with no answer.
    kvm_state="$(${ctr_cmd} run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only \
        --user 0:0 --device /dev/kvm --entrypoint /bin/sh "$kvm_image" -c \
        'if [ ! -c /dev/kvm ]; then echo missing; elif ! sh -c ": > /dev/kvm" 2>/dev/null; then echo unwritable; elif ! grep -qwE "vmx|svm" /proc/cpuinfo; then echo nocpu; else echo ok; fi' \
        2>/dev/null || echo missing)"
    case "$kvm_state" in
        ok) echo "setup: KVM is available to containers: the Windows VM can run" ;;
        unwritable) windows_skip kvm-unwritable "--windows: /dev/kvm exists but containers cannot write it. $kvm_help" ;;
        nocpu) windows_skip kvm-nocpu "--windows: the CPU does not show VT-x or AMD-V to Docker (off in the firmware?). $kvm_help" ;;
        *) windows_skip kvm-missing "--windows needs KVM, and this Docker engine has none (/dev/kvm is missing). $kvm_help" ;;
    esac
fi
# Memory before the 1 GB VM image is built: the VM's RAM plus 2 GB for QEMU, and 2 GB for the rest of the stack.
if [ "$windows" = 1 ]; then
    if [ "$engine_flavor" = podman ]; then mem_total="$(${ctr_cmd} info --format '{{.Host.MemTotal}}' 2>/dev/null || true)"
    else mem_total="$(${ctr_cmd} info --format '{{.MemTotal}}' 2>/dev/null || true)"; fi
    case "$mem_total" in '' | *[!0-9]*) mem_total=0 ;; esac
    if [ "$mem_total" -gt 0 ] && [ "$(( mem_total / 1073741824 ))" -lt "$(( windows_ram + 4 ))" ]; then
        windows_skip memory "--windows: Docker has $(( mem_total / 1073741824 )) GB of memory; a $windows_ram GB VM needs $(( windows_ram + 4 )) GB (lower --windows-ram, or give Docker more memory)"
    fi
fi
if [ "$windows" = 1 ]; then
    if need_build "$windows_image"; then
        echo "setup: building the Windows VM image (the first time this downloads dockur/windows, about 1 GB)"
        [ -z "$win_toolkits" ] || echo "setup: with the Windows toolkits $win_toolkits (downloaded now, each checked against its pinned SHA-256)"
        ${ctr_cmd} build -q -t "$windows_image" --build-arg "WINDOWS_TOOLKITS=$win_toolkits" \
            -f "$(hostpath "$here/../Dockerfile.windows-vm")" "$(hostpath "$here/../..")" >/dev/null \
            || die 4 "building the Windows VM image (p2p-ai/windows-vm:dev) failed"
    fi
    [ "$build" = 1 ] || [ -z "$win_toolkits" ] || echo "setup: note: with --no-build the existing VM image is used as it is; the toolkits $win_toolkits are in it only if it was built with them"
    ${ctr_cmd} image inspect "$windows_image" >/dev/null 2>&1 || die 3 "--windows: the image p2p-ai/windows-vm:dev is missing (build it, or leave out --no-build)"
fi

# ---- 2b. Find the gateway once (--join auto, ADR-037 P4) -----------------------------------------
# One discovery round inside the node image: p2pnode --join-pick verifies the signed adverts in --directories, keeps
# open gateways (and with --want-sandbox only those that run tools), probes each with fresh nonces, picks the best by
# the auto-mode rule and prints it as key=value lines. The result is then checked like an operator's --gateway-url
# (check_remote) and the node's relay is locked to that one gateway, as in remote mode.
# SECURITY: the container has no capabilities, a read-only root, no mounts and no secret (there is none: open joins
# carry no token, CWE-522); the config goes in on stdin and holds only allow-listed values (CWE-74). It uses the
# default bridge to reach the public directories; the dialer inside refuses private addresses (CWE-918). Every printed
# value is re-checked here against its exact pattern before use (CWE-20, CWE-93).
if [ "$join" = auto ]; then
    if need_build p2p-ai/node:go; then
        ${ctr_cmd} build -q -t p2p-ai/node:go -f "$(hostpath "$here/../Dockerfile.node.go")" "$(hostpath "$here/../..")" >/dev/null \
            || die 4 "building the node image (p2p-ai/node:go) failed"
    fi
    dirs_json="\"${directories//,/\",\"}\""
    want_json=false; [ "$want_sandbox" = 1 ] && want_json=true
    pick_cfg="{\"node_name\": \"$node_name\", \"discovery\": \"auto\", \"discovery_directories\": [$dirs_json], \"discovery_want_sandbox\": $want_json, \"discovery_probes\": 3, \"ollama_url\": \"http://127.0.0.1:11434\"}"
    echo "setup: looking for an open gateway in $directories (this takes up to a minute)"
    # Rendezvous-only gateways (2026-12-07) are reached by hole punching, which the gateway relay sidecar does with this
    # computer's STUN servers; with --stun off the pick skips them (p2pnode --join-pick without --join-pick-punch).
    pick_flags="--join-pick"; [ -n "$stun_servers" ] && pick_flags="--join-pick --join-pick-punch"
    # shellcheck disable=SC2086 # pick_flags is one of two fixed flag sets above, split on purpose
    pick_out="$(printf '%s\n' "$pick_cfg" | ${ctr_cmd} run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges \
        p2p-ai/node:go --config /dev/stdin $pick_flags)" || die 6 "no open gateway qualified in $directories (none answered, none is open, or --want-sandbox left none)"
    pk_attach="" pk_id="" pk_key="" pk_pin="" pk_relays="" pk_rendezvous="" pk_advert="" pk_ms=""
    while IFS='=' read -r pk_k pk_v; do
        case "$pk_k" in
            attach) pk_attach="$pk_v" ;; gateway_id) pk_id="$pk_v" ;; public_key) pk_key="$pk_v" ;;
            tls_pin) pk_pin="$pk_v" ;; relays) pk_relays="$pk_v" ;; rendezvous) pk_rendezvous="$pk_v" ;; advert_id) pk_advert="$pk_v" ;; median_ms) pk_ms="$pk_v" ;;
            *) die 6 "the gateway pick printed an unexpected line" ;;
        esac
    done <<< "$pick_out"
    match "$pk_attach" "$https_re" && match "$pk_id" "$name_re" && match "$pk_key" "$hex64_re" \
        && match "$pk_advert" '^[0-9a-f]{40}$' && match "$pk_ms" '^[0-9]{1,6}$' \
        && { [ -z "$pk_pin" ] || match "$pk_pin" "$hex64_re"; } && { [ -z "$pk_relays" ] || match "$pk_relays" "$relay_list_re"; } \
        && { [ -z "$pk_rendezvous" ] || match "$pk_rendezvous" "$https_list_re"; } \
        || die 6 "the gateway pick gave values in an unexpected form"
    gateway_url="$pk_attach" gateway_id="$pk_id" pubkey="$pk_key" pin="$pk_pin" gateway_relays="$pk_relays" gateway_rendezvous="$pk_rendezvous"
    # The pin came from the signed advert: trust that certificate by its pin alone (its own CA is unknown here).
    pin_only=0; [ -n "$pin" ] && pin_only=1
    open_join=1
    check_remote
    echo "setup: picked gateway $pk_advert ($pk_ms ms, node port $gateway_url)${pin:+; its certificate is checked against the pin in its signed advert}"
fi

# ---- 2c. More gateways for the same node (--also-join, ADR-039 M1c) ----------------------------------------------
# Each extra upstream comes from a join file (checked by p2pnode --join-check inside the node image, in a container
# with no network, the file on stdin) or from one more discovery pick (as in 2b, with the gateways already chosen on
# the denylist). The values are checked again here with the same patterns as the main gateway's, the relay is locked
# to the exact list of gateways, and setup writes gateway/upstreams.json (no secret) plus one token file per upstream.
# SECURITY: join files are untrusted (CWE-20) and only parsed by the checker; every printed value is re-checked here
# before it reaches a file (CWE-93); a token is captured from the checker's stdout and written only to an owner-only
# secret file, never printed (CWE-532); no gateway twice, so none gets two shares (CWE-770). A gateway or
# Dev-Orchestrator behind NAT (ADR-039 follow-up, 2026-12-07) is reached through its own relays or rendezvous: the
# gateway relay gets one P2P_RELAY_REACH_EXTRA entry per such upstream (id|relays|rendezvous), so one hub's relays are
# never used for another (CWE-441), and the URLs are re-checked here like --gateway-relays (CWE-20, CWE-918).
up_n=0 up_json="" up_ids=" $gateway_id " up_urls=" ${gateway_url%/} " up_adverts=" ${pk_advert:-} " reach_extra=""
declare -a up_tokens=()
if [ "${#also_joins[@]}" -gt 0 ]; then
    if need_build p2p-ai/node:go; then
        ${ctr_cmd} build -q -t p2p-ai/node:go -f "$(hostpath "$here/../Dockerfile.node.go")" "$(hostpath "$here/../..")" >/dev/null \
            || die 4 "building the node image (p2p-ai/node:go) failed"
    fi
    for aj in "${also_joins[@]}"; do
        up_n=$((up_n + 1))
        u_url="" u_id="" u_key="" u_pins="" u_ca="" u_token="" u_pin_only=false u_kind="gateway" u_relays="" u_rv=""
        if [ "$aj" = auto ] || [ "$aj" = auto-orch ]; then
            deny_json=""
            for a in $up_adverts; do deny_json="${deny_json:+$deny_json, }\"$a\""; done
            dirs_json="\"${directories//,/\",\"}\""
            pick_cfg="{\"node_name\": \"$node_name\", \"discovery\": \"auto\", \"discovery_directories\": [$dirs_json], \"discovery_denylist\": [$deny_json], \"discovery_probes\": 3, \"ollama_url\": \"http://127.0.0.1:11434\"}"
            pick_flag="--join-pick" pick_what="open gateway"
            if [ "$aj" = auto-orch ]; then
                # ADR-039 M5: a Dev-Orchestrator with a free place for this node's role, published by a signed-in person.
                pick_cfg="${pick_cfg%\}}, \"role\": \"$node_role\", \"help_dev_orchestrators\": \"auto\"}"
                # ADR-039 follow-up: with the master's root keys only the master-signed verified list counts.
                if [ -n "$master_root_keys" ]; then
                    pick_cfg="${pick_cfg%\}}, \"master_root_keys\": [\"${master_root_keys//,/\",\"}\"]}"
                fi
                pick_flag="--join-pick-orch" pick_what="Dev-Orchestrator with a free place"
            fi
            # A pick reached by hole punching only needs STUN servers on the gateway relay; without them it is skipped.
            pick_punch=""; [ -n "$stun_servers" ] && pick_punch="--join-pick-punch"
            echo "setup: looking for a $pick_what (upstream $((up_n + 1))) in $directories (this takes up to a minute)"
            pick_out="$(printf '%s\n' "$pick_cfg" | ${ctr_cmd} run --rm -i --read-only --cap-drop ALL --security-opt no-new-privileges \
                p2p-ai/node:go --config /dev/stdin "$pick_flag" ${pick_punch:+"$pick_punch"})" || die 6 "--also-join $aj: no other $pick_what qualified in $directories"
            pk_a="" pk_m=""
            while IFS='=' read -r k v; do
                case "$k" in
                    attach) u_url="$v" ;; gateway_id) u_id="$v" ;; public_key) u_key="$v" ;; tls_pin) u_pins="$v" ;;
                    relays) u_relays="$v" ;; rendezvous) u_rv="$v" ;;
                    advert_id) pk_a="$v" ;; median_ms) pk_m="$v" ;;
                    # Only the Dev-Orchestrator pick prints a role, and only this one value (CWE-20).
                    role) [ "$aj" = auto-orch ] && [ "$v" = dev-orchestrator ] || die 6 "the gateway pick printed an unexpected role"
                        u_kind="dev-orchestrator" ;;
                    *) die 6 "the gateway pick printed an unexpected line" ;;
                esac
            done <<< "$pick_out"
            match "$pk_a" '^[0-9a-f]{40}$' && match "$pk_m" '^[0-9]{1,6}$' || die 6 "the gateway pick gave values in an unexpected form"
            [ "$aj" = auto ] || [ "$u_kind" = dev-orchestrator ] || die 6 "the Dev-Orchestrator pick did not name its role"
            up_adverts="$up_adverts$pk_a "
            # The pin came from the signed advert: trust that certificate by its pin alone, as for the main pick.
            [ -n "$u_pins" ] && u_pin_only=true
            echo "setup: picked $( [ "$u_kind" = dev-orchestrator ] && echo Dev-Orchestrator || echo gateway ) $pk_a ($pk_m ms) as upstream up$((up_n + 1))"
        else
            # SECURITY: no network, no capabilities, read-only root, the file only on stdin (CWE-20, NIST SC-7).
            jc_out="$(${ctr_cmd} run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
                p2p-ai/node:go --join-check < "$aj")" || die 2 "--also-join: a join file was refused (the message above names the field)"
            while IFS='=' read -r k v; do
                case "$k" in
                    gateway_url) u_url="$v" ;; gateway_id) u_id="$v" ;; public_key) u_key="$v" ;; tls_pins) u_pins="$v" ;;
                    ca_pem_b64) u_ca="$v" ;; enroll_token) u_token="$v" ;; expires) ;;
                    role) case "$v" in gateway|dev-orchestrator) u_kind="$v" ;; *) die 2 "--also-join: the join file check printed an unexpected role" ;; esac ;;
                    relays) u_relays="$v" ;; rendezvous) u_rv="$v" ;;
                    *) die 2 "the join file check printed an unexpected line" ;;
                esac
            done <<< "$jc_out"
            unset jc_out
            # ADR-039 M4: a Dev-Orchestrator's file. SECURITY: served only with the owner's opt-in
            # (--help-dev-orchestrators, NIST AC-6; the node checks it again). Its slot invitation carries no token
            # (the node signs in at public trust and is measured); any other file needs one (CWE-20).
            if [ "$u_kind" = dev-orchestrator ]; then
                [ "$help_dev" != off ] || die 1 "--also-join: this join file is for a Dev-Orchestrator; add --help-dev-orchestrators ask or auto to allow it"
                [ -z "$u_token" ] || token_ok "$u_token" || die 2 "--also-join: the join file's token has an unexpected form"
            else
                token_ok "$u_token" || die 2 "--also-join: the join file's token has an unexpected form"
            fi
            # SECURITY: base64 characters only and at most 22000 of them (CWE-20, CWE-400). The length is checked with
            # ${#...} because a regex bound over RE_DUP_MAX (255) breaks Git Bash and musl (test_shell_regex_bounds.py).
            [ -z "$u_ca" ] || { [ "${#u_ca}" -le 22000 ] && match "$u_ca" '^[A-Za-z0-9+/=]+$'; } \
                || die 2 "--also-join: the join file's CA has an unexpected form"
        fi
        u_url="${u_url%/}"
        match "$u_url" "$https_re" && match "$u_id" "$name_re" && match "$u_key" "$hex64_re" \
            && { [ -z "$u_pins" ] || match "$u_pins" "$pin_list_re"; } || die 2 "--also-join: gateway $((up_n + 1)) has values in an unexpected form"
        case "$up_ids" in *" $u_id "*) die 2 "--also-join: gateway $u_id is listed twice (or is the main gateway)" ;; esac
        case "$up_urls" in *" $u_url "*) die 2 "--also-join: $u_url is listed twice (or is the main gateway)" ;; esac
        up_ids="$up_ids$u_id " up_urls="$up_urls$u_url "
        u_host="${u_url#https://}"
        case "$u_host" in *:*) u_target="$u_host" ;; *) u_target="$u_host:443" ;; esac
        u_name="${u_target%:*}"
        if match "$u_name" "$reach_name_re"; then
            # Behind NAT: reached through its own relays, or by hole punching through its rendezvous services.
            [ -n "$u_relays$u_rv" ] || die 2 "--also-join: gateway $((up_n + 1)) is behind NAT but names no relay or rendezvous service"
            [ -z "$u_relays" ] || match "$u_relays" "$relay_list_re" || die 2 "--also-join: gateway $((up_n + 1)) has relays in an unexpected form"
            [ -z "$u_rv" ] || match "$u_rv" "$https_list_re" || die 2 "--also-join: gateway $((up_n + 1)) has rendezvous services in an unexpected form"
            for r in ${u_relays//,/ }; do
                match "$r" "$relay_url_re" || die 2 "--also-join: gateway $((up_n + 1)) has a relay in an unexpected form"
                r_host="${r#https://}"; r_host="${r_host%%/*}"
                match "${r_host%:*}" "$reach_name_re" && die 2 "--also-join: a relay cannot be a relay name"
            done
            # SECURITY: without a relay the relay container learns its public address only from STUN (fail closed).
            [ -n "$u_relays" ] || [ -n "$stun_servers" ] \
                || die 1 "--also-join: gateway $((up_n + 1)) is reachable only by rendezvous; it needs STUN servers (--stun public or --stun-servers)"
            [ "$gateway_on_lan" = 0 ] || die 1 "--gateway-on-lan does not apply to a gateway reached through relays"
            reach_extra="${reach_extra:+$reach_extra;}${u_name%%.*}|$u_relays|$u_rv"
        fi
        if match "$u_name" '^(127\.|169\.254\.|0\.)' || [ "$u_name" = localhost ]; then
            die 2 "--also-join: a loopback or link-local gateway cannot be reached from the stack"
        fi
        if [ "$gateway_on_lan" = 0 ] && match "$u_name" '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)'; then
            die 2 "--also-join: gateway $u_id has a private address; add --gateway-on-lan if it really is on your LAN"
        fi
        # The relay's exact list grows by this one target (P2P_RELAY_TARGETS, at most 8 with the main gateway).
        relay_target="$relay_target,$u_target"
        up_tokens[$up_n]="$u_token"
        u_tls="\"pin_sha256\": \"$u_pins\""
        [ "$u_pin_only" = true ] && u_tls="$u_tls, \"pin_only\": true"
        if [ -n "$u_ca" ]; then u_tls="$u_tls, \"ca_file\": \"/gateway/upstream-up$((up_n + 1))-ca.pem\""; fi
        [ -n "$u_pins$u_ca" ] || u_tls=""
        u_tok=""; [ -n "$u_token" ] && u_tok=", \"enroll_token_file\": \"/run/secrets/upstream_token_$up_n\""
        up_json="${up_json:+$up_json,
}  {\"name\": \"up$((up_n + 1))\", \"kind\": \"$u_kind\", \"gateway_url\": \"$u_url\", \"gateway_id\": \"$u_id\", \"gateway_public_key_hex\": \"$u_key\"$u_tok, \"gateway_proxy\": \"http://gateway-relay:3128\", \"tls\": {$u_tls}}"
        # The CA (public) is kept for section 3; decoded and checked to be one certificate there.
        declare "up_ca_$up_n=$u_ca"
        unset u_token
    done
fi

# ---- 3. Files ------------------------------------------------------------------------------------
cd "$here"
for f in .env secrets gateway tls; do
    if [ -e "$f" ] && [ "$force" = 0 ]; then die 2 "$f exists (use --force to replace it, or remove it deliberately)"; fi
done
# The Windows VM's admin password is set at install time, inside the VM. --force must not leave an installed VM
# with a password file that no longer matches it, so the existing file is carried over (never printed, CWE-532).
keep_windows_password=""
if [ "$force" = 1 ] && [ -f secrets/windows_password ]; then keep_windows_password="$(tr -d '\r\n' < secrets/windows_password)"; fi
# The website's data key encrypts the gateway keys it keeps for people, and its first admin already exists in its
# database with this password: --force carries both over, or the stored keys could not be read again (never printed).
keep_website_data_key="" keep_website_password=""
# The accounts key turns each account into its own user key on this gateway: a new key would give every account a new,
# empty key, so --force carries it over too (never printed).
keep_accounts_key=""
if [ "$force" = 1 ] && [ -f secrets/accounts_key ]; then keep_accounts_key="$(tr -d '\r\n' < secrets/accounts_key)"; fi
# The NEXUS Engine token (--nexus): carried over so a proxy and a node that were not recreated still agree (never printed).
keep_nexus=""
if [ "$force" = 1 ] && [ -f secrets/nexus_token ]; then keep_nexus="$(tr -d '\r\n' < secrets/nexus_token)"; fi
if [ "$force" = 1 ] && [ -f secrets/website_data_key ]; then keep_website_data_key="$(tr -d '\r\n' < secrets/website_data_key)"; fi
if [ "$force" = 1 ] && [ -f secrets/website_admin_password ]; then keep_website_password="$(tr -d '\r\n' < secrets/website_admin_password)"; fi
# The relay key's volume name (setup.sh --relay) is carried over the same way: it fixes the gateway's relay name,
# which nodes and their join files use.
keep_reach_volume="" keep_gwtools_volume=""
if [ -f .env ]; then keep_reach_volume="$(sed -n 's/^P2P_REACH_KEY_VOLUME=//p' .env | head -n 1)"; fi
keep_relay_volume=""
if [ -f .env ]; then keep_relay_volume="$(sed -n 's/^P2P_RELAY_OFFER_VOLUME=//p' .env | head -n 1)"; fi
# The gateway tools node's key volume (--gateway-sandbox tools-node), kept for the same reason.
if [ -f .env ]; then keep_gwtools_volume="$(sed -n 's/^P2P_GATEWAY_TOOLS_VOLUME=//p' .env | head -n 1)"; fi
if [ "$force" = 1 ]; then
    # A running stack keeps the certificate, keys and secrets it read at start, and `up` does not recreate a
    # container whose settings did not change, so new files would sit beside old containers (the gateway
    # would serve the old certificate). Stop the old stack first, while its .env still names its files.
    # Volumes stay (the downloaded model, node and gateway data). SECURITY: no half-old, half-new trust state.
    if [ -e .env ] && ${ctr_cmd} compose ps -q 2>/dev/null | grep -q .; then
        echo "setup: --force: stopping the running stack before replacing its files"
        ${ctr_cmd} compose down --remove-orphans >/dev/null 2>&1 || die 4 "could not stop the running stack"
    fi
    rm -rf secrets gateway tls .env
fi
# set_mode MODE PATH: apply a POSIX mode. On Linux and macOS a failure stops setup (fail closed, CWE-732).
# SECURITY-WARNING: Git Bash on NTFS (Windows) cannot apply POSIX modes, and `mkdir -m` there fails with
# "cannot change permissions" (found by the PC run rd11, 2026-11-12). On Windows the folders keep the NTFS
# permissions they inherit from deploy/volunteer, which under the user's own profile already shuts out other
# users; keep the checkout there. TODO(security): restrict secrets/ and tls/ with icacls in setup.ps1.
set_mode() {
    if [ "$win" = 1 ]; then chmod "$1" "$2" 2>/dev/null || true; else chmod "$1" "$2"; fi
}
# make_dir MODE DIR: a new folder with MODE (see set_mode). On Linux the mode is set at creation (mkdir -m),
# so the folder is never readable by others, not even for a moment (CWE-367).
make_dir() {
    if [ "$win" = 1 ]; then mkdir "$2" && set_mode "$1" "$2"; else mkdir -m "$1" "$2"; fi
}
make_dir 700 secrets
make_dir 755 gateway

# write_file PATH MODE: stdin to PATH through a temporary file and a rename (CWE-367).
write_file() { local tmp; tmp="$(mktemp "$1.XXXXXX")"; cat > "$tmp"; set_mode "$2" "$tmp"; mv -f "$tmp" "$1"; }
# A secret from the OS CSPRNG: 32 random bytes, URL-safe base64 (same strength as generate_env.py).
new_secret() { head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; }

# SECURITY: the secret files are 0644 inside the 0700 secrets/ folder: Compose bind-mounts them into
# containers whose user (UID 10001) is not the host owner; the folder is the host-side control (CWE-732).
if [ "$windows" = 1 ]; then
    # SECURITY: 32 random bytes as URL-safe base64 (43 characters), the entry wrapper's allow-list (CWE-521, CWE-522).
    if [ -n "$keep_windows_password" ]; then printf '%s' "$keep_windows_password" | write_file secrets/windows_password 644
    else new_secret | write_file secrets/windows_password 644; fi
fi
unset keep_windows_password
if [ "$website" = 1 ]; then
    # SECURITY: 32 bytes from the CSPRNG each, URL-safe base64 (the website accepts it as its data key); files
    # 0644 inside the 0700 secrets/ folder like the others (CWE-330, CWE-732).
    if [ -n "$keep_website_data_key" ]; then printf '%s' "$keep_website_data_key" | write_file secrets/website_data_key 644
    else new_secret | write_file secrets/website_data_key 644; fi
    if [ -n "$keep_website_password" ]; then printf '%s' "$keep_website_password" | write_file secrets/website_admin_password 644
    else new_secret | write_file secrets/website_admin_password 644; fi
fi
unset keep_website_data_key keep_website_password
if [ -n "$accounts_homes" ]; then
    # SECURITY: 32 bytes from the CSPRNG, URL-safe base64 (43 characters, the gateway needs 32 or more); a file
    # mounted as a Compose secret, never in .env (CWE-330, CWE-526, NIST SP 800-57 one key per purpose).
    if [ -n "$keep_accounts_key" ]; then printf '%s' "$keep_accounts_key" | write_file secrets/accounts_key 644
    else new_secret | write_file secrets/accounts_key 644; fi
fi
unset keep_accounts_key
if [ "$nexus" = 1 ]; then
    # SECURITY: the NEXUS Engine profile token, 32 CSPRNG bytes as URL-safe base64 (43 characters; Nexus and the node
    # need 32 or more without spaces), a Compose secret file and never in .env (CWE-330, CWE-526, CWE-798). A valid
    # token from an earlier setup is kept, so a proxy and a node that were not recreated still agree.
    if [ "${#keep_nexus}" -ge 32 ] && [ "${#keep_nexus}" -le 4096 ] && match "$keep_nexus" '^[!-~]+$'; then
        printf '%s' "$keep_nexus" | write_file secrets/nexus_token 644
    else
        new_secret | write_file secrets/nexus_token 644
    fi
fi
unset keep_nexus
if [ "$mode" = local ]; then
    for s in enroll_token admin_key signing_key; do new_secret | write_file "secrets/$s" 644; done
    node_url="https://gateway:8090" pubkey_path="/keys/gateway_public_key_hex" node_ca="/gateway/ca.pem"
else
    if [ "$open_join" = 1 ]; then
        # ADR-037 P4: an open join has no token. The node's token secret stays an empty file, which the entrypoint
        # requires with P2P_NODE_OPEN_JOIN=1 (a file holding anything is refused there, CWE-522).
        : | write_file secrets/enroll_token 644
    else
        if [ "$token_stdin" = 1 ]; then IFS= read -r token || true; else
            [ -f "$token_file" ] || die 2 "--token-file: not a file"; token="$(tr -d '\r\n' < "$token_file")"; fi
        token_ok "$token" || die 2 "the enrollment token must be 16-512 printable characters"
        printf '%s' "$token" | write_file secrets/enroll_token 644
        unset token
    fi
    printf '%s\n' "$pubkey" | write_file gateway/gateway_public_key_hex 644
    node_ca=""
    if [ -n "$ca_file" ]; then write_file gateway/ca.pem 644 < "$ca_file"; node_ca="/gateway/ca.pem"; fi
    node_url="$gateway_url" pubkey_path="/gateway/gateway_public_key_hex"
fi
# ADR-039 M1c: the extra upstreams' files. All seven token files exist whenever --also-join is used (Compose needs
# every declared secret); an unused one, or one for an open join, stays empty and is not named in upstreams.json.
# SECURITY: tokens only into owner-only secrets/ (CWE-522, CWE-532); the CA certificates and upstreams.json are public
# files in gateway/, mounted read-only into the node; each CA must decode to one PEM certificate (NIST SC-12).
if [ "${#also_joins[@]}" -gt 0 ]; then
    for i in 1 2 3 4 5 6 7; do
        printf '%s' "${up_tokens[$i]:-}" | write_file "secrets/upstream_token_$i" 644
        ca_var="up_ca_$i"
        if [ -n "${!ca_var:-}" ]; then
            ca_pem="$(printf '%s' "${!ca_var}" | base64 -d 2>/dev/null)" || die 2 "--also-join: a join file's CA could not be decoded"
            case "$ca_pem" in
                "-----BEGIN CERTIFICATE-----"*"-----END CERTIFICATE-----") ;;
                *) die 2 "--also-join: a join file's CA is not one certificate" ;;
            esac
            [ "$(printf '%s\n' "$ca_pem" | grep -c -- '-----BEGIN')" = 1 ] || die 2 "--also-join: a join file's CA is not one certificate"
            printf '%s\n' "$ca_pem" | write_file "gateway/upstream-up$((i + 1))-ca.pem" 644
        fi
    done
    unset up_tokens
    printf '[\n%s\n]\n' "$up_json" | write_file gateway/upstreams.json 644
fi

# ---- 4. Compose files, profiles and settings ----------------------------------------------------
files="compose.yml" profiles=""
# Podman: its tmpfs owner option differs from Docker's (compose.podman.yml).
[ "$engine_flavor" = podman ] && files="$files:compose.podman.yml"
add_profile() { profiles="${profiles:+$profiles,}$1"; }
[ "$mode" = remote ] && files="$files:compose.remote-gateway.yml"
# ADR-039 M1c: more gateways for the same node (the node reads gateway/upstreams.json; the relay already has the list).
[ "${#also_joins[@]}" -gt 0 ] && files="$files:compose.upstreams.yml"
[ -n "$relay$rendezvous" ] && [ "$mode" = local ] && files="$files:compose.reach-gateway.yml"
# Volunteer relay offer (setup.sh --offer-relay PORT, 2026-12-07): carries other gateways behind NAT.
[ -n "$offer_relay" ] && files="$files:compose.reach-relay.yml"
[ "$mode" = local ] && add_profile gateway
# The gateway role runs no node: P2P_NODE_SCALE=0 (compose.yml scale), written to .env below.
node_scale=1; [ "$role" = gateway ] && node_scale=0
case "$ollama" in
    none) ollama_url="" backend_pass="" ;;
    bundled) add_profile ollama; ollama_url="http://ollama:11434"; backend_pass="ollama:11434"
        [ -n "$overlay_gpu" ] && files="$files:$overlay_gpu" ;;
    host) add_profile host-ollama; ollama_url="http://ollama-guard:11434"; backend_pass="ollama-guard:11434" ;;
    mock) files="$files:compose.mock-ollama.yml"; ollama_url="http://ollama-mock:11434"; backend_pass="ollama-mock:11434" ;;
esac
sandbox_socket="" toolkit=""
if [ "$linux" != off ]; then
    add_profile linux; sandbox_socket="/run/p2p-sandbox/sandbox.sock"
    [ "$linux" = base ] || toolkit="$linux"
fi
web_socket="" web_pass=""
if [ "$web" != off ]; then add_profile web; web_socket="/run/p2p-web/web.sock"; web_pass="egress:3128"; fi
[ "$browser" = 1 ] && files="$files:compose.browser.yml"
[ "$website" = 1 ] && files="$files:compose.website.yml"
[ "$tracing" = 1 ] && files="$files:compose.tracing.yml"
[ "$nexus" = 1 ] && files="$files:compose.nexus.yml"
[ "$split_model" = 1 ] && files="$files:compose.split.yml"
[ -n "$accounts_homes" ] && files="$files:compose.accounts.yml"
broker_lines=""
if [ "$docker_tests" = 1 ]; then
    files="$files:compose.docker-tests.yml"; add_profile docker-tests
    broker_image="p2p-ai/compose-broker:dev"
    if need_build "$broker_image"; then
        ${ctr_cmd} build -q -t "$broker_image" -f "$(hostpath "$here/../Dockerfile.compose-broker")" "$(hostpath "$here/../..")" >/dev/null \
            || die 4 "building the compose broker (p2p-ai/compose-broker:dev) failed"
    fi
    ${ctr_cmd} image inspect "$broker_image" >/dev/null 2>&1 || die 3 "--docker-tests: the image p2p-ai/compose-broker:dev is missing (build it, or leave out --no-build)"
    # The group that may open the engine socket, read where the broker will run: on Docker Desktop it exists only
    # inside Docker's VM (it is 0 there). SECURITY: a throw-away broker container with no network, no capabilities,
    # a read-only root and the socket mounted read-only; --socket-gid only stats the socket (CWE-250, NIST AC-6).
    sock_gid="$(${ctr_cmd} run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --user 10007:10007 --mount type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock,readonly \
        "$broker_image" --socket-gid 2>/dev/null || true)"
    match "$sock_gid" '^[0-9]{1,10}$' || die 4 "--docker-tests: could not read the Docker socket's group (p2pcompose --socket-gid)"
    broker_lines="# Compose tests (setup.sh --docker-tests; docs/features/compose-broker.md): the broker's group for the
# engine socket, read by p2pcompose --socket-gid.
P2P_DOCKER_SOCKET_GID=$sock_gid
P2P_COMPOSE_BROKER_IMAGE=$broker_image"
    if [ "$spaces" != 0 ]; then
        vm_image=""
        if [ "$spaces_vm" = 1 ]; then
            vm_image="p2p-ai/space-vm:dev"
            if need_build "$vm_image"; then
                ${ctr_cmd} build -q -t "$vm_image" -f "$(hostpath "$here/../vm/Dockerfile")" "$(hostpath "$here/../vm")" >/dev/null \
                    || die 4 "building the image for virtual machines ($vm_image) failed; leave out --spaces-vm to go on without it"
            fi
            ${ctr_cmd} image inspect "$vm_image" >/dev/null 2>&1 || die 3 "--spaces-vm: the image $vm_image is missing (build it, or leave out --no-build)"
        fi
        # SECURITY: only what the owner chose is offered; sizes and times keep the broker's own limits until the owner
        # changes P2P_COMPOSE_SPACES_* here (CWE-770, docs/configuration/volunteer-compose.md).
        broker_lines="$broker_lines
# Workspaces for people (setup.sh --spaces; docs/features/peer-spaces.md).
P2P_COMPOSE_SPACES=$spaces
P2P_COMPOSE_SPACES_RELAY_IMAGE=$broker_image
P2P_COMPOSE_SPACES_VM_IMAGE=$vm_image
P2P_COMPOSE_BROKER_MEMORY=256m
P2P_COMPOSE_BROKER_PIDS=128"
    fi
fi
[ "$spaces_packages" = 1 ] && files="$files:compose.spaces-packages.yml"
[ "$serve_spaces" = 1 ] && files="$files:compose.spaces.yml"
# Universal sandbox (ADR-035 U2b): its node and runner come from one overlay; a remote gateway adds the relay.
if [ "$universal" = 1 ]; then
    files="$files:compose.universal.yml"; add_profile universal
    [ "$mode" = remote ] && files="$files:compose.universal-remote.yml"
fi
# Offline security lab (ADR-063, EXPERIMENTAL): a no-network lab runner and a second node (compose.lab.yml).
# docs/features/offline-security-lab.md. Local gateway only (guarded above). The broker model is the first of
# --models, a single tag (the node config forbids a comma list and "//").
lab_lines=""
if [ "$offline_lab" = 1 ]; then
    files="$files:compose.lab.yml"; add_profile offline-lab
    lab_infer_model="${models%%,*}"
    lab_lines="# Offline security lab (setup.sh --offline-lab, ADR-063; docs/features/offline-security-lab.md).
P2P_LAB_ENGINES=$lab_engines
P2P_LAB_INFER_MODEL=$lab_infer_model"
fi
# Windows jobs on this computer (--windows-jobs codex-elevated, ADR-036/037): a second node whose runner is the host's
# p2psandbox.exe, through the bridge in compose.windows-host.yml; a remote gateway adds the relay.
# The gateway's own sandbox (--gateway-sandbox, ADR-037 P3): a Linux runner from compose.gateway-sandbox.yml and a
# tools node: local (P3b) is built into the gateway (compose.gateway-sandbox-local.yml, GATEWAY_SANDBOX=local), which
# makes the node's key in its own data volume and lists the peer id itself; tools-node (P3a) is a second container
# (compose.gateway-sandbox-node.yml). The gateway knows that node by peer id, so its key is made now with p2pnode --keygen in
# its own named volume (kept across --force, like the relay key) and the id goes to GATEWAY_LOCAL_TOOL_PEERS.
# SECURITY: the key is made and read only inside the node image, with no network, no capabilities and a read-only
# root; the host never holds it and only the public peer id is printed (NIST SC-12, CWE-732). No outside input
# reaches the command (CWE-78).
gwtools_lines="" local_tool_peers=""
if [ "$gateway_sandbox" = local ]; then
    files="$files:compose.gateway-sandbox.yml:compose.gateway-sandbox-local.yml"; add_profile gateway-sandbox
    gwtools_lines="# The gateway's own sandbox (setup.sh --gateway-sandbox local, ADR-037 P3b): a tools node built into the gateway.
P2P_GATEWAY_SANDBOX=$gateway_sandbox"
fi
if [ "$gateway_sandbox" = tools-node ]; then
    files="$files:compose.gateway-sandbox.yml:compose.gateway-sandbox-node.yml"; add_profile gateway-sandbox
    gwtools_volume="$keep_gwtools_volume"
    match "$gwtools_volume" "$gwtools_volume_re" || gwtools_volume="p2p-gateway-tools-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
    if need_build p2p-ai/node:go; then
        ${ctr_cmd} build -q -t p2p-ai/node:go -f "$(hostpath "$here/../Dockerfile.node.go")" "$(hostpath "$here/../..")" >/dev/null \
            || die 4 "building the node image (p2p-ai/node:go) failed"
    fi
    local_tool_peers="$(${ctr_cmd} run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --mount "type=volume,source=$gwtools_volume,target=/data" p2p-ai/node:go --keygen /data/node-go.key 2>/dev/null \
        | sed -n 1p)" || die 4 "creating the gateway tools node's key failed"
    match "$local_tool_peers" '^[0-9a-f]{40}$' || die 4 "the gateway tools node's key gave no peer id (p2pnode --keygen)"
    gwtools_lines="# The gateway's own tools node (setup.sh --gateway-sandbox tools-node, ADR-037 P3): its key volume, kept across
# --force because its peer id is the one in GATEWAY_LOCAL_TOOL_PEERS.
P2P_GATEWAY_SANDBOX=$gateway_sandbox
P2P_GATEWAY_TOOLS_VOLUME=$gwtools_volume"
fi
winhost_lines=""
if [ "$windows_jobs" = codex-elevated ]; then
    files="$files:compose.windows-host.yml"
    [ "$mode" = remote ] && files="$files:compose.windows-host-remote.yml"
    # The own gateway must accept the runner's isolation host-os (ADR-036), else it treats the winhost node as having
    # no runner (found in the PC click-through, 2026-11-30). A remote gateway's operator decides that themselves.
    [ "$mode" = local ] && files="$files:compose.windows-host-local.yml"
    winhost_lines="# Windows jobs on this computer (setup.sh --windows-jobs codex-elevated). The desktop app starts the runner
# (p2psandbox.exe from winbox-bin/) on 127.0.0.1 at this port; the bridge is its only way in (SECURITY: loopback only).
P2P_WINDOWS_HOST_RUNNER_PORT=7400"
fi
windows_lines="" windows_pass=""
if [ "$windows" = 1 ]; then
    files="$files:compose.windows.yml"; add_profile windows; windows_pass="windows:8006"
    # A remote gateway: the Windows node gets the same relay as p2p-node, nothing more.
    [ "$mode" = remote ] && files="$files:compose.windows-remote.yml"
    windows_lines="# Windows VM (setup.sh --windows; docs/features/volunteer-windows-vm.md). Memory limit = VM RAM + 2 GB.
P2P_WINDOWS_IMAGE=$windows_image
P2P_WINDOWS_VERSION=$windows_version
P2P_WINDOWS_RAM_GB=$windows_ram
P2P_WINDOWS_TOOLKITS=$win_toolkits
P2P_WINDOWS_CPUS=$windows_cpus
P2P_WINDOWS_DISK_GB=$windows_disk
P2P_WINDOWS_MEM_LIMIT_GB=$(( windows_ram + 2 ))
P2P_PROBE_WINDOWS_PASS=$windows_pass"
fi
gw_pass=""; [ "$mode" = local ] && gw_pass="gateway:8090"
relay_lines=""
if [ "$mode" = remote ]; then
    relay_lines="# Gateway relay (remote mode): the node's one way out, to these gateway addresses only (the main one first).
P2P_RELAY_TARGETS=$relay_target
P2P_RELAY_ALLOW_PRIVATE=$gateway_on_lan
# A gateway behind NAT (setup.sh --gateway-relays, ADR-026): its relays; empty = off.
P2P_RELAY_REACH_RELAYS=$gateway_relays
# Its rendezvous services (setup.sh --gateway-rendezvous, phase 3b): a fallback for the punch signaling; empty = off.
P2P_RELAY_REACH_RENDEZVOUS=$gateway_rendezvous
# Extra upstreams behind NAT (setup.sh --also-join, ADR-039 follow-up): ID|RELAYS|RENDEZVOUS per gateway, ';' between.
P2P_RELAY_REACH_EXTRA=$reach_extra"
fi

# A gateway behind NAT (setup.sh --relay, or --rendezvous alone, ADR-026): the connectivity agent's own key, in its own named volume. The
# volume name is kept from an earlier .env, so the relay name (the gateway's address for nodes and in join files)
# survives setup.sh --force. p2preach keygen creates the key once (O_EXCL, 0600, UID 10008) and prints its id.
# SECURITY: the key is made and read only inside the reach image, with no network, no capabilities and a read-only
# root; the host never holds it (NIST SC-12, CWE-732). The command has no outside input (CWE-78).
reach_lines="" reach_name=""
if [ -n "$relay$rendezvous" ] && [ "$mode" = local ]; then
    reach_volume="$keep_reach_volume"
    match "$reach_volume" "$reach_volume_re" || reach_volume="p2p-reach-key-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
    if need_build p2p-ai/reach:dev; then
        ${ctr_cmd} build -q --target reach -t p2p-ai/reach:dev -f "$(hostpath "$here/../Dockerfile.egress")" "$(hostpath "$here/../..")" >/dev/null \
            || die 4 "building the connectivity agent (p2p-ai/reach:dev) failed"
    fi
    reach_out="$(${ctr_cmd} run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --mount "type=volume,source=$reach_volume,target=/key" p2p-ai/reach:dev keygen --out /key/reach-key 2>/dev/null)" \
        || die 4 "creating the connectivity agent's key failed"
    reach_name="$(printf '%s\n' "$reach_out" | sed -n 2p)"
    match "$reach_name" "$reach_name_re" || die 4 "the connectivity agent printed no relay name"
    reach_lines="# Gateway behind NAT (setup.sh --relay or --rendezvous; docs/configuration/volunteer-compose.md): nodes reach this
# gateway as https://\$P2P_REACH_NAME:8090 through the relay, or (P2P_REACH_RELAY empty, rendezvous-only) by hole
# punching only. P2P_REACH_NAME is read by the desktop app for join files.
P2P_REACH_RELAY=$relay
P2P_REACH_KEY_VOLUME=$reach_volume
P2P_REACH_NAME=$reach_name
# Rendezvous services (setup.sh --rendezvous, phase 3b): a fallback for the punch signaling beside the relay, or the
# only signaling without one; empty = relay only.
P2P_REACH_RENDEZVOUS=$rendezvous"
fi

# Volunteer relay offer (setup.sh --offer-relay PORT): the relay's state volume keeps its self-signed certificate, so
# the pinned URL it prints stays the same across setup.sh --force. The volume name is random once, then kept.
# SECURITY: the name is checked against a fixed pattern before use, so a tampered .env cannot inject compose syntax
# (CWE-20); --public-host was checked above to be a public name or address.
relay_offer_lines=""
if [ -n "$offer_relay" ]; then
    relay_volume="$keep_relay_volume"
    match "$relay_volume" "$relay_volume_re" || relay_volume="p2p-relay-state-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
    relay_offer_lines="# Volunteer relay offer (setup.sh --offer-relay; docs/features/volunteer-relay.md): gateways behind NAT use the
# pinned URL in the reach-relay log line 'p2preach relay url=...' with setup.sh --gateway-relays.
P2P_RELAY_OFFER_PORT=$offer_relay
P2P_RELAY_OFFER_NAME=$public_host
P2P_RELAY_OFFER_VOLUME=$relay_volume"
fi

# Addresses the probes must NOT reach: this host's default router and its own LAN address. Best effort;
# the probes also try fixed private, metadata and public addresses (deploy/volunteer/isolation_probe.py).
lan_targets=""
add_lan() { match "$1" '^([0-9]{1,3}\.){3}[0-9]{1,3}$' && lan_targets="${lan_targets:+$lan_targets,}$1:22,$1:80,$1:443,$1:445"; return 0; }
case "$os" in
    Linux) r="$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}' || true)"; add_lan "${r:-x}"
        r="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1); exit}' || true)"; add_lan "${r:-x}" ;;
    Darwin) r="$(route -n get default 2>/dev/null | awk '/gateway:/{print $2; exit}' || true)"; add_lan "${r:-x}" ;;
    *) if [ "$win" = 1 ]; then
           r="$(route print -4 0.0.0.0 2>/dev/null | awk '$1=="0.0.0.0" && $2=="0.0.0.0" {print $3; exit}' || true)"; add_lan "${r:-x}"
       fi ;;
esac

gw_tools=""
if [ "$mode" = local ]; then
    exec_mode="off"; net_tools="off"; ws="false" compose_tests="false"
    if [ "$dev_tools" = 1 ]; then
        ws="true"; [ "$web" != off ] && net_tools="admin"
        # Runs for admin keys when there is an environment to run them in: the Linux sandbox, or the Windows VM's
        # runner behind the Windows node (part 3a). SECURITY: admin keys only, never "all" (NIST AC-6).
        if [ "$linux" != off ] || [ "$windows" = 1 ] || [ "$windows_jobs" = codex-elevated ] || [ "$gateway_sandbox" != off ] || [ "$offline_lab" = 1 ]; then
            exec_mode="admin"
        fi
        # Gateway only: the environments are on the nodes that join, so runs for admin keys go to them.
        [ "$role" = gateway ] && exec_mode="admin"
        # compose_up_test is an exec tool: it needs GATEWAY_EXEC, which --dev-tools sets with a Linux or Windows
        # environment.
        if [ "$docker_tests" = 1 ]; then
            if [ "$exec_mode" != off ]; then compose_tests="true"
            else echo "setup: --docker-tests with --linux off: the own gateway does not offer compose_up_test (it needs GATEWAY_EXEC, which needs a Linux or Windows environment)"
            fi
        fi
    fi
    approval="false" node_bind="127.0.0.1" approvals_file=""
    [ "$serve_nodes" = 1 ] && approval="true" node_bind="0.0.0.0" approvals_file="/data/node-approvals.json"
    # ADR-039 M4: a Dev-Orchestrator's slot nodes are measured instead of approved (see orch_env); its port is open.
    [ "$orch" = 1 ] && approval="false" approvals_file=""
    gw_tools="# Own gateway (docs/configuration/volunteer-compose.md). Developer features: setup.sh --dev-tools.
GATEWAY_WORKSPACE_SYNC=$ws
GATEWAY_WORKSPACE_TOOLS=$ws
GATEWAY_AGENT_RUNS=$ws
GATEWAY_EXEC=$exec_mode
GATEWAY_NET_TOOLS=$net_tools
GATEWAY_COMPOSE_TESTS=$compose_tests
# 127.0.0.1 = only this stack's node attaches; setup.sh --serve-nodes = 0.0.0.0 with approval on.
GATEWAY_NODE_BIND=$node_bind
GATEWAY_NODE_REQUIRE_APPROVAL=$approval
GATEWAY_NODE_APPROVALS_FILE=$approvals_file
# Where tools run (setup.sh --tool-host, ADR-037 P3) and the gateway's own tools node by peer id
# (--gateway-sandbox tools-node; routed at trust private and approved by being listed here).
GATEWAY_TOOL_HOST=$tool_host
GATEWAY_LOCAL_TOOL_PEERS=$local_tool_peers
# Let nodes from the public network join (setup.sh --open-enrollment, ADR-037 P4): tokenless nodes at trust public,
# capped and still behind approval; a signed advert in P2P_DISCOVERY_DIRECTORIES with the certificate's fingerprint.
# The node port carries the probe, so the advert names it for api, attach and probe (the API stays on 127.0.0.1).
GATEWAY_NODE_OPEN_ENROLLMENT=$( [ "$open_enrollment" = 1 ] && echo true || echo false )
GATEWAY_DISCOVERY_ADVERTISE=$( [ "$open_enrollment" = 1 ] && echo on || echo off )
GATEWAY_DISCOVERY_PUBLIC_URL=$( [ "$open_enrollment" = 1 ] && echo "https://$public_host:8090" || : )
GATEWAY_DISCOVERY_ATTACH_URL=$( [ "$open_enrollment" = 1 ] && echo "https://$public_host:8090" || : )
GATEWAY_DISCOVERY_ENROLLMENT=$( [ "$open_enrollment" = 1 ] && echo open || echo closed )
GATEWAY_DISCOVERY_TLS_PIN=$( [ "$open_enrollment" = 1 ] && echo auto || echo off )
P2P_OPEN_ENROLLMENT=$open_enrollment
# NR-18 (setup.sh --operator-issuer/--operator-audience): adverts carry the signed-in operator's "operate" token. The
# refresh token is stored by the desktop app's Sign this gateway in button through the admin API, never in this file.
GATEWAY_DISCOVERY_OPERATOR=$( [ -n "$operator_issuer" ] && echo on || echo off )
GATEWAY_DISCOVERY_OPERATOR_ISSUER=$operator_issuer
GATEWAY_DISCOVERY_OPERATOR_AUDIENCE=$operator_audience
# Hardware profile: the context pool with an embedding model (empty = off).
GATEWAY_CONTEXT_POOL=$( [ -n "$prof_embed" ] && echo true || echo false )
P2P_EMBED_MODEL=$prof_embed
# Code search limits: large (100 to 500 MB repositories) only on the unified-memory profiles, which have the memory
# for it, and only with the pool on (Pheonix, 2026-11-15; the gateway side is PR #496).
GATEWAY_CONTEXT_POOL_SIZE=$( [ -n "$prof_embed" ] && case "$hardware" in unified-*) echo large ;; *) echo standard ;; esac || echo standard )"
    [ -z "$orch_env" ] || gw_tools="$gw_tools
$orch_env"
fi
mcp_path=""; [ "$dev_tools" = 1 ] && mcp_path="/usr/local/bin/node"

# Offline security lab gateway settings (setup.sh --offline-lab, ADR-063): POST /v1/labs on. When --dev-tools is
# off, gw_tools wrote no GATEWAY_EXEC, which the lab needs, so set it here (admin keys only; NIST AC-6, CM-7).
lab_gw_lines=""
if [ "$offline_lab" = 1 ] && [ "$mode" = local ]; then
    lab_gw_lines="# Offline security lab (setup.sh --offline-lab, ADR-063; docs/features/offline-security-lab.md).
GATEWAY_OFFLINE_LAB=on
GATEWAY_OFFLINE_LAB_ENGINES=$lab_engines"
    [ "$dev_tools" = 0 ] && lab_gw_lines="$lab_gw_lines
GATEWAY_EXEC=admin"
fi

write_file .env 644 <<EOF
# deploy/volunteer/.env -- written by setup.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ). No secrets here: they are
# in secrets/. Every setting: docs/configuration/volunteer-compose.md. Re-run setup.sh --force to change it.
COMPOSE_FILE=$files
COMPOSE_PATH_SEPARATOR=:
COMPOSE_PROFILES=$profiles
P2P_NODE_SCALE=$node_scale
P2P_NODE_NAME=$node_name
P2P_GATEWAY_ID=$gateway_id
# The container engine setup used (--engine; docs/features/container-engines.md). Not read by any container: the
# desktop app reads it so Start, Stop and Status run the same engine. Always docker or podman (allow-listed above).
P2P_CONTAINER_ENGINE=$ctr_cmd
# --windows-auto (the app's default): 1 = the Windows VM was asked for "when this computer can run it", whether or
# not it was left out this time. Not read by any container: the desktop app reads it so Replace keeps the choice.
P2P_WINDOWS_AUTO=$windows_auto
# --windows-jobs (ADR-037 P2): vm or codex-elevated. Not read by any container: the desktop app reads it back and
# offers the Codex set up and runner buttons for codex-elevated.
P2P_WINDOWS_JOBS=$windows_jobs
# --node-role (ADR-037 P3): both, models or tools. The node enforces it and reports it to the gateway.
P2P_NODE_ROLE=$node_role
# --serve-public-network (ADR-037 P4): 1 lets the node run requests from the public network; 0 (default) refuses them.
P2P_NODE_SERVE_PUBLIC_NETWORK=$serve_public
# The name nodes reach this gateway by (--public-host; empty unless this machine serves nodes). Not read by any
# container: the desktop app reads it to write join files (https://<this>:8090).
P2P_PUBLIC_HOST=$public_host
P2P_GATEWAY_NODE_URL=$node_url
P2P_GATEWAY_PUBKEY_PATH=$pubkey_path
P2P_NODE_TLS_CA_FILE=$node_ca
P2P_NODE_TLS_PIN_SHA256=$pin
# --join auto (ADR-037 P4): 1 trusts the picked gateway by the pin from its signed advert alone, and 1 joins it without
# a token (open enrollment). P2P_JOIN, P2P_DISCOVERY_DIRECTORIES and P2P_WANT_SANDBOX are read back by the desktop app
# so "Find again" runs the same pick; the gateway reads P2P_DISCOVERY_DIRECTORIES with --open-enrollment.
P2P_NODE_TLS_PIN_ONLY=$pin_only
P2P_NODE_OPEN_JOIN=$open_join
P2P_JOIN=$join
P2P_DISCOVERY_DIRECTORIES=$directories
P2P_WANT_SANDBOX=$want_sandbox
P2P_NODE_OLLAMA_URL=$ollama_url
# NEXUS Engine (setup.sh --nexus, ADR-038 E1b): the pinned nexus-engine commit compose.nexus.yml builds from. Read only
# when compose.nexus.yml is in COMPOSE_FILE.
P2P_NEXUS_REF=$( [ "$nexus" = 1 ] && printf '%s' "$nexus_ref" )
P2P_NODE_MODELS=$models
# Sharing with the P2P-AI master gateway (setup.sh --master, ADR-032): the gateway's GATEWAY_MASTER and the node's
# serve_master. Off = nothing sent to the master, not auto-discoverable, may need port forwarding or a relay.
P2P_MASTER=$master
P2P_MASTER_NODE=$( [ "$master" = on ] && echo 1 || echo 0 )
# The master's root public keys (setup.sh --master-root-keys; empty = the release's built-in keys): the desktop checks
# the signed P2P-AI-Stuns list with them. Public keys, not secrets.
P2P_MASTER_ROOT_KEYS=$master_root_keys
# Universal account sign-in (setup.sh --accounts-homes, ADR-030 A3): the account services this gateway trusts, each
# pinned to its key. Empty = off; compose.accounts.yml reads it only when listed in COMPOSE_FILE.
P2P_ACCOUNTS_HOMES=$accounts_homes
# Hardware profile $hardware (setup.sh --hardware): bundled Ollama settings, or the context per task through ollama-guard.
P2P_HARDWARE_PROFILE=$hardware
P2P_OLLAMA_CONTEXT_LENGTH=$( [ "$ollama" = bundled ] && printf '%s' "$prof_ctx" )
P2P_OLLAMA_NUM_PARALLEL=$( [ "$ollama" = bundled ] && printf '%s' "$prof_par" )
# ADR-048 A7: the node sizes max_concurrent_jobs from the same answer-slot value (1 only with the bundled Ollama and a
# profile value, so a host Ollama or an empty profile leaves the node's own default).
P2P_NODE_CONCURRENCY_FROM_OLLAMA=$( [ "$ollama" = bundled ] && [ -n "$prof_par" ] && printf 1 || printf 0 )
P2P_OLLAMA_FLASH_ATTENTION=$( [ "$ollama" = bundled ] && printf '%s' "$prof_fa" )
P2P_OLLAMA_KV_CACHE_TYPE=$( [ "$ollama" = bundled ] && printf '%s' "$prof_kv" )
P2P_OLLAMA_MEM_GB=${prof_mem:-8}
P2P_HOST_OLLAMA_NUM_CTX=$( [ "$ollama" = host ] && printf '%s' "$prof_ctx" )
P2P_NODE_GPUS=$gpus
P2P_RENDER_GID=$render_gid
P2P_VIDEO_GID=$video_gid
SANDBOX_TOOLKIT=$toolkit
P2P_NODE_SANDBOX_SOCKET=$sandbox_socket
P2P_NODE_WEB_SOCKET=$web_socket
P2P_EGRESS_MODE=${web/off/docs}
P2P_NODE_MCP_NODE_PATH=$mcp_path
# The website (setup.sh --website): its first admin's e-mail; the password is in secrets/website_admin_password.
WEBSITE_ADMIN_EMAIL=$website_email
$gw_tools
$relay_lines
# More gateways for the same node (setup.sh --also-join, ADR-039): how the node shares its slots and the owner's
# Dev-Orchestrator opt-in. Read only when compose.upstreams.yml is in COMPOSE_FILE.
P2P_NODE_UPSTREAM_MODE=$upstream_mode
P2P_NODE_HELP_DEV_ORCHESTRATORS=$help_dev
$reach_lines
$relay_offer_lines
# Split model (setup.sh --split-model): not read by any container. The desktop app reads them back; the split
# helper's own state is in split/state.json and the gateway's pipeline in split-gateway/pipelines.json.
P2P_SPLIT_MODEL_FILE=$split_file
P2P_SPLIT_AT=$( [ "$split_model" = 1 ] && printf '%s' "$split_at" )
P2P_SPLIT_GPUS=$( [ "$split_model" = 1 ] && printf '%s' "$split_gpus" )
P2P_SPLIT_BACKEND=$( [ "$split_model" = 1 ] && printf '%s' "$split_backend" )
# STUN servers (setup.sh --stun-servers, ADR-032 phase 1): asked by the connectivity agent and the desktop app's NAT
# check beside the relays; their operators see this computer's public address. Empty = relays only (--stun off).
# P2P_REACH_STUN_MODE (--stun, ADR-037) is not read by any container: the desktop app reads it back.
P2P_REACH_STUN_MODE=$stun_mode
P2P_REACH_STUN_SERVERS=$stun_servers
$broker_lines
$windows_lines
$winhost_lines
$gwtools_lines
$lab_gw_lines
$lab_lines
# Isolation probes (profile probe): addresses that must stay unreachable, and what each place needs.
P2P_PROBE_MUST_FAIL=$lan_targets
P2P_PROBE_BACKEND_PASS=$backend_pass
P2P_PROBE_GATEWAY_PASS=$gw_pass
P2P_PROBE_WEB_PASS=$web_pass
EOF

# ---- 5. Own gateway: a local CA and the gateway's certificate ------------------------------------
if [ "$mode" = local ]; then
    names="gateway,localhost,127.0.0.1${public_host:+,$public_host}${reach_name:+,$reach_name}"
    if need_build p2p-ai/ingress:dev; then
        ${ctr_cmd} build -q -t p2p-ai/ingress:dev -f "$(hostpath "$here/../Dockerfile.ingress")" "$(hostpath "$here/../..")" >/dev/null \
            || die 4 "building the certificate tool (p2p-ai/ingress:dev) failed"
    fi
    make_dir 700 tls
    # SECURITY: gencert runs with no network, no capabilities and a read-only root; only tls/ is mounted.
    uid="$(id -u)"; gid="$(id -g)"
    # Who the helpers run as: this user's uid:gid (with --userns=keep-id on rootless Podman, the same uid inside).
    # podman machine is the exception: this computer's uid means nothing in the VM (Git Bash on Windows reports one
    # made from the Windows account, such as 197609, which the VM cannot map: "doesn't map UID 197609", PC run
    # 2026-11-22), so the helper keeps the image's own non-root user; the shared drive gives every file to the VM's
    # user anyway. SECURITY: never root (NIST AC-6).
    helper_user="--user=$uid:$gid"
    [ "$engine_vm" = 1 ] && helper_user=""
    ${ctr_cmd} run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges ${engine_userns} ${helper_user} \
        --mount "type=bind,source=$(hostpath "$here/tls"),target=/certs" \
        --entrypoint /usr/local/bin/ingress p2p-ai/ingress:dev gencert --dir /certs --names "$names" --days 365 >/dev/null \
        || die 4 "creating the gateway certificate failed"
    # The gateway runs as UID 10001, not this user: it must read the server key. tls/ stays 0700 (only this
    # user gets in on the host); the CA key stays 0600 and is never mounted (NIST SC-12, CWE-522).
    # The modes are set inside a container, by the user that made the files, not by a host chmod: Docker
    # Desktop for Windows keeps the Linux modes of files a container writes in the shared folder's own
    # metadata, which chmod in Git Bash (NTFS) does not change, so the gateway met a 0600 key it could not read
    # (PC run rd14, 2026-11-12). On Linux this is the same as a host chmod.
    # SECURITY: same image and limits as gencert above (no network, no capabilities, read-only root, this
    # user); the command is a fixed string with no outside input (CWE-78); only tls/ is mounted.
    ${ctr_cmd} run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges ${engine_userns} ${helper_user} \
        --mount "type=bind,source=$(hostpath "$here/tls"),target=/certs" \
        --entrypoint /bin/sh p2p-ai/ingress:dev -c 'chmod 755 /certs/server && chmod 644 /certs/server/tls.key' \
        || { [ "$engine_vm" = 1 ] && ${ctr_cmd} run --rm --network none --read-only --cap-drop ALL \
                --security-opt no-new-privileges ${engine_userns} \
                --mount "type=bind,source=$(hostpath "$here/tls"),target=/certs,readonly" --entrypoint /bin/sh \
                p2p-ai/ingress:dev -c '[ "$(stat -c %A /certs/server/tls.key | cut -c8)" = r ]'; } \
        || die 4 "setting the modes of the gateway certificate files failed"
    # SECURITY-WARNING: podman machine shares a host drive without Linux modes (every file reads 0777 in the VM and
    # chmod is refused; PC run 2026-11-22). The gateway can then read its key without the chmod above, which is all
    # that step is for; the check just before accepts that only when the key is already readable. On such a drive the
    # folder's own Windows/macOS permissions protect tls/ (the CA key is still never mounted into any container).
    [ "$engine_vm" = 1 ] && echo "setup: note: on podman machine, tls/ is protected by this folder's own permissions on the host, not Linux modes"
    write_file gateway/ca.pem 644 < tls/ca/ca.pem
fi

if [ "$master" = off ]; then
    echo "setup: master gateway sharing is off (opt in with --master on). This computer is not auto-discoverable through"
    echo "setup:   the P2P-AI master gateway; STUN uses the servers below. If no STUN server works on your network,"
    echo "setup:   other computers can reach it only with port forwarding or a relay (--relay)."
fi
case "$stun_mode" in
    public) echo "setup: STUN: public servers ($stun_servers); they see this computer's public address (--stun off to stop)" ;;
    custom) echo "setup: STUN: your servers ($stun_servers); they see this computer's public address" ;;
    off) echo "setup: STUN: off (--stun off); connections use relays only" ;;
esac
if [ "$windows_jobs" = codex-elevated ]; then
    # The runner is a Windows program: setup cannot start it from here. The line "setup: windows-jobs: <state>" is read
    # by the desktop app (missing = the programs are not in winbox-bin yet).
    winbox_bin="${P2P_WINBOX_BIN:-$here/winbox-bin}"
    if [ -f "$winbox_bin/p2psandbox.exe" ] && [ -f "$winbox_bin/p2p-winbox-codex.exe" ]; then
        echo "setup: windows-jobs: ready"
    else
        echo "setup: windows-jobs: missing"
        echo "setup: Windows jobs: put p2psandbox.exe and p2p-winbox-codex.exe (with Codex's two programs) in winbox-bin/" >&2
    fi
    echo "setup: Windows jobs run on this computer through Codex's sandbox. In the desktop app: Set up the Codex sandbox"
    echo "setup:   once (administrator prompt), then Start the runner; by hand: docs/features/codex-windows-sandbox.md section 4."
fi
echo "setup: role $( [ "$orch" = 1 ] && echo dev-orchestrator || echo "$role" ); mode $mode; Ollama $ollama${overlay_gpu:+ ($gpu)}; profiles $profiles; files written in $here"
[ "$website" = 1 ] && echo "setup: website admin $website_email; its password is in secrets/website_admin_password (never printed)"

# ---- Split model: the split helper prepares its keys and the gateway's pipeline (setup.sh --split-model) --------
# p2psplit init (docs/commands/p2psplit.md) reads the model's layer count, hashes it, makes a name-constrained CA
# with the stages' certificates and seeds in split/ (owner-only) and writes split-gateway/ (public: pipelines.json
# and the CA certificate) for compose.split.yml. It runs before the stack starts, because the gateway refuses to
# start without its pipelines file. SECURITY: an argument list with allow-listed values only (CWE-78, CWE-88).
split_bin="${P2P_SPLIT_BIN:-$here/split-bin}"
split_exe="$split_bin/p2psplit"; [ "$win" = 1 ] && split_exe="$split_exe.exe"
if [ "$split_model" = 1 ]; then
    [ -f "$split_exe" ] || die 3 "--split-model: the split helper is missing: build it into $split_bin (docs/commands/p2psplit.md, Build)"
    split_args=(init --setup "$(hostpath "$here")" --model "$(hostpath "$split_file")" --backend "$split_backend"
                --head-gpu "${split_gpus%,*}" --tail-gpu "${split_gpus#*,}")
    [ "$split_at" = auto ] || split_args+=(--split "$split_at")
    echo "setup: split model: preparing the split helper (hashing the model once can take a minute)"
    "$split_exe" "${split_args[@]}" || die 4 "--split-model: p2psplit init failed (see its message above)"
fi

# ---- Your own Ollama's settings (setup.sh --apply-ollama-settings; Pheonix, 2026-11-15) -------------------------
# With the flag, setup sets OLLAMA_NUM_PARALLEL, OLLAMA_FLASH_ATTENTION and OLLAMA_KV_CACHE_TYPE of the host's own
# Ollama to the hardware profile's values, after saving the current values in host-ollama-settings.saved, and
# restarts Ollama only when it has no model loaded. Without the flag, saved values are put back (the app's checkbox
# unticked). Windows: the user's environment variables and the Ollama tray app. macOS: launchctl and Ollama.app.
# Linux: the service runs as root (systemd), so setup only prints the drop-in to add.
# SECURITY: the names and values come from the fixed profile table (never outside input, CWE-78); the saved file
# holds only those three names and values checked against a fixed pattern before they are used again (CWE-20).
# Nothing else of the volunteer's Ollama is touched, and nothing runs as Administrator or root (NIST AC-6).
readonly ollama_setting_names="OLLAMA_NUM_PARALLEL OLLAMA_FLASH_ATTENTION OLLAMA_KV_CACHE_TYPE"
readonly saved_settings="$here/host-ollama-settings.saved"
# os_getenv NAME / os_setenv NAME VALUE (empty VALUE removes it): the per-user setting Ollama reads at start.
os_getenv() {
    if [ "$win" = 1 ]; then
        powershell.exe -NoProfile -NonInteractive -Command "[Environment]::GetEnvironmentVariable('$1','User')" 2>/dev/null | tr -d '\r'
    else launchctl getenv "$1" 2>/dev/null || true; fi
}
os_setenv() {
    if [ "$win" = 1 ]; then
        # An empty value removes the variable ($null), as on a machine that never had it.
        if [ -n "$2" ]; then powershell.exe -NoProfile -NonInteractive -Command "[Environment]::SetEnvironmentVariable('$1','$2','User')" >/dev/null
        else powershell.exe -NoProfile -NonInteractive -Command "[Environment]::SetEnvironmentVariable('$1',\$null,'User')" >/dev/null; fi
    elif [ -n "$2" ]; then launchctl setenv "$1" "$2"
    else launchctl unsetenv "$1"; fi
}
# restart_host_ollama: restarts the volunteer's Ollama so it reads the new values, only when no model is loaded.
restart_host_ollama() {
    local ps app
    ps="$(curl -fsS -m 5 "${host_url:-http://127.0.0.1:11434}/api/ps" 2>/dev/null || true)"
    case "$ps" in *'"name"'*)
        echo "setup: your Ollama has a model loaded, so it was not restarted; the settings apply after its next restart"
        return 0 ;;
    esac
    if [ "$win" = 1 ]; then
        app="$(powershell.exe -NoProfile -NonInteractive -Command '$a=Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama app.exe"; if (Test-Path -LiteralPath $a) { $a }' 2>/dev/null | tr -d '\r')"
        [ -n "$app" ] || { echo "setup: Ollama's tray app was not found in its usual folder; restart Ollama yourself to use the settings"; return 0; }
        # A program started from here inherits this shell's environment, not the values just saved in the registry,
        # so the old OLLAMA_* values (or none) would reach the new Ollama and the machine-wide ones could be lost
        # (PC run rs3, 2026-11-15). The OLLAMA_* names are therefore cleared and read again from the machine and
        # then the user settings (user wins, as Windows does at sign-in) right before the tray app starts.
        # SECURITY: a fixed command with no outside input (CWE-78); only OLLAMA_* names are touched, and only in
        # this one process's environment; Ollama runs as this user, never elevated (NIST AC-6).
        powershell.exe -NoProfile -NonInteractive -Command 'Get-Process -Name "ollama app","ollama" -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep -Seconds 2; foreach ($n in @(Get-ChildItem Env: | Where-Object { $_.Name -like "OLLAMA_*" } | ForEach-Object { $_.Name })) { Remove-Item -LiteralPath ("Env:" + $n) }; foreach ($s in "Machine","User") { $e = [Environment]::GetEnvironmentVariables($s); foreach ($k in @($e.Keys)) { if ($k -like "OLLAMA_*") { Set-Item -LiteralPath ("Env:" + $k) -Value $e[$k] } } }; Start-Process -FilePath (Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama app.exe")' >/dev/null 2>&1 \
            || { echo "setup: restarting Ollama failed; restart it yourself to use the settings"; return 0; }
    else
        osascript -e 'quit app "Ollama"' >/dev/null 2>&1 || true; sleep 2; open -a Ollama >/dev/null 2>&1 \
            || { echo "setup: restarting Ollama failed; restart it yourself to use the settings"; return 0; }
    fi
    local i; for i in $(seq 1 30); do ollama_answers "http://127.0.0.1:11434" && { echo "setup: your Ollama was restarted and read its settings again"; return 0; }; sleep 1; done
    echo "setup: WARNING: your Ollama did not answer within 30 s after the restart; start it yourself"
}
if [ "$ollama" = host ] && { [ "$win" = 1 ] || [ "$os" = Darwin ]; }; then
    if [ "$apply_ollama" = 1 ]; then
        if [ ! -f "$saved_settings" ]; then
            # Save the current values once, so unticking always restores what the volunteer had before setup.
            { for n in $ollama_setting_names; do printf '%s=%s\n' "$n" "$(os_getenv "$n" | tr -cd 'A-Za-z0-9_.-' | cut -c1-16)"; done; } \
                | write_file host-ollama-settings.saved 600
        fi
        os_setenv OLLAMA_NUM_PARALLEL "$prof_par"
        os_setenv OLLAMA_FLASH_ATTENTION "$prof_fa"
        os_setenv OLLAMA_KV_CACHE_TYPE "$prof_kv"
        echo "setup: your Ollama's settings set for profile $hardware; the old values are in $saved_settings"
        restart_host_ollama
    elif [ -f "$saved_settings" ]; then
        # SECURITY: only the three known names, with values of the fixed shape, are restored (CWE-20).
        while IFS='=' read -r n v; do
            case " $ollama_setting_names " in *" $n "*) ;; *) continue ;; esac
            match "$v" '^[A-Za-z0-9_.-]{0,16}$' || continue
            os_setenv "$n" "$v"
        done < "$saved_settings"
        rm -f -- "$saved_settings"
        echo "setup: your Ollama's own settings were put back (--apply-ollama-settings was not given)"
        restart_host_ollama
    fi
elif [ "$apply_ollama" = 1 ]; then
    if [ "$ollama" = host ] && [ "$os" = Linux ]; then
        echo "setup: --apply-ollama-settings: on Linux the Ollama service runs as root, so setup does not change it. Add this with sudo systemctl edit ollama:"
        echo "setup:   [Service]"
        echo "setup:   Environment=OLLAMA_NUM_PARALLEL=$prof_par${prof_fa:+ OLLAMA_FLASH_ATTENTION=$prof_fa}${prof_kv:+ OLLAMA_KV_CACHE_TYPE=$prof_kv}"
    else
        echo "setup: --apply-ollama-settings: no host Ollama is used, so nothing was changed"
    fi
fi
if [ "$start" = 0 ]; then
    if [ "$windows" = 1 ]; then
        echo "setup: --no-start: the Windows VM is not prepared yet; run this setup again without --no-start to download and install it"
    fi
    echo "setup: --no-start: run '${ctr_cmd} compose up -d --wait' in $here when ready"
    exit 0
fi

# ---- 6. Build, model, start, probe --------------------------------------------------------------
dc() { ${ctr_cmd} compose --project-directory "$(hostpath "$here")" "$@"; }
# Pull, else build, per service: a service whose image came from images.lock is not built again.
if [ "$build" = 1 ]; then
    to_build=""
    for svc in $(dc config --services 2>/dev/null); do
        match "$svc" '^[a-z0-9][a-z0-9_-]{0,62}$' || continue
        img="$(dc config --images "$svc" 2>/dev/null | head -n 1)"
        case "$img" in p2p-ai/*) ;; *) continue ;; esac  # third-party images (ollama) are pulled by Compose itself
        if need_build "$img"; then to_build="$to_build $svc"; fi
    done
    # shellcheck disable=SC2086  # service names, allow-listed above
    [ -z "$to_build" ] || dc build $to_build || die 4 "${ctr_cmd} compose build failed"
fi
if [ "$ollama" = bundled ]; then
    dc up -d --wait ollama || die 4 "Ollama did not start"
    dc --profile init run --rm model-init || die 4 "the model download failed"
fi
# The Windows VM, once: download (through the Microsoft-only proxy) and install, ended by the VM's own shutdown. The
# entry wrapper writes /storage/p2p-prepared only after a clean, unprompted shutdown; an interrupted run leaves no
# marker and resumes on the next setup.sh --windows.
if [ "$windows" = 1 ]; then
    proj="$(dc config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)"
    match "$proj" '^[a-z0-9][a-z0-9_-]{0,62}$' || die 4 "could not read the Compose project name"
    windows_volume="${proj}_windows_storage"
    # SECURITY: the marker is read in a throw-away container with no network, no capabilities and the volume read-only.
    windows_prepared() {
        ${ctr_cmd} volume inspect "$windows_volume" >/dev/null 2>&1 || return 1
        ${ctr_cmd} run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only \
            --mount "type=volume,source=$windows_volume,target=/storage,readonly" --entrypoint /bin/test \
            "$windows_image" -f /storage/p2p-prepared
    }
    if windows_prepared; then
        echo "setup: the Windows VM is already prepared"
    else
        echo "setup: preparing the Windows VM once: Windows $windows_version is downloaded from Microsoft and installed."
        echo "setup: this takes 30 to 90 minutes (limit: $windows_minutes minutes); the VM's log follows."
        dc --profile windows-prepare up -d --wait windows-egress || die 4 "the Windows download proxy (windows-egress) did not start"
        if [ "$probe" = 1 ]; then
            if [ "$build" = 1 ]; then dc --profile probe-windows-prep build probe-windows-prep >/dev/null || die 4 "building the probe image failed"; fi
            if ! dc --profile probe-windows-prep run --rm probe-windows-prep; then
                dc --profile windows-prepare rm -sf windows-egress >/dev/null 2>&1 || true
                die 5 "the Windows download network is not isolated; nothing was downloaded. See docs/commands/isolation-probe.md"
            fi
            echo "setup: probe-windows-prep: isolated (Microsoft-only proxy)"
        fi
        rc=0
        timeout --foreground "${windows_minutes}m" ${ctr_cmd} compose --project-directory "$(hostpath "$here")" \
            --profile windows-prepare run --rm -T windows-prepare || rc=$?
        # Whatever happened: stop a VM that is still running (graceful, 2 minutes) and remove the proxy.
        for c in $(${ctr_cmd} ps -q --filter "label=com.docker.compose.project=$proj" --filter "label=com.docker.compose.service=windows-prepare"); do
            ${ctr_cmd} stop -t 120 "$c" >/dev/null 2>&1 || true
        done
        dc --profile windows-prepare rm -sf windows-egress >/dev/null 2>&1 || true
        if [ "$rc" != 0 ] || ! windows_prepared; then
            die 4 "preparing the Windows VM did not finish (exit code $rc; 124 = time limit). Run setup.sh --windows again to resume; see docs/features/volunteer-windows-vm.md"
        fi
        echo "setup: the Windows VM is prepared"
    fi
fi
dc up -d --wait || die 4 "the stack did not become healthy (${ctr_cmd} compose ps; ${ctr_cmd} compose logs)"

# SECURITY: every internal network must leave its bridge without a host address (inhibit_ipv4 in
# compose.yml); otherwise a container could reach any service on the host that listens on all addresses.
# This runs even with --no-probe, because it costs nothing and fails closed (NIST SC-7, CM-6).
# Docker Engine 28 and newer also stop reserving a gateway address for such a network, so there the
# inspected gateway must be empty as well; older engines still list one they never configure.
# Podman has no inhibit_ipv4 (netavark refuses it; the Docker-compatible API drops it), so every bridge,
# internal or not, carries a gateway address. Tested 2026-11-21 on Podman 5.6 (HistoryTest run for W2):
#   * rootful: the gateway is on the host itself, and a container on an internal network reached a host
#     service listening on all addresses. Setup refuses that (fail closed).
#   * rootless: the bridge and its gateway live in Podman's own network namespace, not on the host; the
#     gateway, the host's address and host.containers.internal were all unreachable from an internal network.
#     This is also how `podman machine` runs by default (Windows, macOS).
check_networks_podman() {
    local proj rootless n internal bad=0
    proj="$1"
    rootless="$(${ctr_cmd} info --format '{{.Host.Security.Rootless}}' 2>/dev/null || true)"
    for n in $(${ctr_cmd} network ls --filter "label=com.docker.compose.project=$proj" --format '{{.Name}}'); do
        internal="$(${ctr_cmd} network inspect "$n" --format '{{.Internal}}' 2>/dev/null || true)"
        [ "$internal" = true ] || continue
        # SECURITY: anything other than a clear "true" counts as rootful (fail closed, NIST SC-7).
        if [ "$rootless" != true ]; then
            echo "setup: internal network $n gives the host an address on rootful Podman; use rootless Podman or Docker" >&2; bad=1
        fi
    done
    [ "$bad" = 0 ]
}

check_networks() {
    local proj engine major n internal inhibit gw bad=0
    proj="$(dc config 2>/dev/null | sed -n 's/^name: //p' | head -n 1)"
    [ -n "$proj" ] || { echo "setup: could not read the Compose project name" >&2; return 1; }
    if [ "$engine_flavor" = podman ]; then check_networks_podman "$proj"; return; fi
    engine="$(${ctr_cmd} version --format '{{.Server.Version}}' 2>/dev/null || true)"
    major="${engine%%.*}"
    case "$major" in '' | *[!0-9]*) major=0 ;; esac
    for n in $(${ctr_cmd} network ls --filter "label=com.docker.compose.project=$proj" --format '{{.Name}}'); do
        read -r internal inhibit gw <<EOT
$(${ctr_cmd} network inspect "$n" --format '{{.Internal}} {{index .Options "com.docker.network.bridge.inhibit_ipv4"}} {{range .IPAM.Config}}{{.Gateway}} {{end}}')
EOT
        [ "$internal" = true ] || continue
        if [ "$inhibit" != true ]; then
            echo "setup: internal network $n gives the host an address (inhibit_ipv4 is not set)" >&2; bad=1
        elif [ "$major" -ge 28 ] && printf '%s' "$gw" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then
            echo "setup: internal network $n still has a host gateway address" >&2; bad=1
        fi
    done
    [ "$bad" = 0 ]
}
if ! check_networks; then
    dc down >/dev/null 2>&1 || true
    die 5 "an internal network could reach the host; the stack was stopped. See docs/commands/volunteer-setup.md"
fi
echo "setup: internal networks have no host address"

if [ "$probe" = 1 ]; then
    if [ "$build" = 1 ]; then dc --profile probe build probe-backend >/dev/null || die 4 "building the probe image failed"; fi
    failed=0
    relay_probe=""; [ "$mode" = remote ] && relay_probe="probe-relay"
    for p in probe-backend ${gw_pass:+probe-gateway} ${web_pass:+probe-web} $relay_probe ${windows_pass:+probe-windows}; do
        if dc --profile probe run --rm "$p"; then echo "setup: $p: isolated"; else echo "setup: $p: NOT isolated" >&2; failed=1; fi
    done
    if [ "$failed" = 1 ]; then
        # SECURITY: fail closed: a stack that can reach the LAN does not stay up (NIST SC-7).
        dc down >/dev/null 2>&1 || true
        die 5 "an isolation probe failed; the stack was stopped. Details above; see docs/commands/isolation-probe.md"
    fi
fi

if [ "$windows_jobs" = codex-elevated ] && [ "$mode" = local ]; then
    # The Windows jobs runner (p2psandbox.exe on this PC) checks every job's gateway signature with this public key
    # (ADR-036/037). With the own gateway the key lives only in the gateway's volume, so copy it next to the setup
    # (found in the PC click-through on 2026-11-30: the app's Start runner had no key). Public data, no secret.
    # SECURITY: the key comes from our own running gateway container, not from an operator option (CWE-345).
    dc cp gateway:/pub/gateway_public_key_hex gateway/gateway_public_key_hex >/dev/null 2>&1 \
        || echo "setup: windows-jobs: could not copy the gateway's public key yet; the app copies it at Start runner" >&2
fi

# Volunteer relay offer: the pinned URL is printed by the relay itself once its certificate exists (it holds no
# secret; the pin is a hash of the public certificate). Show it so the operator can hand it to gateways behind NAT.
if [ -n "$offer_relay" ] && [ "$start" = 1 ]; then
    relay_url=""
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        relay_url="$(dc logs --no-color reach-relay 2>/dev/null | sed -n 's/.*p2preach relay url=\(https:[^ ]*\).*/\1/p' | tail -n 1 || true)"
        # SECURITY: only print a URL of the exact pinned form (CWE-117: no log text passes through unchecked).
        match "$relay_url" "$relay_url_re" && break
        relay_url=""; sleep 1
    done
    echo "Volunteer relay: port $offer_relay (TCP and UDP) must be reachable from the internet."
    if [ -n "$relay_url" ]; then
        echo "  Gateways behind NAT use: ./setup.sh ... --gateway-relays $relay_url"
    else
        echo "  Its URL is in: ${ctr_cmd} compose logs reach-relay   (the line 'p2preach relay url=...')"
    fi
fi
if [ "$role" = gateway ]; then
    # What a node's operator needs, without any secret: the public key from the running gateway, the CA and the pin.
    # SECURITY: the enrollment token is never printed or written here; it goes to node operators privately (CWE-532).
    dc cp gateway:/pub/gateway_public_key_hex gateway/gateway_public_key_hex >/dev/null 2>&1 \
        || echo "setup: could not copy the gateway's public key yet; run: ${ctr_cmd} compose cp gateway:/pub/gateway_public_key_hex gateway/" >&2
    pin_line=""
    if command -v openssl >/dev/null 2>&1 && [ -f tls/server/tls.crt ]; then
        pin_line="$(openssl x509 -in tls/server/tls.crt -outform DER 2>/dev/null | openssl dgst -sha256 2>/dev/null | sed 's/^.*= *//' || true)"
        match "$pin_line" "$hex64_re" || pin_line=""
    fi
    # Behind NAT (--relay) nodes use the relay name and the relay; rendezvous-only (--rendezvous alone) the relay name
    # and the rendezvous services, and they punch; otherwise the public host name.
    node_addr="https://$public_host:8090" relay_args="" lan_hint="
            (plus --gateway-on-lan when $public_host is a private address)"
    if [ -n "$reach_name" ]; then
        node_addr="https://$reach_name:8090" relay_args=" --gateway-relays $relay${rendezvous:+ --gateway-rendezvous $rendezvous}" lan_hint="
            (no port forwarding needed: nodes reach this gateway through the relay $relay)"
        if [ "$punch_only" = 1 ]; then
            relay_args=" --gateway-rendezvous $rendezvous" lan_hint="
            (no port forwarding and no relay: nodes punch through both NATs with the rendezvous $rendezvous and
            their STUN servers; this fails when either side is behind a symmetric NAT, so keep a relay if you can)"
        fi
    fi
    cat <<MSG

Done. Your gateway is running and waits for nodes on port 8090 (TLS; new nodes need your approval).
  API (HTTPS, this machine only): https://127.0.0.1:8080   Admin key: $here/secrets/admin_key (keep it private)
  Give each node operator: the gateway id ($gateway_id), the address $node_addr, the public key in
  $here/gateway/gateway_public_key_hex, the CA certificate $here/gateway/ca.pem${pin_line:+, and the pin $pin_line}.
  Send the enrollment token ($here/secrets/enroll_token) privately, never in a public channel.
  They run: ./setup.sh --gateway-url $node_addr$relay_args --gateway-id $gateway_id --pubkey-file gateway_public_key_hex \\
              --ca-file ca.pem${pin_line:+ --pin $pin_line} --token-stdin < enroll_token$lan_hint
  Approve a node: see docs/features/node-approval.md. Start again later with: ${ctr_cmd} compose up -d   (in $here)
MSG
    if [ "$website" = 1 ]; then
        echo "Website: http://localhost:3000 (this computer only). Sign in as $website_email with the password in $here/secrets/website_admin_password."
    fi
    if [ "$tracing" = 1 ]; then
        echo "Request traces: http://localhost:16686 (this computer only; kept in memory until the viewer restarts)."
    fi
    if [ "$split_model" = 1 ]; then
        echo "Split model: start the two stages with the desktop app's Start split model, or run:"
        echo "  $(hostpath "$split_exe") run --setup $(hostpath "$here")"
    fi
elif [ "$mode" = local ]; then
    # Git Bash's curl on Windows uses Schannel, which refuses a certificate whose revocation status it cannot
    # look up (curl exit 60, "the revocation status is unknown"); the stack's own CA has no revocation list.
    # SECURITY: --ssl-no-revoke skips only that lookup; the chain to tls/ca/ca.pem and the host name are still
    # verified (CWE-295). It is printed only on Windows, where the check cannot succeed for a local CA.
    revoke=""; [ "$win" = 1 ] && revoke=" --ssl-no-revoke"
    cat <<MSG

Done. Your volunteer gateway and node are running.
  API (HTTPS, this machine only): https://127.0.0.1:8080   CA certificate: $here/tls/ca/ca.pem
  Admin key: $here/secrets/admin_key (keep it private)
  Make an API key:  curl$revoke --cacert tls/ca/ca.pem -H "Authorization: Bearer \$(cat secrets/admin_key)" \\
                      -H 'Content-Type: application/json' -d '{"name":"me"}' https://127.0.0.1:8080/v1/admin/keys
Start again later with: ${ctr_cmd} compose up -d   (in $here)
MSG
    if [ "$website" = 1 ]; then
        echo "Website: http://localhost:3000 (this computer only). Sign in as $website_email with the password in $here/secrets/website_admin_password."
    fi
    if [ "$tracing" = 1 ]; then
        echo "Request traces: http://localhost:16686 (this computer only; kept in memory until the viewer restarts)."
    fi
    if [ "$split_model" = 1 ]; then
        echo "Split model: start the two stages with the desktop app's Start split model, or run:"
        echo "  $(hostpath "$split_exe") run --setup $(hostpath "$here")"
    fi
    if [ "$windows" = 1 ]; then
        echo "Windows VM: running on its own internal network with no way out (jobs reach it in the next release)."
    fi
else
    echo "setup: done. The node works for $gateway_id; it needs the gateway operator's approval if they require it."
fi
