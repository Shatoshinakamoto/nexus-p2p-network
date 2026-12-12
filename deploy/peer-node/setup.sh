#!/usr/bin/env bash
# deploy/peer-node/setup.sh -- one-command setup for a compute supplier's peer node.
#
# Purpose: turn the three things a gateway operator hands a compute supplier (the gateway's
# https node address, its public key and an enrollment token) into a running peer node:
# it checks the host, validates every value, writes deploy/peer-node/.env, gateway/ and
# secrets/, cross-checks the key against the live gateway, downloads the model once and
# starts p2p-node + ollama with deploy/peer-node/compose.yml. With --sandbox it also starts the
# optional sandbox runner (docs/features/sandbox-runner.md); with --web the optional web runner and
# its egress proxy (docs/features/web-fetch.md). Run from a release archive, it takes
# the signed images listed in the archive's RELEASE-IMAGES.env by itself. Windows twin: setup.ps1.
#
# Synopsis:
#   deploy/peer-node/setup.sh --gateway-url https://gw.example.org:8090 --gateway-id GW \
#       --pubkey <64 hex> --token-file ./enroll_token [--name NAME] [--models LIST] [options]
#   Full option list: --help, or docs/commands/peer-node-setup.md.
#
# Inputs (trust boundaries):
#   - Command-line options and the token file/prompt: operator input, allow-list validated
#     with the same rules as deploy/node-native-entrypoint.sh (CWE-20, OWASP ASVS V5.1).
#   - The gateway's GET /v1/node/identity answer over https: untrusted network data. It is only
#     compared with the key the operator gave; it never replaces it without the user's yes.
#   - RELEASE-IMAGES.env of a release archive (two folders up): read, never sourced; a value is
#     used only when it is an allow-listed image reference pinned by digest (CWE-20, CWE-78).
# Outputs: deploy/peer-node/.env (no secret), gateway/gateway_public_key_hex, gateway/ca.pem
#   (optional), secrets/enroll_token (owner-only), then the running Compose project.
#
# Security:
#   - The enrollment token is never accepted on the command line (visible in `ps` and shell
#     history, CWE-214): it comes from a file, stdin, or a hidden prompt, and is written only to
#     secrets/enroll_token (CWE-522). It is never printed. On the host only the owner can reach
#     it: secrets/ is 0700 (CWE-732). The file itself is 0644 because Compose bind-mounts it into
#     the node container, whose user (UID 10001) is not the host owner; a 0600 file would be
#     unreadable there on Linux. The directory, not the file mode, is the host-side control.
#   - The node container has no way out of its own: its gateway connection goes through the gateway
#     relay, which tunnels to the gateway's host:port and nothing else and refuses private addresses
#     unless --gateway-on-lan opens them for that one target; loopback and link-local never (NIST SC-7,
#     CWE-918). Only the Go node can use the relay: --lang other than go adds compose.direct-gateway.yml
#     (the node then reaches the gateway, and this host's LAN, directly) and says so (accepted risk).
#   - Only https:// gateway URLs are accepted (CWE-319); curl verifies the certificate against
#     the system store or the given CA, TLS 1.2 minimum (CWE-295, NIST SP 800-52r2). There is no
#     option to switch verification off.
#   - A key fetched from the gateway that differs from the given one aborts the setup: that is
#     what a man-in-the-middle or a wrong address looks like (CWE-345).
#   - Files are written to a temporary file in the same directory and renamed, so a half-written
#     .env or token never exists (CWE-367); existing config is kept unless --force.
#   - The sandbox runner is off unless --sandbox is given: without it the node refuses every
#     run_job and never runs code for the gateway (NIST CM-7). With it, jobs run only in the
#     runner's own no-network, non-root container, and only when the gateway signed them.
#   - The web runner is off unless --web is given (Go node only, NIST CM-7). With it, pages are
#     fetched only for gateway-signed commands, by a runner on an internal network whose one way
#     out is the egress proxy; the proxy connects only to public addresses, so this host's LAN
#     stays out of reach, and publishes no port (NIST SC-7, CWE-918). No host folder is mounted.
#   - Runs as the invoking user; it needs only permission to use Docker, never sudo/root.
#   - No `curl | bash`: the script is run from a checked-out copy of the repository.
# Dependencies: bash 4+, docker with the Compose v2 plugin; curl (optional, for the gateway
#   check); openssl and sha256sum (optional, for checking --pin against the live certificate).
set -euo pipefail
# SECURITY: byte-wise character classes so the allow-lists mean the same thing in every locale.
export LC_ALL=C
umask 077

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly here

# Same patterns as deploy/node-native-entrypoint.sh (keep them in step).
readonly name_re='^[A-Za-z0-9._-]{1,64}$'
readonly https_re='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/?$'
readonly hex64_re='^[0-9a-f]{64}$'
readonly pin_list_re='^[0-9a-f]{64}(,[0-9a-f]{64}){0,3}$'
readonly model_re='[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}'
readonly gpu_re='(nvidia|amd|intel|apple|other):[A-Za-z0-9 ._()+-]{1,64}:[0-9]{1,4}(\.[0-9]{1,2})?'
readonly token_re='^[!-~]+$'

gateway_url="" gateway_id="" pubkey="" pubkey_file="" token_file="" token_stdin=0
node_name="" models="llama3.2:1b" lang="go" ca_file="" pin="" gpus="" cpu_cores="" ram_gb=""
image="" no_build=0 nvidia=0 amd=0 host_ollama=0 start=1 check_gateway=1 force=0 assume_yes=0 extra_compose=()
gateway_on_lan=0
sandbox="" sandbox_image="" preset="" extra_os=() web=""

usage() {
    cat <<'EOF'
Usage: deploy/peer-node/setup.sh [options]

Sets up and starts a peer node (p2p-node + ollama) attached to a remote gateway.
The gateway operator gives you: the node address, the gateway id, the public key, a token.

Required:
  --gateway-url URL     The gateway's node address, https://host[:port] (http:// is refused)
  --gateway-id ID       The gateway's id ([A-Za-z0-9._-], max 64)
  --pubkey HEX          The gateway's public node key (64 hex), or
  --pubkey-file PATH    a file holding it
  --token-file PATH     File holding the enrollment token, or
  --token-stdin         read the token from standard input; without either you are asked
                        for it (hidden input). The token is never accepted as an argument.

Optional:
  --name NAME           Node name shown to the operator (default: this host's name)
  --models LIST         Comma-separated Ollama models to serve (default: llama3.2:1b)
  --lang LANG           Node implementation: go (default). rust, cpp, typescript and python are deprecated
                        (ADR-034) and refused unless P2P_ALLOW_DEPRECATED_NODE=1 (our own tests)
  --image REF           Use this node image instead of building one (pin it by digest). In a
                        release archive the default is the signed image from RELEASE-IMAGES.env
  --gateway-on-lan      The gateway has a private address (your LAN, a VPN, this host): let the
                        gateway relay connect to that one address (default: public addresses only)
  --ca-file PATH        CA bundle (PEM) when the gateway certificate comes from a private CA
  --pin HEX[,HEX...]    SHA-256 of the gateway's leaf certificate (64 hex), checked as well; up to
                        four separated by commas (the current certificate plus backups for a rotation)
  --gpus SPEC           GPUs to report: "none" or vendor:model:vram_gb[,...]
  --nvidia              Give Ollama the NVIDIA GPU (needs the NVIDIA Container Toolkit)
  --amd                 Give Ollama the AMD GPU through ROCm (Linux host only; not with --nvidia)
  --host-ollama         Use the Ollama installed on this host (e.g. AMD GPU on Windows/macOS) through the allow-listing ollama-guard proxy
  --preset NAME         A bundle of options: minimal (node + Ollama), dev (+ sandbox on Debian 12),
                        dev-debian12, dev-ubi9, dev-ubuntu2604 (+ sandbox on that OS), dev-all (a node +
                        sandbox pair on each of the three OSes, one shared Ollama), dev-web, dev-systems,
                        dev-data (+ that toolkit image on Debian 12), gpu (+ NVIDIA).
                        Explicit --sandbox / --nvidia win over the preset.
  --sandbox LIST        Also run the sandbox runner, so the gateway can run signed jobs here
                        (any --lang; only the Go node takes runs with inputs or workspace tools):
                        base, dev-core-debian12, dev-core-ubi9, dev-core-ubuntu2604,
                        dev-systems-debian12 (adds clang, cmake, Go and Rust),
                        dev-data-debian12 (adds numpy, pandas and pyarrow),
                        dev-web-debian12 (adds headless chromium and playwright-core),
                        desktop-commander-debian12 (opt-in: adds the upstream Desktop Commander
                        server for the dc_* tools; 630 npm packages, see its docs page),
                        dev-systems-ubuntu2604, dev-systems-ubi9, dev-data-ubuntu2604 or dev-data-ubi9
                        (those two toolkits on Ubuntu 26.04 / UBI 9).
                        A comma-separated list (e.g. dev-core-debian12,dev-core-ubi9) runs one node +
                        runner pair per OS: each pair is its own node (own identity, own name
                        "<name>-<os>") that the gateway operator approves separately.
  --no-build            Do not build images: use the p2p-ai/* images already on this host (implied
                        by --image). Several OSes with --image need their runner images present.
  --sandbox-image REF   Use this runner image instead of building one (pin it by digest);
                        for a single OS only. In a release archive the default is the signed one
  --web MODE            Also run the web runner and its egress proxy, so the gateway's web_fetch
                        tool can read public pages through this host (--lang go only; the first
                        node only with several OSes). MODE: docs (documentation and package sites
                        only, the safer choice) or open (every public host). Private and LAN
                        addresses are refused in both. Off by default
  --compose-file FILE   Extra Compose override in this folder, added after compose.yml
                        (repeatable; used by the TLS attach test to swap in a mock Ollama)
  --cpu-cores N         CPU cores to report (1-4096); default: detected
  --ram-gb N            RAM in GiB to report (e.g. 31.5); default: detected
  --no-gateway-check    Do not contact the gateway before starting
  --no-start            Write the files only; do not download the model or start
  --force               Replace an existing .env, key or token
  -y, --yes             Never prompt (fails instead when something is missing)
  -h, --help            Show this help

Exit codes: 0 started (or files written with --no-start), 1 usage, 2 invalid value,
3 host check failed, 4 gateway check failed, 5 docker compose failed.
EOF
}

# die CODE MESSAGE -- print to stderr and exit. MESSAGE never contains the token.
die() { printf 'setup: %s\n' "$2" >&2; exit "$1"; }
info() { printf '==> %s\n' "$*"; }

# need_arg OPTION VALUE -- every option below takes exactly one value.
need_arg() { [ "$#" -ge 2 ] && [ -n "$2" ] || die 1 "$1 needs a value (see --help)"; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --gateway-url) need_arg "$@"; gateway_url="$2"; shift 2 ;;
        --gateway-id) need_arg "$@"; gateway_id="$2"; shift 2 ;;
        --gateway-on-lan) gateway_on_lan=1; shift ;;
        --pubkey) need_arg "$@"; pubkey="$2"; shift 2 ;;
        --pubkey-file) need_arg "$@"; pubkey_file="$2"; shift 2 ;;
        --token-file) need_arg "$@"; token_file="$2"; shift 2 ;;
        --token-stdin) token_stdin=1; shift ;;
        # SECURITY: refuse the token as an argument instead of silently accepting it (CWE-214).
        --token | --token=*) die 1 "the token is not accepted on the command line; use --token-file or --token-stdin" ;;
        --name) need_arg "$@"; node_name="$2"; shift 2 ;;
        --models) need_arg "$@"; models="$2"; shift 2 ;;
        --lang) need_arg "$@"; lang="$2"; shift 2 ;;
        --image) need_arg "$@"; image="$2"; shift 2 ;;
        --ca-file) need_arg "$@"; ca_file="$2"; shift 2 ;;
        --pin) need_arg "$@"; pin="$2"; shift 2 ;;
        --gpus) need_arg "$@"; gpus="$2"; shift 2 ;;
        --nvidia) nvidia=1; shift ;;
        --amd) amd=1; shift ;;
        --host-ollama) host_ollama=1; shift ;;
        --preset) need_arg "$@"; preset="$2"; shift 2 ;;
        --sandbox) need_arg "$@"; sandbox="$2"; shift 2 ;;
        --no-build) no_build=1; shift ;;
        --sandbox-image) need_arg "$@"; sandbox_image="$2"; shift 2 ;;
        --web) need_arg "$@"; web="$2"; shift 2 ;;
        --compose-file) need_arg "$@"; extra_compose+=("$2"); shift 2 ;;
        --cpu-cores) need_arg "$@"; cpu_cores="$2"; shift 2 ;;
        --ram-gb) need_arg "$@"; ram_gb="$2"; shift 2 ;;
        --no-gateway-check) check_gateway=0; shift ;;
        --no-start) start=0; shift ;;
        --force) force=1; shift ;;
        -y | --yes) assume_yes=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) die 1 "unknown option: $1 (see --help)" ;;
    esac
done

# match VALUE ERE -- full-string allow-list match. Values with a newline are refused first,
# because grep matches line by line (CWE-20).
match() {
    case "$1" in *$'\n'* | *$'\r'*) return 1 ;; esac
    printf '%s' "$1" | grep -Eq -- "$2"
}

# ask PROMPT -- read one line from the terminal; fails under --yes or without a terminal.
ask() {
    [ "$assume_yes" -eq 0 ] && [ -t 0 ] || return 1
    local reply
    read -r -p "$1" reply || return 1
    printf '%s' "$reply"
}

# write_file PATH MODE CONTENT -- atomic write: temp file in the same directory (created 0600
# by mktemp and umask 077), content, final mode, then rename, so nobody ever reads a partial
# file and the mode is right before the name appears (CWE-367).
write_file() {
    local dir tmp
    dir="$(dirname "$1")"
    tmp="$(mktemp "$dir/.setup.XXXXXX")"
    printf '%s\n' "$3" > "$tmp"
    chmod "$2" "$tmp"
    mv -f "$tmp" "$1"
}

# Deprecation notice (ADR-025, 2026-11-17): this stack is replaced by deploy/volunteer and the desktop app.
# It still works and is still released until the release after 2026-11-17; the notice goes to stderr only, so
# scripts that read stdout are unchanged and the exit code is not affected.
echo "setup: NOTE deploy/peer-node is deprecated (ADR-025) and will be removed after the next release; use deploy/volunteer/setup.sh or the P2P-AI desktop app" >&2

# Refuse to replace a working setup by accident, before anything is asked or contacted.
if [ -f "$here/.env" ] && [ "$force" -eq 0 ]; then
    die 1 "$here/.env exists; rerun with --force to replace it (the node identity key is kept either way)"
fi

# ---- 1. Host checks.
info "Checking Docker"
command -v docker >/dev/null 2>&1 || die 3 "docker is not installed (https://docs.docker.com/engine/install/)"
docker compose version >/dev/null 2>&1 || die 3 "the Docker Compose v2 plugin is missing ('docker compose version' failed)"
if [ "$start" -eq 1 ]; then
    docker info >/dev/null 2>&1 || die 3 "cannot talk to the Docker daemon (is it running, and may this user use it?)"
fi

# ---- 2. Collect and validate values.
[ -n "$gateway_url" ] || gateway_url="$(ask 'Gateway node address (https://host:port): ')" || true
gateway_url="${gateway_url%/}"
match "$gateway_url" "$https_re" || die 2 "--gateway-url must be https://host[:port] (got an invalid or non-https value)"
# The gateway relay's one target: host:port of the gateway URL (port 443 when the URL names none). The
# same rules as deploy/volunteer/setup.sh (keep them in step).
relay_target="${gateway_url#https://}"
case "$relay_target" in *:*) ;; *) relay_target="$relay_target:443" ;; esac
relay_name="${relay_target%:*}" relay_port="${relay_target##*:}"
[ "$relay_port" -ge 1 ] && [ "$relay_port" -le 65535 ] || die 2 "--gateway-url: the port must be 1-65535"
# SECURITY: fail early with a clear message instead of a relay that refuses to start. Loopback and
# link-local are never reachable through the relay (CWE-918); a private address needs the explicit switch.
if match "$relay_name" '^(127\.|169\.254\.|0\.)' || [ "$relay_name" = localhost ]; then
    die 2 "--gateway-url: a loopback or link-local gateway cannot be reached from a container; use this host's own address with --gateway-on-lan"
fi
if [ "$gateway_on_lan" = 0 ] && match "$relay_name" '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)'; then
    die 2 "--gateway-url has a private address; add --gateway-on-lan if the gateway really is on your LAN or this host"
fi
[ -n "$gateway_id" ] || gateway_id="$(ask 'Gateway id: ')" || true
match "$gateway_id" "$name_re" || die 2 "--gateway-id is missing or invalid ([A-Za-z0-9._-], max 64)"

if [ -n "$pubkey_file" ]; then
    [ -r "$pubkey_file" ] || die 2 "--pubkey-file is not readable"
    pubkey="$(tr -d ' \t\r\n' < "$pubkey_file")"
fi
[ -n "$pubkey" ] || pubkey="$(ask 'Gateway public key (64 hex): ')" || true
pubkey="$(printf '%s' "$pubkey" | tr -d ' \t\r\n' | tr 'A-F' 'a-f')"
match "$pubkey" "$hex64_re" || die 2 "the gateway public key must be 64 hex characters"

if [ -z "$node_name" ]; then
    # Default: the host name, cut down to the allowed characters.
    # `|| true` inside: a missing hostname command must not stop the script (set -e, pipefail).
    node_name="$( (hostname 2>/dev/null || uname -n 2>/dev/null || true) | tr -c 'A-Za-z0-9._-' '-' | cut -c1-64)"
    node_name="${node_name%-}"
    [ -n "$node_name" ] || node_name="peer-node"
fi
match "$node_name" "$name_re" || die 2 "--name is invalid ([A-Za-z0-9._-], max 64)"
match "$models" "^$model_re(,$model_re)*$" || die 2 "--models must be comma-separated Ollama tags"
case "$lang" in go | rust | cpp | typescript | python) ;; *) die 2 "--lang must be go, rust, cpp, typescript or python" ;; esac
# ADR-034 (2026-11-23): only the Go node is offered in setups while the network layout is tested; the Rust, C++,
# TypeScript and Python nodes are deprecated (their code stays for a later port). Our own tests of them set
# P2P_ALLOW_DEPRECATED_NODE=1. SECURITY: deny by default; the deprecated nodes also lack the gateway relay (above).
if [ "$lang" != go ] && [ "${P2P_ALLOW_DEPRECATED_NODE:-0}" != 1 ]; then
    die 2 "--lang $lang: the $lang node is deprecated (ADR-034 in docs/DECISIONS.md); use --lang go (the default)"
fi
[ "$lang" = go ] || printf 'setup: warning: the %s node is deprecated (ADR-034) and kept for tests only\n' "$lang" >&2
if [ -n "$image" ]; then
    # registry/name[:tag][@sha256:digest]; no spaces or shell characters (CWE-20).
    match "$image" '^[a-z0-9][a-z0-9._/:-]{0,199}(@sha256:[0-9a-f]{64})?$' || die 2 "--image is not a valid image reference"
    case "$image" in *@sha256:*) ;; *) printf 'setup: warning: --image is not pinned by digest; a re-pushed tag could change what runs.\n' >&2 ;; esac
fi

# Presets (docs/commands/peer-node-setup.md): sugar over existing options, allow-listed (CWE-20). An
# explicit --sandbox or --nvidia always wins, so a preset never overrides what the operator typed.
case "$preset" in
    "" | minimal) ;;
    dev | dev-debian12) [ -n "$sandbox" ] || sandbox="dev-core-debian12" ;;
    dev-ubi9) [ -n "$sandbox" ] || sandbox="dev-core-ubi9" ;;
    dev-ubuntu2604) [ -n "$sandbox" ] || sandbox="dev-core-ubuntu2604" ;;
    dev-all) [ -n "$sandbox" ] || sandbox="dev-core-debian12,dev-core-ubi9,dev-core-ubuntu2604" ;;
    # PRC-B-24: the toolkit images run alone (one pair), each is a fixed allow-listed name.
    dev-web) [ -n "$sandbox" ] || sandbox="dev-web-debian12" ;;
    dev-systems) [ -n "$sandbox" ] || sandbox="dev-systems-debian12" ;;
    dev-data) [ -n "$sandbox" ] || sandbox="dev-data-debian12" ;;
    gpu) nvidia=1 ;;
    *) die 2 "--preset must be minimal, dev, dev-debian12, dev-ubi9, dev-ubuntu2604, dev-all, dev-web, dev-systems, dev-data or gpu" ;;
esac

# The sandbox runner (docs/features/sandbox-runner.md): a fixed list of images, any node language.
# A list means several pairs: the first is the primary (compose.yml's own `sandbox`), the others
# come from compose.os.<os>.yml. Each entry is allow-listed and may appear once (CWE-20).
if [ -n "$sandbox" ]; then
    match "$sandbox" '^[a-z0-9,-]{1,120}$' || die 2 "--sandbox must be base, dev-core-debian12, dev-core-ubi9, dev-core-ubuntu2604, dev-systems-debian12, dev-data-debian12, dev-web-debian12, dev-systems-ubuntu2604, dev-systems-ubi9, dev-data-ubuntu2604, dev-data-ubi9 or desktop-commander-debian12 (or a comma-separated list)"
    IFS=, read -r -a sb_list <<< "$sandbox"
    seen=","
    for o in "${sb_list[@]}"; do
        case "$o" in base | dev-core-debian12 | dev-core-ubi9 | dev-core-ubuntu2604 | dev-systems-debian12 | dev-data-debian12 | dev-web-debian12 | dev-systems-ubuntu2604 | dev-systems-ubi9 | dev-data-ubuntu2604 | dev-data-ubi9 | desktop-commander-debian12) ;; *) die 2 "--sandbox must be base, dev-core-debian12, dev-core-ubi9, dev-core-ubuntu2604, dev-systems-debian12, dev-data-debian12, dev-web-debian12, dev-systems-ubuntu2604, dev-systems-ubi9, dev-data-ubuntu2604, dev-data-ubi9 or desktop-commander-debian12 (or a comma-separated list)" ;; esac
        case "$seen" in *",$o,"*) die 2 "--sandbox lists $o twice" ;; esac
        seen="$seen$o,"
    done
    sandbox="${sb_list[0]}"
    for o in "${sb_list[@]:1}"; do
        [ "$o" != "base" ] || die 2 "--sandbox: base can only be the first entry"
        # Only dev-core-<os> images have a per-OS Compose file (compose.os.<os>.yml); dev-systems-*, dev-data-*, dev-web-* and desktop-commander-* run alone.
        case "$o" in dev-core-*) ;; *) die 2 "--sandbox: $o can only be the first entry (only dev-core-* images can follow it)" ;; esac
        extra_os+=("${o#dev-core-}")
    done
    if [ "${#extra_os[@]}" -gt 0 ]; then
        [ -z "$sandbox_image" ] || die 1 "--sandbox-image is for a single OS; several OSes use p2p-ai/sandbox:<os>"
    fi
fi
# The web runner (docs/features/web-fetch.md): two allow-listed modes, Go node only (the other node
# languages refuse P2P_NODE_WEB_SOCKET at start, so a mismatch is caught here first; CWE-20).
if [ -n "$web" ]; then
    case "$web" in docs | open) ;; *) die 2 "--web must be docs or open" ;; esac
    [ "$lang" = "go" ] || die 2 "--web needs --lang go (only the Go node forwards web_fetch)"
fi
if [ -n "$sandbox_image" ]; then
    [ -n "$sandbox" ] || die 1 "--sandbox-image needs --sandbox"
    match "$sandbox_image" '^[a-z0-9][a-z0-9._/:-]{0,199}(@sha256:[0-9a-f]{64})?$' || die 2 "--sandbox-image is not a valid image reference"
    case "$sandbox_image" in *@sha256:*) ;; *) printf 'setup: warning: --sandbox-image is not pinned by digest; a re-pushed tag could change what runs.\n' >&2 ;; esac
fi

# Release archive (docs/features/release-products.md): RELEASE-IMAGES.env at the archive's top lists
# the signed images by registry digest. When it is there, the node image for --lang and the runner
# images for --sandbox come from it, unless --image / --sandbox-image name one (the operator wins).
# SECURITY: the file is only read, never sourced (CWE-78); a value is used only when it matches the
# image allow-list and is pinned by digest, so a tag that can be re-pushed is never taken from it
# (CWE-20, CWE-494). Anything else is ignored and the usual default (build, or local image) applies.
release_env="$here/../../RELEASE-IMAGES.env"
rel_sandbox_extra=()  # "<OS>=<pinned reference>" for the extra OSes of a --sandbox list
egress_image=""       # the gateway relay's image (and the web proxy's); empty = p2p-ai/egress:dev
# upper NAME -- the RELEASE-IMAGES.env spelling of a language, toolkit or OS (dev-core-ubi9 -> DEV_CORE_UBI9).
upper() { printf '%s' "$1" | tr 'a-z-' 'A-Z_'; }
# rel_get NAME -- the pinned reference RELEASE-IMAGES.env gives NAME, or nothing. Always returns 0 (set -e).
rel_get() {
    local line val
    line="$(grep -E "^$1=" "$release_env" 2>/dev/null | head -n 1 || true)"
    val="${line#*=}"
    if [ -n "$line" ] && match "$val" '^[a-z0-9][a-z0-9._/:-]{0,199}@sha256:[0-9a-f]{64}$'; then printf '%s' "$val"; fi
}
if [ -f "$release_env" ]; then
    if [ -z "$image" ]; then
        image="$(rel_get "P2P_NODE_IMAGE_$(upper "$lang")")"
        [ -z "$image" ] || info "Node image from RELEASE-IMAGES.env: $image"
    fi
    if [ -n "$sandbox" ] && [ -z "$sandbox_image" ]; then
        sandbox_image="$(rel_get "P2P_SANDBOX_IMAGE_$(upper "$sandbox")")"
        [ -z "$sandbox_image" ] || info "Runner image from RELEASE-IMAGES.env: $sandbox_image"
    fi
    # The gateway relay (and the web runner's egress proxy) run the signed egress image when the release has one.
    egress_image="$(rel_get P2P_EGRESS_IMAGE)"
    [ -z "$egress_image" ] || info "Relay image from RELEASE-IMAGES.env: $egress_image"
    for o in "${extra_os[@]}"; do
        ref="$(rel_get "P2P_SANDBOX_IMAGE_DEV_CORE_$(upper "$o")")"
        if [ -n "$ref" ]; then
            rel_sandbox_extra+=("$(upper "$o")=$ref")
            info "Runner image for $o from RELEASE-IMAGES.env: $ref"
        fi
    done
fi
if [ -n "$image" ] && [ -n "$sandbox" ] && [ -z "$sandbox_image" ] && [ "${#extra_os[@]}" -eq 0 ]; then
    die 1 "--image starts without building, so --sandbox then needs --sandbox-image too (or a release archive that lists that runner image)"
fi
# --web without a build (--image or --no-build): release archives do not list the web runner and proxy
# images yet, so they must already be on this host. Checked before anything is written, so the start
# never looks for an image of that name in a registry instead (CWE-494).
if [ -n "$web" ] && [ "$start" -eq 1 ] && { [ -n "$image" ] || [ "$no_build" -eq 1 ]; }; then
    docker image inspect p2p-ai/web-runner:dev "${egress_image:-p2p-ai/egress:dev}" >/dev/null 2>&1 ||
        die 1 "--web without a build needs the images p2p-ai/web-runner:dev and ${egress_image:-p2p-ai/egress:dev} on this host (build them first: cd $here && docker compose --profile web build web egress)"
fi
# The gateway relay runs on every peer node. Without a build and without a signed relay image from the release,
# its local image must already be here, so the start never looks for an image of that name in a registry
# (CWE-494). Checked before anything is written.
if [ "$start" -eq 1 ] && [ -z "$egress_image" ] && { [ -n "$image" ] || [ "$no_build" -eq 1 ]; }; then
    docker image inspect p2p-ai/egress:dev >/dev/null 2>&1 ||
        die 1 "without a build the gateway relay needs the image p2p-ai/egress:dev on this host (build it first: cd $here && docker compose build gateway-relay)"
fi

if [ -n "$pin" ]; then
    pin="$(printf '%s' "$pin" | tr -d ': ' | tr 'A-F' 'a-f')"
    # SECURITY: one to four digests; anything else stops the setup (fail closed, CWE-20).
    match "$pin" "$pin_list_re" || die 2 "--pin must be 64 hex characters (SHA-256 of the leaf certificate), or up to four separated by commas"
fi
if [ -n "$ca_file" ]; then
    [ -r "$ca_file" ] || die 2 "--ca-file is not readable"
    grep -q -- '-----BEGIN CERTIFICATE-----' "$ca_file" || die 2 "--ca-file is not a PEM certificate bundle"
fi
if [ -n "$gpus" ] && [ "$gpus" != "none" ]; then
    match "$gpus" "^$gpu_re(,$gpu_re)*$" || die 2 "--gpus must be none or vendor:model:vram_gb[,...], e.g. nvidia:RTX 4090:24"
fi
if [ -n "$cpu_cores" ]; then
    match "$cpu_cores" '^[1-9][0-9]{0,3}$' && [ "$cpu_cores" -le 4096 ] || die 2 "--cpu-cores must be 1-4096"
fi
if [ -n "$ram_gb" ]; then
    if ! match "$ram_gb" '^[0-9]{1,6}(\.[0-9]{1,2})?$' || match "$ram_gb" '^0+(\.0+)?$'; then
        die 2 "--ram-gb must be a number above 0"
    fi
fi
for f in "${extra_compose[@]}"; do
    # SECURITY: a plain file name inside this folder only (no path, no separator), so .env's
    # COMPOSE_FILE cannot be pointed elsewhere (CWE-22).
    match "$f" '^[A-Za-z0-9._-]{1,64}\.ya?ml$' || die 2 "--compose-file must be a .yml file name in $here"
    [ -r "$here/$f" ] || die 2 "--compose-file $f not found in $here"
done
# One node per OS, named "<name>-<os>"; the gateway's limit is 64 characters (CWE-20).
sb_primary_suffix="${sandbox#dev-core-}"
if [ "${#extra_os[@]}" -gt 0 ]; then
    [ "$(( ${#node_name} + 12 ))" -le 64 ] || die 2 "--name is too long for several OSes (at most 52 characters, a suffix is added)"
fi
# SECURITY: one GPU vendor per Ollama container; AMD passthrough needs a Linux host (device nodes).
[ "$nvidia" -eq 1 ] && [ "$amd" -eq 1 ] && die 2 "--nvidia and --amd cannot be combined"
[ "$host_ollama" -eq 1 ] && [ "$((nvidia + amd))" -ge 1 ] && die 2 "--host-ollama replaces the bundled Ollama: do not combine it with --nvidia or --amd (declare the GPU with --gpus)"
render_gid="" video_gid=44
if [ "$amd" -eq 1 ]; then
    [ "$(uname -s)" = "Linux" ] || die 2 "--amd needs a Linux host: Docker Desktop cannot pass an AMD GPU into a container"
    [ -e /dev/kfd ] || die 2 "--amd: /dev/kfd not found (amdgpu/ROCm driver missing?)"
    # The numeric group ids the container user needs to open the devices; read, validated as digits.
    render_gid="$(getent group render | cut -d: -f3 || true)"
    video_gid="$(getent group video | cut -d: -f3 || true)"; video_gid="${video_gid:-44}"
    match "$render_gid" '^[0-9]{1,10}$' || die 2 "--amd: cannot read the host render group id (getent group render)"
    match "$video_gid" '^[0-9]{1,10}$' || die 2 "--amd: bad video group id"
fi
if [ "$((nvidia + amd + host_ollama))" -ge 1 ] && [ -z "$gpus" ]; then
    printf 'setup: warning: --nvidia/--amd/--host-ollama without --gpus: the gateway will see this node as CPU-only.\n' >&2
fi

# ---- 3. Enrollment token. SECURITY: held in a shell variable only until it is written to the
# owner-only secret file; never echoed, logged or passed as an argument.
token=""
if [ -n "$token_file" ]; then
    [ -r "$token_file" ] || die 2 "--token-file is not readable"
    token="$(tr -d '\r\n' < "$token_file")"
elif [ "$token_stdin" -eq 1 ]; then
    IFS= read -r token || true
    token="${token%$'\r'}"
elif [ -f "$here/secrets/enroll_token" ] && [ "$force" -eq 0 ]; then
    token="$(tr -d '\r\n' < "$here/secrets/enroll_token")"
    info "Keeping the existing secrets/enroll_token"
elif [ "$assume_yes" -eq 0 ] && [ -t 0 ]; then
    read -r -s -p 'Enrollment token (hidden): ' token || true
    printf '\n'
fi
match "$token" "$token_re" && [ "${#token}" -ge 16 ] && [ "${#token}" -le 512 ] ||
    die 2 "the enrollment token is missing or invalid (16-512 printable characters, no spaces)"

# ---- 4. Cross-check the key with the live gateway (optional but on by default).
if [ "$check_gateway" -eq 1 ]; then
    if ! command -v curl >/dev/null 2>&1; then
        printf 'setup: warning: curl not found; skipping the gateway check (use --no-gateway-check to silence).\n' >&2
    else
        info "Checking the gateway at $gateway_url"
        curl_args=(--silent --show-error --fail --max-time 15 --proto '=https' --tlsv1.2 --max-filesize 4096)
        # SECURITY: certificate verification stays on; a private CA is added, never bypassed.
        [ -n "$ca_file" ] && curl_args+=(--cacert "$ca_file")
        if ! identity="$(curl "${curl_args[@]}" "$gateway_url/v1/node/identity")"; then
            die 4 "cannot reach $gateway_url/v1/node/identity over verified https (wrong address, firewall, or certificate not trusted; for a private CA pass --ca-file)"
        fi
        # The answer is untrusted: extract only allow-listed values with fixed patterns.
        live_key="$(printf '%s' "$identity" | grep -Eo '"gateway_public_key_hex"[[:space:]]*:[[:space:]]*"[0-9a-f]{64}"' | grep -Eo '[0-9a-f]{64}' || true)"
        live_id="$(printf '%s' "$identity" | grep -Eo '"gateway_id"[[:space:]]*:[[:space:]]*"[A-Za-z0-9._-]{1,64}"' | sed -E 's/.*"([^"]*)"$/\1/' || true)"
        [ -n "$live_key" ] || die 4 "the gateway answered, but not with a valid identity"
        # SECURITY: a different key means a wrong gateway or someone in the middle (CWE-345).
        [ "$live_key" = "$pubkey" ] || die 4 "the gateway's public key does not match the one you were given; do not continue, ask the gateway operator"
        [ "$live_id" = "$gateway_id" ] || die 4 "the gateway reports id '$live_id', not '$gateway_id'"
        info "Gateway key and id match"
        if [ -n "$pin" ]; then
            if command -v openssl >/dev/null 2>&1 && command -v sha256sum >/dev/null 2>&1; then
                hostport="${gateway_url#https://}"
                host="${hostport%%:*}"
                case "$hostport" in *:*) ;; *) hostport="$hostport:443" ;; esac
                live_pin="$(openssl s_client -connect "$hostport" -servername "$host" </dev/null 2>/dev/null |
                    openssl x509 -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
                # The live certificate must be one of the pins (current or backup).
                case ",$pin," in
                    *",$live_pin,"*) ;;
                    *) die 4 "the gateway certificate does not match --pin" ;;
                esac
                info "Certificate pin matches"
            else
                printf 'setup: warning: openssl/sha256sum not found; the node will check --pin itself.\n' >&2
            fi
        fi
    fi
fi

# ---- 5. Write the configuration.
mkdir -p "$here/gateway" "$here/secrets"
# gateway/ holds public files only and is bind-mounted as a directory, so the container user
# must be able to list it. SECURITY: secrets/ is owner-only on the host (CWE-732).
chmod 755 "$here/gateway"
chmod 700 "$here/secrets"
write_file "$here/gateway/gateway_public_key_hex" 644 "$pubkey"
ca_env="# P2P_NODE_TLS_CA_FILE="
if [ -n "$ca_file" ]; then
    write_file "$here/gateway/ca.pem" 644 "$(cat "$ca_file")"
    ca_env="P2P_NODE_TLS_CA_FILE=/gateway/ca.pem"
fi
# 0644 inside the 0700 directory: readable by the node container (UID 10001), by nobody else
# on the host (see the header).
write_file "$here/secrets/enroll_token" 644 "$token"
token=""

compose_files="compose.yml"
[ "$nvidia" -eq 1 ] && compose_files="$compose_files:compose.gpu.yml"
[ "$amd" -eq 1 ] && compose_files="$compose_files:compose.amd.yml"
[ "$host_ollama" -eq 1 ] && compose_files="$compose_files:compose.host-ollama.yml"
for o in "${extra_os[@]}"; do
    compose_files="$compose_files:compose.os.$o.yml"
    # The extra pair must wait for ollama-guard, not the bundled ollama that compose.host-ollama.yml turns off.
    [ "$host_ollama" -eq 1 ] && compose_files="$compose_files:compose.host-ollama.os.$o.yml"
done
# SECURITY-WARNING: only the Go node can use the gateway relay. The other languages get the direct layout
# (compose.direct-gateway.yml): their node container joins gateway_egress and can reach this host's LAN.
# Accepted risk, said out loud here (docs/configuration/peer-node-compose.md).
if [ "$lang" != "go" ]; then
    compose_files="$compose_files:compose.direct-gateway.yml"
    for o in "${extra_os[@]}"; do compose_files="$compose_files:compose.direct-gateway.os.$o.yml"; done
    printf 'setup: warning: the %s node cannot use the gateway relay: it connects to the gateway directly, so its container can also reach this host'"'"'s LAN. Use --lang go (the default) to keep it isolated.\n' "$lang" >&2
fi
for f in "${extra_compose[@]}"; do compose_files="$compose_files:$f"; done
# The sandbox runner: on only with --sandbox (deny by default, NIST CM-7).
sandbox_env="# Sandbox runner off (setup.sh --sandbox turns it on).
# COMPOSE_PROFILES=sandbox
# P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock
# SANDBOX_TOOLKIT=
# P2P_SANDBOX_IMAGE="
if [ -n "$sandbox" ]; then
    toolkit="$sandbox"
    [ "$toolkit" = "base" ] && toolkit=""
    sandbox_env="# Sandbox runner on (setup.sh --sandbox $sandbox): runs gateway-signed jobs, no network.
P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock
SANDBOX_TOOLKIT=$toolkit
P2P_SANDBOX_IMAGE=${sandbox_image:-p2p-ai/sandbox:${toolkit:-dev}}"
    # A runner image pinned by digest: tell the runner its digest, so a gateway holding the release's
    # signed toolchain manifest can check the capability claims against it (docs/features/toolchain-manifests.md).
    # SECURITY: the reference was matched against an allow-list above, so the digest is exactly sha256: + 64 hex (CWE-93).
    case "$sandbox_image" in *@sha256:*) sandbox_env="$sandbox_env
P2P_SANDBOX_IMAGE_DIGEST=sha256:${sandbox_image##*@sha256:}" ;; esac
fi
# The web runner and its egress proxy: on only with --web (deny by default, NIST CM-7). The limits are
# this volunteer's own (requests per minute, megabytes per day), written out so they are easy to change.
web_env="# Web runner off (setup.sh --web docs|open turns it on).
# P2P_NODE_WEB_SOCKET=/run/p2p-web/web.sock
# P2P_EGRESS_MODE=docs"
if [ -n "$web" ]; then
    web_env="# Web runner on (setup.sh --web $web): fetches public pages for gateway-signed web_fetch commands
# through the egress proxy; private and LAN addresses are refused, no port is published.
P2P_NODE_WEB_SOCKET=/run/p2p-web/web.sock
P2P_EGRESS_MODE=$web
P2P_EGRESS_ALLOW_HOSTS=
P2P_EGRESS_BLOCK_HOSTS=
P2P_EGRESS_RATE_PER_MIN=60
P2P_EGRESS_MAX_MB_PER_DAY=500"
fi
# COMPOSE_PROFILES names every optional part that is on (Compose reads both from the same .env).
profiles=""
if [ -n "$sandbox" ]; then profiles="sandbox"; fi
if [ -n "$web" ]; then profiles="${profiles:+$profiles,}web"; fi
profiles_env="# COMPOSE_PROFILES= (none: setup.sh --sandbox and --web add sandbox and web)"
if [ -n "$profiles" ]; then profiles_env="COMPOSE_PROFILES=$profiles"; fi
# Several OSes: every pair is its own node with its own name; the primary one gets its suffix too.
env_node_name="$node_name"
if [ "${#extra_os[@]}" -gt 0 ]; then
    env_node_name="$node_name-$sb_primary_suffix"
    sandbox_env="$sandbox_env
# One more node + runner pair per extra OS (compose.os.<os>.yml): own identity, own name."
    for o in "${extra_os[@]}"; do
        up="$(printf '%s' "$o" | tr '[:lower:]' '[:upper:]')"
        sandbox_env="$sandbox_env
P2P_NODE_NAME_$up=$node_name-$o"
    done
    # Signed runner images of the extra OSes, with their digests (compose.os.<os>.yml reads both).
    # SECURITY: rel_get only returned allow-listed, digest-pinned references (CWE-93).
    for e in "${rel_sandbox_extra[@]}"; do
        sandbox_env="$sandbox_env
P2P_SANDBOX_IMAGE_${e%%=*}=${e#*=}
P2P_SANDBOX_IMAGE_DIGEST_${e%%=*}=sha256:${e##*@sha256:}"
    done
fi
# Values are allow-listed above (no quote, no newline). P2P_NODE_GPUS may hold spaces, so it is
# single-quoted, which Compose reads literally. The --amd lines use `if`, not `&&`: an assignment takes
# the status of its last command substitution, so a false `&&` test stopped the script here (set -e).
env_body="# Written by deploy/peer-node/setup.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ). No secret here:
# the enrollment token is in secrets/enroll_token. Every key: docs/configuration/peer-node-compose.md.
COMPOSE_FILE=$compose_files
COMPOSE_PATH_SEPARATOR=:
NODE_LANG=$lang
P2P_NODE_IMAGE=${image:-p2p-ai/node:$lang}
P2P_NODE_NAME=$env_node_name
P2P_GATEWAY_NODE_URL=$gateway_url
P2P_GATEWAY_ID=$gateway_id
P2P_NODE_MODELS=$models
# Gateway relay: the node's one way out, to this gateway address only (1 = a private address is allowed).
P2P_RELAY_TARGETS=$relay_target
P2P_RELAY_ALLOW_PRIVATE=$gateway_on_lan
$(if [ -n "$egress_image" ]; then printf 'P2P_EGRESS_IMAGE=%s' "$egress_image"; else printf '# P2P_EGRESS_IMAGE= (relay image; empty: p2p-ai/egress:dev)'; fi)
$ca_env
P2P_NODE_TLS_PIN_SHA256=$pin
P2P_NODE_CPU_CORES=$cpu_cores
P2P_NODE_RAM_GB=$ram_gb
P2P_NODE_GPUS='$gpus'
$(if [ "$amd" -eq 1 ]; then printf 'P2P_RENDER_GID=%s\nP2P_VIDEO_GID=%s\n' "$render_gid" "$video_gid"; fi)
$profiles_env
$sandbox_env
$web_env"
# .env is read only by docker compose on the host, so it stays owner-only.
write_file "$here/.env" 600 "$env_body"
info "Wrote $here/.env, gateway/ and secrets/enroll_token (secrets/ is owner-only)"

if [ "$start" -eq 0 ]; then
    build_flag="--build"
    [ -n "$image" ] || [ "$no_build" -eq 1 ] && build_flag="--no-build"
    info "Files written. Start later with: cd $here && docker compose --profile init run --rm model-init && docker compose up -d $build_flag"
    exit 0
fi

# ---- 6. Download the model once, then start.
cd "$here"
info "Downloading $models (first run only; can take a while)"
if [ "$host_ollama" -eq 1 ]; then
    info "Host Ollama mode: pull the models on the host yourself (ollama pull $models); nothing is downloaded here."
else
    docker compose --profile init run --rm model-init || die 5 "model download failed (see the output above)"
fi
services="p2p-node, the gateway relay and ollama"
[ -n "$sandbox" ] && services="p2p-node, the gateway relay, ollama and the sandbox runner"
[ -n "$web" ] && services="$services, the web runner and its egress proxy"
[ "${#extra_os[@]}" -gt 0 ] && services="$services (${#extra_os[@]} more node + runner pairs, one shared ollama)"
if [ -n "$image" ] || [ "$no_build" -eq 1 ]; then
    info "Starting $services (no build)"
    docker compose up -d --no-build || die 5 "docker compose up failed (see the output above)"
else
    info "Building and starting $services"
    docker compose up -d --build || die 5 "docker compose up failed (see the output above)"
fi

info "Waiting for the node to start"
for _ in $(seq 1 30); do
    state="$(docker compose ps --format '{{.Service}} {{.State}}' 2>/dev/null | awk '$1=="p2p-node"{print $2}')"
    [ "$state" = "running" ] && break
    sleep 2
done
[ "${state:-}" = "running" ] || { docker compose logs --tail 40 p2p-node >&2 || true; die 5 "p2p-node is not running (log above)"; }
# compose up waited for the relay to be healthy (p2p-node depends on it); a stopped relay refused its settings.
st="$(docker compose ps --format '{{.Service}} {{.State}}' 2>/dev/null | awk '$1=="gateway-relay"{print $2}')"
[ "$st" = "running" ] || { docker compose logs --tail 40 gateway-relay >&2 || true; die 5 "the gateway relay is not running (log above)"; }
if [ -n "$sandbox" ]; then
    # compose up waited for the runner to be healthy (p2p-node depends on it), so a stopped runner
    # here means it refused to start (for example: it found a network interface).
    sb_state="$(docker compose ps --format '{{.Service}} {{.State}}' 2>/dev/null | awk '$1=="sandbox"{print $2}')"
    [ "$sb_state" = "running" ] || { docker compose logs --tail 40 sandbox >&2 || true; die 5 "the sandbox runner is not running (log above)"; }
fi

if [ -n "$web" ]; then
    # Like the sandbox: compose up waited for both to be healthy, so a stopped one refused to start
    # (for example: the web runner found a default route, which means it was not confined).
    for svc in egress web; do
        st="$(docker compose ps --format '{{.Service}} {{.State}}' 2>/dev/null | awk -v s="$svc" '$1==s{print $2}')"
        [ "$st" = "running" ] || { docker compose logs --tail 40 "$svc" >&2 || true; die 5 "$svc (web runner) is not running (log above)"; }
    done
fi

for o in "${extra_os[@]}"; do
    for svc in "p2p-node-$o" "sandbox-$o"; do
        st="$(docker compose ps --format '{{.Service}} {{.State}}' 2>/dev/null | awk -v s="$svc" '$1==s{print $2}')"
        [ "$st" = "running" ] || { docker compose logs --tail 40 "$svc" >&2 || true; die 5 "$svc is not running (log above)"; }
    done
done

via=" directly (no gateway relay for the $lang node)"
if [ "$lang" = go ]; then via=" through the gateway relay"; fi
cat <<EOF

Peer node "$env_node_name" is running and connecting to $gateway_url$via.
  Logs:   cd $here && docker compose logs -f p2p-node
  Stop:   cd $here && docker compose down          (keeps models and the node identity)
Tell the gateway operator your node name. If their gateway requires approval, your node
gets work once they approve it; they will see it as "$env_node_name-<6 hex>" in their node list.
EOF
if [ -n "$web" ]; then
    cat <<EOF
Web runner on (mode $web). The gateway offers web_fetch only when its operator sets GATEWAY_NET_TOOLS.
  Limits: P2P_EGRESS_RATE_PER_MIN and P2P_EGRESS_MAX_MB_PER_DAY in $here/.env
  Proxy log (host names only): cd $here && docker compose logs egress
EOF
fi
