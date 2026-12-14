#!/bin/sh
# deploy/node-native-entrypoint.sh -- container entrypoint shared by every language node image
# (deploy/Dockerfile.node.{cpp,go,rust,typescript,python}).
#
# Purpose: build a NODE-SPEC config file from environment variables and exec the node binary
# of the image's language, so the `p2p-node` Compose service (NODE_LANG=<lang>) and the
# production peer node (deploy/peer-node/compose.yml) run any of the five nodes the same way.
# The node attaches to the gateway's node port (GATEWAY_NODE_LISTEN) with an enrollment token.
#
# Usage:
#   node-native-entrypoint.sh run        build /tmp/node.json and exec the node
#   node-native-entrypoint.sh --version  print the node version (image smoke check)
#   node-native-entrypoint.sh <args...>  pass any other arguments straight to the node binary
#
# Inputs (environment, set by docker-compose.yml; trust boundary = operator configuration):
#   P2P_NODE_LANG                 set by the Dockerfile: cpp | go | rust | typescript | python
#   P2P_NODE_NAME                 node name, [A-Za-z0-9._-]{1,64} (default docker-live-node)
#   P2P_NODE_GATEWAY_URL          the gateway's node port, http(s)://host[:port] (required)
#   P2P_NODE_GATEWAY_ID           the gateway's GATEWAY_ID, [A-Za-z0-9._-]{1,64} (required)
#   P2P_NODE_GATEWAY_PUBKEY_FILE  file holding the gateway's Ed25519 public key, 64 hex (required)
#   P2P_NODE_ENROLL_TOKEN_FILE    file holding the gateway enrollment token (preferred), or
#   P2P_NODE_ENROLL_TOKEN         the token itself (dev stack); one of the two is required
#   P2P_NODE_TLS_CA_FILE          optional CA bundle for an https gateway URL
#   P2P_NODE_TLS_PIN_SHA256       optional SHA-256 of the gateway's leaf certificate (64 hex), or up
#                                 to four separated by commas: the current one plus backups
#   P2P_NODE_TLS_PIN_ONLY         optional, Go node only (ADR-037 P4): "1" trusts the gateway by the pin
#                                 above alone, with no certificate chain (a volunteer gateway's own CA).
#                                 Needs P2P_NODE_TLS_PIN_SHA256 and refuses P2P_NODE_TLS_CA_FILE.
#   P2P_NODE_OPEN_JOIN            optional, Go node only (ADR-037 P4): "1" joins a gateway with open
#                                 enrollment without any token (the volunteer setup's --join auto). Refuses
#                                 a token (P2P_NODE_ENROLL_TOKEN, or a token file that is not empty): a token is
#                                 never sent to a gateway found through discovery.
#   P2P_NODE_REQUIRE_HTTPS        optional; "1" refuses a gateway URL that is not https://
#                                 (set by the production peer-node Compose file)
#   P2P_NODE_GATEWAY_PROXY        optional, Go node only: http://host:port of the gateway relay the
#                                 gateway connection tunnels through (p2pegress mode gateway, the
#                                 all-in-one stack's remote mode). Needs an https gateway URL.
#   P2P_NODE_ROLE                 optional, Go node only (ADR-037 P3): both (default), models or tools. A tools
#                                 node runs sandbox work and project copies only and needs no Ollama: the two
#                                 settings below are then optional and never contacted. A models node reports
#                                 and runs no tool work.
#   P2P_NODE_OLLAMA_URL           the provider's own Ollama, http(s)://host[:port] (required unless role tools)
#   P2P_NODE_MODEL_ENGINE         optional, Go node only (ADR-038 E1): auto (node default) uses a NEXUS Engine
#                                 proxy when its P2P-AI profile answers, else Ollama; ollama never uses Nexus;
#                                 nexus-proxy sends inference only to Nexus (needs the token file below)
#   P2P_NODE_NEXUS_URL            optional, Go node only: the NEXUS Engine proxy, http(s)://host[:port]
#                                 (node default http://127.0.0.1:11435)
#   P2P_NODE_NEXUS_TOKEN_FILE     optional, Go node only: absolute path of a file holding the Nexus profile's
#                                 bearer token (a mounted secret; never pass the token itself)
#   P2P_NODE_UPSTREAMS_FILE       optional, Go node only (ADR-039 M1c): absolute path of a JSON file with the node's
#                                 extra upstreams (the node's `upstreams_file`; written by the volunteer setup's
#                                 --also-join into gateway/upstreams.json). Holds no secret: tokens are file paths.
#   P2P_NODE_UPSTREAM_MODE        optional, Go node only: main-first (node default) or parallel
#   P2P_NODE_HELP_DEV_ORCHESTRATORS  optional, Go node only: off (node default), ask or auto
#   P2P_NODE_NEXUS_MAX_TOKENS     optional, Go node only (ADR-054 C1): the proxy's --p2p-max-tokens, 1-131072
#                                 (node default 4096); keep it equal to the proxy's NEXUS_P2P_MAX_TOKENS
#   P2P_NODE_MODELS               comma-separated allowed model tags (required unless role tools)
#   P2P_NODE_MAX_CPU_UTIL_PCT     optional CPU overload threshold, 1-100
#   P2P_NODE_MAX_RAM_UTIL_PCT     optional RAM overload threshold, 1-100 (100 = no RAM check)
#   P2P_NODE_HEARTBEAT_S          optional heartbeat interval in whole seconds, 1-300 (default 1)
#   P2P_NODE_CPU_CORES            optional CPU cores to report, 1-4096 (default: cgroup limit,
#                                 else the node detects)
#   P2P_NODE_RAM_GB               optional RAM in GiB to report, e.g. 15.5 (default: cgroup limit,
#                                 else the node detects)
#   P2P_NODE_GPUS                 optional: "none", or vendor:model:vram_gb[,...] (default: the node
#                                 probes, which finds nothing unless the GPU is visible to it)
#   P2P_NODE_PLATFORM             optional capability record v1 (docs/platform-roadmap.md phase 2):
#                                 "auto" (default) runs /app/probe-platform.sh, "off" sends none,
#                                 or an absolute path to an operator-written JSON file
#   P2P_NODE_SANDBOX_SOCKET       optional absolute path of a p2psandbox runner's Unix socket
#                                 (docs/features/sandbox-runner.md). Unset (default) = run_job
#                                 commands are refused. Go node only (P2P_NODE_LANG=go).
#   P2P_NODE_WEB_SOCKET           optional absolute path of a p2pweb runner's Unix socket
#                                 (docs/features/web-fetch.md). Unset (default) = web_fetch
#                                 commands are refused. Go node only (P2P_NODE_LANG=go).
#   P2P_NODE_COMPOSE_SOCKET       optional absolute path of a p2pcompose broker's Unix socket
#                                 (docs/features/compose-broker.md). Unset (default) = compose_up_test
#                                 commands are refused. Go node only (P2P_NODE_LANG=go).
#   P2P_NODE_MCP_NODE_PATH        optional, Go node only: absolute path of a Node.js 22.13+ binary
#                                 in the image; turns on workspace tools (mcp_host, see
#                                 docs/features/node-workspace-tools.md). Empty: tools stay off.
#   P2P_NODE_MCP_READ_ONLY        optional, "1" allows only the read-only tools (default 0)
#   P2P_NODE_SERVE_PUBLIC_NETWORK optional, Go node only (ADR-037 P4): 0 (default) or 1, run requests that came from
#                                 the public network (serve_public_network); with 0 the node refuses them
#   P2P_NODE_CONCURRENCY_FROM_OLLAMA optional, Go node only (ADR-048 A7): 0 (default) or 1, take max_concurrent_jobs
#                                 from the OLLAMA_NUM_PARALLEL variable of the node's own environment
#                                 (concurrency_from_ollama); an unset variable keeps the node's default
#   P2P_NODE_SERVE_MASTER         optional, 0 or 1 (default 0 since ADR-037, opt in): run work from the P2P-AI master gateway
#                                 (serve_master, ADR-032); 0 makes the node refuse origin "master"
#   P2P_NODE_SELF_TRAINING        optional, "1" opts the node in to idle-time evaluation jobs (default 0;
#                                 ADR-023, docs/features/network-self-training.md section 2.3f), with
#   P2P_NODE_SELF_TRAINING_IDLE_AFTER_S             optional, 60-86400 (node default 600)
#   P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY      optional, 1-1440 (node default 180)
#   P2P_NODE_SELF_TRAINING_WINDOWS                  optional, up to 8 comma-separated HH:MM-HH:MM local times
#   P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY         optional, 0 or 1 (node default 1)
#   P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS  optional, 0 or 1 (node default 0)
# Outputs: /tmp/node.json (owner-only; holds only public values and file paths),
#   /tmp/platform.json (owner-only, P2P_NODE_PLATFORM=auto only),
#   /tmp/enroll_token (owner-only, only when P2P_NODE_ENROLL_TOKEN is used), then the node process.
#
# Security:
#   - Every value is allow-list validated before it is written into JSON, so no value can
#     inject JSON keys or shell syntax (CWE-20, CWE-74, OWASP ASVS V5.1). Values containing a
#     newline are rejected first, because grep matches line by line.
#   - Fails closed: any missing or invalid value exits 2 before the node starts.
#   - The only secret handled is the enrollment token. It is never written into the config or
#     logged: the node reads it from its own file. A token passed in the environment is moved to
#     an owner-only file on tmpfs and removed from the environment before exec, so it is not
#     inherited by the node process (CWE-526). docker inspect still shows container env, which is
#     why a mounted secret file (P2P_NODE_ENROLL_TOKEN_FILE) is preferred outside development.
#   - The node creates its own Ed25519 identity key in the /data volume (owner-only) on first
#     start; the key file is per language because the five implementations do not share one key
#     file format.
#   - An https gateway URL is verified against the system trust store, or the given CA file, and
#     optionally a certificate pin (CWE-295). TLS verification is never turned off here.
#   - allow_pull is always false (the node never downloads models); auto_load only re-loads an
#     allowed model that is already installed (NIST SP 800-53 CM-7).
#   - Runs as the image's non-root user; `exec` replaces the shell so signals reach the node.
# Dependencies: POSIX sh, grep -E, printf (busybox on Alpine, dash on Debian/Ubuntu).
set -eu
# SECURITY: byte-wise character classes, so the allow-list ranges below mean the same thing in
# every image regardless of its locale.
export LC_ALL=C

die() {
    printf '%s\n' "node-native-entrypoint: $*" >&2
    exit 2
}

nl='
'

# check NAME VALUE ERE -- exit 2 unless VALUE is one line that fully matches ERE.
check() {
    case "$2" in
        "" | *"$nl"*) die "$1 is missing or invalid" ;;
    esac
    printf '%s' "$2" | grep -Eqx -- "$3" || die "$1 is invalid"
}

lang="${P2P_NODE_LANG:-}"
case "$lang" in
    cpp | go | rust) node_cmd="/usr/local/bin/p2pnode" ;;
    typescript) node_cmd="node /app/dist/src/cli.js" ;;
    python) node_cmd="python -m p2pnode" ;;
    *) die "P2P_NODE_LANG must be cpp, go, rust, typescript or python" ;;
esac

# Non-"run" invocations go straight to the binary (for example the default CMD --version).
if [ "${1:-run}" != "run" ]; then
    # shellcheck disable=SC2086 # node_cmd is a fixed, trusted word list chosen above
    exec $node_cmd "$@"
fi

name_re='[A-Za-z0-9._-]{1,64}'
url_re='https?://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/?'
model_re='[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}'

node_name="${P2P_NODE_NAME:-docker-live-node}"
check P2P_NODE_NAME "$node_name" "$name_re"
gateway_url="${P2P_NODE_GATEWAY_URL:-}"
check P2P_NODE_GATEWAY_URL "$gateway_url" "$url_re"
# SECURITY: a production node must not send its enrollment token or prompts in clear text over
# a network it does not control (CWE-319). The dev stack uses plain HTTP on an internal network.
case "${P2P_NODE_REQUIRE_HTTPS:-0}" in
    0) ;;
    1) case "$gateway_url" in https://*) ;; *) die "P2P_NODE_GATEWAY_URL must be https:// (P2P_NODE_REQUIRE_HTTPS=1)" ;; esac ;;
    *) die "P2P_NODE_REQUIRE_HTTPS must be 0 or 1" ;;
esac
gateway_id="${P2P_NODE_GATEWAY_ID:-}"
check P2P_NODE_GATEWAY_ID "$gateway_id" "$name_re"
# ADR-037 P3: the node's role, strict allow-list (CWE-20); only the Go node has it.
role="${P2P_NODE_ROLE:-both}"
case "$role" in
    both|models|tools) ;;
    *) die "P2P_NODE_ROLE must be both, models or tools" ;;
esac
[ "$role" = both ] || [ "$lang" = go ] || die "P2P_NODE_ROLE is only supported by the Go node"
ollama_url="${P2P_NODE_OLLAMA_URL:-}"
# A tools node never asks Ollama: a fixed loopback placeholder keeps the config valid when none is given.
if [ "$role" = tools ] && [ -z "$ollama_url" ]; then ollama_url="http://127.0.0.1:11434"; fi
check P2P_NODE_OLLAMA_URL "$ollama_url" "$url_re"

pub_file="${P2P_NODE_GATEWAY_PUBKEY_FILE:-}"
[ -n "$pub_file" ] && [ -r "$pub_file" ] || die "P2P_NODE_GATEWAY_PUBKEY_FILE is missing or unreadable"
# The key file is written by the gateway (GATEWAY_NODE_PUBKEY_FILE) or copied from the gateway
# operator; tolerate surrounding whitespace only.
pub="$(tr -d ' \t\r\n' < "$pub_file")"
check "gateway public key" "$pub" '[0-9a-f]{64}'

models="${P2P_NODE_MODELS:-}"
if [ "$role" = tools ] && [ -z "$models" ]; then
    models_json="" # a tools node serves no models (role.go)
else
    check P2P_NODE_MODELS "$models" "$model_re(,$model_re)*"
    # Safe to quote naively: every character was allow-listed above (no quote or backslash).
    models_json="$(printf '%s' "$models" | sed 's/[^,][^,]*/"&"/g')"
fi

heartbeat="${P2P_NODE_HEARTBEAT_S:-1}"
check P2P_NODE_HEARTBEAT_S "$heartbeat" '[1-9]|[1-9][0-9]|[12][0-9][0-9]|300'

# SECURITY: enrollment token. Value checks match the nodes' own rules (16-512 printable ASCII,
# no spaces), so a bad token fails here with a clear message instead of a refused hello.
# Every ERE repeat bound in this script stays at or below 255: POSIX only guarantees
# RE_DUP_MAX 255, and musl (Alpine, the Go image) rejects '{16,512}' as a bad regex, which
# stopped the Go node from starting. The token's 16-512 length is checked with ${#...} instead.
token_re='[!-~]+'
token_min=16
token_max=512
path_re='/[A-Za-z0-9._/-]{1,255}'
# ADR-038 E1: the model engine (Go node only). SECURITY: fixed allow-list (CWE-20); the URL gets the same shape check as
# P2P_NODE_OLLAMA_URL and the node applies its address policy on top (CWE-918); the Nexus token is only ever a path to
# a mounted secret file, never a value in the environment or the config (CWE-798, CWE-214).
model_engine="${P2P_NODE_MODEL_ENGINE:-}"
nexus_url="${P2P_NODE_NEXUS_URL:-}"
nexus_token_file="${P2P_NODE_NEXUS_TOKEN_FILE:-}"
nexus_max_tokens="${P2P_NODE_NEXUS_MAX_TOKENS:-}"
case "$model_engine" in
    '' | auto | ollama | nexus-proxy) ;;
    *) die "P2P_NODE_MODEL_ENGINE must be auto, ollama or nexus-proxy" ;;
esac
if [ -n "$model_engine$nexus_url$nexus_token_file$nexus_max_tokens" ] && [ "$lang" != go ]; then
    die "P2P_NODE_MODEL_ENGINE, P2P_NODE_NEXUS_URL, P2P_NODE_NEXUS_TOKEN_FILE and P2P_NODE_NEXUS_MAX_TOKENS are only supported by the Go node"
fi
if [ -n "$nexus_max_tokens" ]; then
    # SECURITY: digits only, no leading zero, then a numeric range check, so nothing but a number reaches the JSON
    # config (CWE-20, CWE-116). The node checks the range again.
    check P2P_NODE_NEXUS_MAX_TOKENS "$nexus_max_tokens" '[1-9][0-9]{0,5}'
    [ "$nexus_max_tokens" -le 131072 ] || die "P2P_NODE_NEXUS_MAX_TOKENS must be 1-131072"
fi
[ -z "$nexus_url" ] || check P2P_NODE_NEXUS_URL "$nexus_url" "$url_re"
if [ -n "$nexus_token_file" ]; then
    check P2P_NODE_NEXUS_TOKEN_FILE "$nexus_token_file" "$path_re"
    [ -r "$nexus_token_file" ] || die "P2P_NODE_NEXUS_TOKEN_FILE is missing or unreadable"
fi
if [ "$model_engine" = nexus-proxy ] && [ -z "$nexus_token_file" ]; then
    die "P2P_NODE_MODEL_ENGINE=nexus-proxy needs P2P_NODE_NEXUS_TOKEN_FILE"
fi

# ADR-039 M1c: extra upstreams (Go node only). SECURITY: the file is only a path to a mounted, read-only file; the node
# itself parses it strictly (unknown keys, size and every field checked; CWE-20). Mode and opt-in are allow-listed.
upstreams_file="${P2P_NODE_UPSTREAMS_FILE:-}"
upstream_mode="${P2P_NODE_UPSTREAM_MODE:-}"
help_dev="${P2P_NODE_HELP_DEV_ORCHESTRATORS:-}"
case "$upstream_mode" in '' | main-first | parallel) ;; *) die "P2P_NODE_UPSTREAM_MODE must be main-first or parallel" ;; esac
case "$help_dev" in '' | off | ask | auto) ;; *) die "P2P_NODE_HELP_DEV_ORCHESTRATORS must be off, ask or auto" ;; esac
if [ -n "$upstreams_file$upstream_mode$help_dev" ] && [ "$lang" != go ]; then
    die "P2P_NODE_UPSTREAMS_FILE, P2P_NODE_UPSTREAM_MODE and P2P_NODE_HELP_DEV_ORCHESTRATORS are only supported by the Go node"
fi
if [ -n "$upstreams_file" ]; then
    check P2P_NODE_UPSTREAMS_FILE "$upstreams_file" "$path_re"
    [ -r "$upstreams_file" ] || die "P2P_NODE_UPSTREAMS_FILE is missing or unreadable"
fi

# ADR-037 P4: an open join carries no token at all. SECURITY: a token next to it is refused, because the gateway
# was found through discovery and must never receive the operator's token for another gateway (CWE-522).
open_join=0
case "${P2P_NODE_OPEN_JOIN:-0}" in
    1)
        [ "$lang" = go ] || die "P2P_NODE_OPEN_JOIN is only supported by the Go node"
        # The volunteer stack always mounts its token secret; for an open join setup.sh leaves that file empty, so
        # an empty (or absent) file is accepted and one that holds anything is refused.
        [ -z "${P2P_NODE_ENROLL_TOKEN:-}" ] || die "P2P_NODE_OPEN_JOIN joins without a token: unset P2P_NODE_ENROLL_TOKEN"
        if [ -n "${P2P_NODE_ENROLL_TOKEN_FILE:-}" ] && [ -s "$P2P_NODE_ENROLL_TOKEN_FILE" ]; then
            die "P2P_NODE_OPEN_JOIN joins without a token: P2P_NODE_ENROLL_TOKEN_FILE must be empty"
        fi
        open_join=1 ;;
    0) ;;
    *) die "P2P_NODE_OPEN_JOIN must be 0 or 1" ;;
esac
token_file=""
if [ "$open_join" = 1 ]; then
    :
elif [ -n "${P2P_NODE_ENROLL_TOKEN_FILE:-}" ]; then
    check P2P_NODE_ENROLL_TOKEN_FILE "$P2P_NODE_ENROLL_TOKEN_FILE" "$path_re"
    [ -r "$P2P_NODE_ENROLL_TOKEN_FILE" ] || die "P2P_NODE_ENROLL_TOKEN_FILE is unreadable"
    token_file="$P2P_NODE_ENROLL_TOKEN_FILE"
elif [ -n "${P2P_NODE_ENROLL_TOKEN:-}" ]; then
    check P2P_NODE_ENROLL_TOKEN "$P2P_NODE_ENROLL_TOKEN" "$token_re"
    # SECURITY: length bound (CWE-20). LC_ALL=C and the ASCII-only ERE above make ${#...} a byte count.
    token_len=${#P2P_NODE_ENROLL_TOKEN}
    if [ "$token_len" -lt "$token_min" ] || [ "$token_len" -gt "$token_max" ]; then
        die "P2P_NODE_ENROLL_TOKEN is invalid (needs $token_min-$token_max characters)"
    fi
    token_file=/tmp/enroll_token
    # SECURITY: owner-only file on tmpfs (never on a volume, gone when the container stops).
    (umask 077 && printf '%s\n' "$P2P_NODE_ENROLL_TOKEN" > "$token_file")
else
    die "set P2P_NODE_ENROLL_TOKEN_FILE (or P2P_NODE_ENROLL_TOKEN): the gateway refuses nodes without it"
fi
# SECURITY: the node process does not inherit the token through its environment.
unset P2P_NODE_ENROLL_TOKEN

# ---- Gateway relay (docs/features/egress-proxy.md, gateway mode). In the all-in-one stack's remote mode
# the node has no route out of the stack; it reaches the gateway as a CONNECT tunnel through the relay,
# which allows only the configured gateway address. SECURITY: http://host:port only, so no credential or
# path can ride along (CWE-522); an https gateway is required so the relay sees TLS bytes and never the
# token (CWE-319); refused for node languages that have no gateway_proxy setting instead of being
# silently ignored, which would leave the node unable to reach its gateway (fail closed).
proxy_line=""
if [ -n "${P2P_NODE_GATEWAY_PROXY:-}" ]; then
    [ "$lang" = "go" ] || die "P2P_NODE_GATEWAY_PROXY is supported by the Go node only (P2P_NODE_LANG=go)"
    check P2P_NODE_GATEWAY_PROXY "$P2P_NODE_GATEWAY_PROXY" 'http://[A-Za-z0-9.-]{1,253}:[0-9]{1,5}'
    case "$gateway_url" in
        https://*) ;;
        *) die "P2P_NODE_GATEWAY_PROXY needs an https:// P2P_NODE_GATEWAY_URL" ;;
    esac
    proxy_line="  \"gateway_proxy\": \"$P2P_NODE_GATEWAY_PROXY\","
fi

# ADR-037 P4: pin-only trust. SECURITY: only with a pin (else any certificate would pass, CWE-295) and never with a
# CA file (two trust rules at once; refuse rather than guess, CWE-636).
pin_only_json=""
case "${P2P_NODE_TLS_PIN_ONLY:-0}" in
    1)
        [ "$lang" = go ] || die "P2P_NODE_TLS_PIN_ONLY is only supported by the Go node"
        [ -n "${P2P_NODE_TLS_PIN_SHA256:-}" ] || die "P2P_NODE_TLS_PIN_ONLY needs P2P_NODE_TLS_PIN_SHA256"
        [ -z "${P2P_NODE_TLS_CA_FILE:-}" ] || die "P2P_NODE_TLS_PIN_ONLY trusts the pin alone: unset P2P_NODE_TLS_CA_FILE"
        pin_only_json=', "pin_only": true' ;;
    0) ;;
    *) die "P2P_NODE_TLS_PIN_ONLY must be 0 or 1" ;;
esac
tls_line=""
if [ -n "${P2P_NODE_TLS_CA_FILE:-}${P2P_NODE_TLS_PIN_SHA256:-}" ]; then
    case "$gateway_url" in
        https://*) ;;
        *) die "P2P_NODE_TLS_* needs an https:// P2P_NODE_GATEWAY_URL" ;;
    esac
    ca_json=""
    pin_json=""
    if [ -n "${P2P_NODE_TLS_CA_FILE:-}" ]; then
        check P2P_NODE_TLS_CA_FILE "$P2P_NODE_TLS_CA_FILE" "$path_re"
        [ -r "$P2P_NODE_TLS_CA_FILE" ] || die "P2P_NODE_TLS_CA_FILE is unreadable"
        ca_json="\"ca_file\": \"$P2P_NODE_TLS_CA_FILE\""
    fi
    if [ -n "${P2P_NODE_TLS_PIN_SHA256:-}" ]; then
        # SECURITY: one to four lowercase 64-hex digests, comma-separated (backup pins, NODE-SPEC 10);
        # the allow-list keeps quotes and backslashes out of the JSON below (CWE-116).
        check P2P_NODE_TLS_PIN_SHA256 "$P2P_NODE_TLS_PIN_SHA256" '[0-9a-f]{64}(,[0-9a-f]{64}){0,3}'
        pin_json="\"pin_sha256\": \"$P2P_NODE_TLS_PIN_SHA256\""
    fi
    sep=""
    if [ -n "$ca_json" ] && [ -n "$pin_json" ]; then sep=", "; fi
    tls_line="  \"tls\": {$ca_json$sep$pin_json$pin_only_json},"
fi

cpu_line=""
if [ -n "${P2P_NODE_MAX_CPU_UTIL_PCT:-}" ]; then
    check P2P_NODE_MAX_CPU_UTIL_PCT "$P2P_NODE_MAX_CPU_UTIL_PCT" '100(\.0+)?|[1-9][0-9]?(\.[0-9]{1,3})?'
    cpu_line="  \"max_cpu_util_pct\": $P2P_NODE_MAX_CPU_UTIL_PCT,"
fi

# SECURITY: same allow-list as the CPU threshold, so only a plain number reaches node.json (no JSON injection, CWE-74).
# The node refuses new model loads and jobs while host RAM use is above it (NODE-SPEC section 4).
ram_line=""
if [ -n "${P2P_NODE_MAX_RAM_UTIL_PCT:-}" ]; then
    check P2P_NODE_MAX_RAM_UTIL_PCT "$P2P_NODE_MAX_RAM_UTIL_PCT" '100(\.0+)?|[1-9][0-9]?(\.[0-9]{1,3})?'
    ram_line="  \"max_ram_util_pct\": $P2P_NODE_MAX_RAM_UTIL_PCT,"
fi

# ---- Hardware the node reports (NODE-SPEC section 8).
# Each value is taken, in order, from: the operator's P2P_NODE_* setting, then the container's
# cgroup v2 limit (so a node limited to 4 CPUs and 8 GiB does not advertise the whole host),
# then the node's own detection (key left out of the config). The gateway treats all of it as
# a claim: with GATEWAY_NODE_REQUIRE_APPROVAL the operator's approval caps it.
hw_parts=""
add_hw() { if [ -n "$hw_parts" ]; then hw_parts="$hw_parts, $1"; else hw_parts="$1"; fi; }

# whole_ceil_div A B -- ceil(A / B) for positive integers that fit in shell arithmetic.
whole_ceil_div() { echo $((($1 + $2 - 1) / $2)); }

if [ -n "${P2P_NODE_CPU_CORES:-}" ]; then
    check P2P_NODE_CPU_CORES "$P2P_NODE_CPU_CORES" '[1-9][0-9]{0,3}'
    [ "$P2P_NODE_CPU_CORES" -le 4096 ] || die "P2P_NODE_CPU_CORES is invalid (1-4096)"
    add_hw "\"cpu_cores\": $P2P_NODE_CPU_CORES"
elif [ -r /sys/fs/cgroup/cpu.max ]; then
    # cgroup v2 "QUOTA PERIOD" (microseconds) or "max PERIOD" for no limit. Digits are checked
    # before any arithmetic, so the file cannot inject anything (CWE-20).
    read -r cquota cperiod < /sys/fs/cgroup/cpu.max || true
    if printf '%s %s' "${cquota:-}" "${cperiod:-}" | grep -Eqx '[1-9][0-9]{0,12} [1-9][0-9]{0,12}'; then
        cores=$(whole_ceil_div "$cquota" "$cperiod")
        if [ "$cores" -ge 1 ] && [ "$cores" -le 4096 ]; then add_hw "\"cpu_cores\": $cores"; fi
    fi
fi

if [ -n "${P2P_NODE_RAM_GB:-}" ]; then
    check P2P_NODE_RAM_GB "$P2P_NODE_RAM_GB" '[0-9]{1,6}(\.[0-9]{1,2})?'
    if printf '%s' "$P2P_NODE_RAM_GB" | grep -Eqx '0+(\.0+)?'; then die "P2P_NODE_RAM_GB must be above 0"; fi
    add_hw "\"ram_gb\": $P2P_NODE_RAM_GB"
elif [ -r /sys/fs/cgroup/memory.max ]; then
    read -r mem_max < /sys/fs/cgroup/memory.max || true
    # A number of bytes (at most 1 PiB here), or "max" for no limit.
    if printf '%s' "${mem_max:-}" | grep -Eqx '[1-9][0-9]{0,15}'; then
        gib=1073741824
        whole=$((mem_max / gib))
        frac=$(((mem_max % gib) * 100 / gib))
        if [ "$whole" -gt 0 ] || [ "$frac" -gt 0 ]; then add_hw "$(printf '"ram_gb": %d.%02d' "$whole" "$frac")"; fi
    fi
fi

# P2P_NODE_GPUS: "none" (declare no GPU), or up to 16 comma-separated vendor:model:vram_gb
# entries, for example "nvidia:RTX 4090:24". Needed in Compose because the GPU is given to the
# Ollama container, so the node container cannot see it to detect it.
if [ -n "${P2P_NODE_GPUS:-}" ]; then
    if [ "$P2P_NODE_GPUS" = "none" ]; then
        add_hw '"gpus": []'
        # An empty list means "probe" to four of the five nodes; switch probing off so "none"
        # means no GPU in every language.
        export P2P_NODE_GPU_PROBE=0
    else
        gpu_re='(nvidia|amd|intel|apple|other):[A-Za-z0-9 ._()+-]{1,64}:[0-9]{1,4}(\.[0-9]{1,2})?'
        check P2P_NODE_GPUS "$P2P_NODE_GPUS" "$gpu_re(,$gpu_re)*"
        gpus_json=""
        n_gpus=0
        old_ifs=$IFS
        set -f
        IFS=,
        # shellcheck disable=SC2086 # split on commas on purpose; globbing is off (set -f)
        set -- $P2P_NODE_GPUS
        IFS=$old_ifs
        set +f
        for g in "$@"; do
            n_gpus=$((n_gpus + 1))
            [ "$n_gpus" -le 16 ] || die "P2P_NODE_GPUS lists more than 16 GPUs"
            g_vendor=${g%%:*}
            g_rest=${g#*:}
            g_model=${g_rest%%:*}
            g_vram=${g_rest#*:}
            # Safe to quote naively: the pattern above allows no quote, backslash or control character.
            entry=$(printf '{"vendor": "%s", "model": "%s", "vram_gb": %s}' "$g_vendor" "$g_model" "$g_vram")
            if [ -n "$gpus_json" ]; then gpus_json="$gpus_json, $entry"; else gpus_json="$entry"; fi
        done
        add_hw "\"gpus\": [$gpus_json]"
    fi
fi
hw_line=""
if [ -n "$hw_parts" ]; then hw_line="  \"hardware\": {$hw_parts},"; fi

# ---- Capability record v1 (docs/platform-roadmap.md section 3). A routing hint only: the gateway
# validates every field and never grants access because of it. "auto" probes the image; a probe
# failure only loses the hint (the node still serves chat), while an operator-given file that is
# missing is a configuration error.
platform_line=""
case "${P2P_NODE_PLATFORM:-auto}" in
    off) ;;
    auto)
        if [ -r /app/probe-platform.sh ]; then
            # SECURITY: owner-only file on tmpfs, written before node.json (umask set in a subshell).
            if (umask 077 && /bin/sh /app/probe-platform.sh > /tmp/platform.json); then
                platform_line='  "platform_file": "/tmp/platform.json",'
            else
                printf '%s\n' "node-native-entrypoint: platform probe failed; starting without a platform record" >&2
            fi
        fi
        ;;
    *)
        check P2P_NODE_PLATFORM "$P2P_NODE_PLATFORM" "$path_re"
        [ -r "$P2P_NODE_PLATFORM" ] || die "P2P_NODE_PLATFORM is unreadable"
        platform_line="  \"platform_file\": \"$P2P_NODE_PLATFORM\","
        ;;
esac

# ---- Sandbox runner (docs/features/sandbox-runner.md, platform roadmap phase 3). The node never
# runs job code itself; with a socket it forwards gateway-signed run_job commands to the runner
# container. SECURITY: opt-in (NIST CM-7); the path is checked against an allow-list pattern before it
# is written into node.json (CWE-73, no JSON injection).
sandbox_line=""
if [ -n "${P2P_NODE_SANDBOX_SOCKET:-}" ]; then
    # Every node language forwards run_job (Python, TypeScript, Rust and C++ since 2026-11-11, without inputs by
    # reference or workspaces; only the Go node has those).
    check P2P_NODE_SANDBOX_SOCKET "$P2P_NODE_SANDBOX_SOCKET" '/[A-Za-z0-9._/-]{1,99}'
    sandbox_line="  \"sandbox_socket\": \"$P2P_NODE_SANDBOX_SOCKET\","
fi

# ---- Web runner (docs/features/web-fetch.md). The node never fetches a web page itself; with a
# socket it forwards gateway-signed web_fetch commands to the web runner container, whose only way
# out is the egress proxy. SECURITY: opt-in (NIST CM-7), and refused for node languages that do
# not forward web_fetch, instead of being silently ignored (fail closed).
web_line=""
if [ -n "${P2P_NODE_WEB_SOCKET:-}" ]; then
    [ "$lang" = "go" ] || die "P2P_NODE_WEB_SOCKET is supported by the Go node only (P2P_NODE_LANG=go)"
    check P2P_NODE_WEB_SOCKET "$P2P_NODE_WEB_SOCKET" '/[A-Za-z0-9._/-]{1,99}'
    web_line="  \"web_socket\": \"$P2P_NODE_WEB_SOCKET\","
fi

# ---- Compose broker (docs/features/compose-broker.md). The node never talks to a Docker engine; with a
# socket it forwards gateway-signed compose_up_test commands to the broker container, which alone holds the
# engine's socket and has no network. SECURITY: opt-in (NIST CM-7), Go node only, fail closed otherwise.
compose_line=""
if [ -n "${P2P_NODE_COMPOSE_SOCKET:-}" ]; then
    [ "$lang" = "go" ] || die "P2P_NODE_COMPOSE_SOCKET is supported by the Go node only (P2P_NODE_LANG=go)"
    check P2P_NODE_COMPOSE_SOCKET "$P2P_NODE_COMPOSE_SOCKET" '/[A-Za-z0-9._/-]{1,99}'
    compose_line="  \"compose_socket\": \"$P2P_NODE_COMPOSE_SOCKET\","
fi

# ---- Offline-lab model broker (ADR-063; docs/features/offline-security-lab.md). The node serves a
# chat-only model broker on a Unix socket in a shared folder; the offline-lab runner (which has NO
# network at all) connects to it so a lab engine can use a local model without any network access.
# SECURITY: opt-in (NIST CM-7), Go node only, fail closed otherwise. The socket path is checked
# against an allow-list pattern before it is written into node.json (CWE-73, no JSON injection), and
# the model tag against its own pattern (the Go config re-checks both and forbids "//"; CWE-20).
lab_infer_socket_line="" lab_infer_model_line="" lab_infer_tools_line="" lab_infer_num_ctx_line=""
if [ -n "${P2P_NODE_LAB_INFER_SOCKET:-}" ]; then
    [ "$lang" = "go" ] || die "P2P_NODE_LAB_INFER_SOCKET is supported by the Go node only (P2P_NODE_LANG=go)"
    check P2P_NODE_LAB_INFER_SOCKET "$P2P_NODE_LAB_INFER_SOCKET" '/[A-Za-z0-9._/-]{1,99}'
    [ -n "${P2P_NODE_LAB_INFER_MODEL:-}" ] || die "P2P_NODE_LAB_INFER_SOCKET needs P2P_NODE_LAB_INFER_MODEL (the local model the broker answers with)"
    check P2P_NODE_LAB_INFER_MODEL "$P2P_NODE_LAB_INFER_MODEL" '[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}'
    lab_infer_socket_line="  \"lab_infer_socket\": \"$P2P_NODE_LAB_INFER_SOCKET\","
    lab_infer_model_line="  \"lab_infer_model\": \"$P2P_NODE_LAB_INFER_MODEL\","
    # SECURITY: optional model context window for the broker (CWE-20). Digits only, re-checked and
    # range-bounded (2048..262144) by the Go config; empty leaves the model/profile default in place.
    if [ -n "${P2P_NODE_LAB_INFER_NUM_CTX:-}" ]; then
        check P2P_NODE_LAB_INFER_NUM_CTX "$P2P_NODE_LAB_INFER_NUM_CTX" '[0-9]{1,6}'
        lab_infer_num_ctx_line="  \"lab_infer_num_ctx\": $P2P_NODE_LAB_INFER_NUM_CTX,"
    fi
    # SECURITY: opt-in (NIST CM-7), fail closed. Native tool-calling widens the chat-only broker so
    # an agent engine can exchange model tool calls; off unless an operator sets it to 1, and the
    # Go config rejects it without a socket (CWE-20). The broker still never executes a tool.
    case "${P2P_NODE_LAB_INFER_TOOLS:-0}" in
        0) : ;;
        1) lab_infer_tools_line="  \"lab_infer_tools\": true," ;;
        *) die "P2P_NODE_LAB_INFER_TOOLS must be 0 or 1" ;;
    esac
elif [ -n "${P2P_NODE_LAB_INFER_TOOLS:-}" ]; then
    die "P2P_NODE_LAB_INFER_TOOLS needs P2P_NODE_LAB_INFER_SOCKET"
fi

# ---- Workspace tools (Go node only, off unless an operator names a Node.js binary).
mcp_line=""
if [ -n "${P2P_NODE_MCP_NODE_PATH:-}" ]; then
    [ "$lang" = go ] || die "P2P_NODE_MCP_NODE_PATH is only supported by the Go node"
    check P2P_NODE_MCP_NODE_PATH "$P2P_NODE_MCP_NODE_PATH" "$path_re"
    # SECURITY: an existing executable at an absolute path, never a PATH lookup (CWE-427).
    [ -f "$P2P_NODE_MCP_NODE_PATH" ] && [ -x "$P2P_NODE_MCP_NODE_PATH" ] || die "P2P_NODE_MCP_NODE_PATH is not an executable file"
    case "${P2P_NODE_MCP_READ_ONLY:-0}" in
        0) mcp_ro=false ;;
        1) mcp_ro=true ;;
        *) die "P2P_NODE_MCP_READ_ONLY must be 0 or 1" ;;
    esac
    mcp_line="  \"mcp_host\": {\"enabled\": true, \"node_path\": \"$P2P_NODE_MCP_NODE_PATH\", \"read_only\": $mcp_ro},"
elif [ -n "${P2P_NODE_MCP_READ_ONLY:-}" ]; then
    die "P2P_NODE_MCP_READ_ONLY needs P2P_NODE_MCP_NODE_PATH"
fi

# ---- Idle-time self-training (ADR-023, docs/features/network-self-training.md section 2.3f). Off unless
# P2P_NODE_SELF_TRAINING=1. With it the node may answer the gateway's short evaluation questions for a model it has
# loaded already, and only while its own readings say it is idle; it never trains, loads or downloads anything.
# SECURITY: opt-in (NIST CM-7). Every value is allow-listed before it reaches node.json (CWE-20, CWE-74), and the node
# checks the block again at start-up. A sub-setting without the switch is a configuration error, so a typo cannot leave
# an operator believing idle work is on or off when it is not (fail closed). Only kind "eval" is ever written: "train"
# needs a trainer that is not built (ADR-023 level B waits for the maintainer's go-ahead).
st_line=""
st_sub="${P2P_NODE_SELF_TRAINING_IDLE_AFTER_S:-}${P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY:-}${P2P_NODE_SELF_TRAINING_WINDOWS:-}"
st_sub="$st_sub${P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY:-}${P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS:-}"
# bool01 NAME VALUE -- sets b to false or true for 0 or 1, exits 2 otherwise (no subshell, so die ends the script).
bool01() {
    case "$2" in
        0) b=false ;;
        1) b=true ;;
        *) die "$1 must be 0 or 1" ;;
    esac
}
case "${P2P_NODE_SELF_TRAINING:-0}" in
    0) [ -z "$st_sub" ] || die "P2P_NODE_SELF_TRAINING_* settings need P2P_NODE_SELF_TRAINING=1" ;;
    1)
        st_json='"enabled": true, "kinds": ["eval"]'
        if [ -n "${P2P_NODE_SELF_TRAINING_IDLE_AFTER_S:-}" ]; then
            v=$P2P_NODE_SELF_TRAINING_IDLE_AFTER_S
            # Digits only, no leading zero, before any arithmetic (CWE-20); then the node's closed range.
            check P2P_NODE_SELF_TRAINING_IDLE_AFTER_S "$v" '[1-9][0-9]{1,4}'
            { [ "$v" -ge 60 ] && [ "$v" -le 86400 ]; } || die "P2P_NODE_SELF_TRAINING_IDLE_AFTER_S is invalid (60-86400)"
            st_json="$st_json, \"idle_after_s\": $v"
        fi
        if [ -n "${P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY:-}" ]; then
            v=$P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY
            check P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY "$v" '[1-9][0-9]{0,3}'
            [ "$v" -le 1440 ] || die "P2P_NODE_SELF_TRAINING_MAX_MINUTES_PER_DAY is invalid (1-1440)"
            st_json="$st_json, \"max_minutes_per_day\": $v"
        fi
        if [ -n "${P2P_NODE_SELF_TRAINING_WINDOWS:-}" ]; then
            # Each window is exactly HH:MM-HH:MM (00-23, 00-59), at most 8, start and end different: the same
            # rules as the node (NODE-SPEC 10), so a bad value stops here with the variable's name.
            hm='([01][0-9]|2[0-3]):[0-5][0-9]'
            check P2P_NODE_SELF_TRAINING_WINDOWS "$P2P_NODE_SELF_TRAINING_WINDOWS" "$hm-$hm(,$hm-$hm){0,7}"
            win_json=""
            old_ifs=$IFS
            set -f
            IFS=,
            # shellcheck disable=SC2086 # split on commas on purpose; globbing is off (set -f)
            set -- $P2P_NODE_SELF_TRAINING_WINDOWS
            IFS=$old_ifs
            set +f
            for w in "$@"; do
                [ "${w%-*}" != "${w#*-}" ] || die "P2P_NODE_SELF_TRAINING_WINDOWS has a window with the same start and end"
                # Safe to quote naively: the pattern above allows digits, ':' and '-' only.
                if [ -n "$win_json" ]; then win_json="$win_json, \"$w\""; else win_json="\"$w\""; fi
            done
            st_json="$st_json, \"windows\": [$win_json]"
        fi
        if [ -n "${P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY:-}" ]; then
            bool01 P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY "$P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY"
            st_json="$st_json, \"never_on_battery\": $b"
        fi
        if [ -n "${P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS:-}" ]; then
            # In Compose the GPU belongs to the Ollama container, so the node reads no GPU figure; with a model
            # loaded it then never counts as idle unless the operator says nothing else uses that GPU.
            bool01 P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS "$P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS"
            st_json="$st_json, \"allow_gpu_with_loaded_models\": $b"
        fi
        st_line="  \"self_training\": {$st_json},"
        ;;
    *) die "P2P_NODE_SELF_TRAINING must be 0 or 1" ;;
esac

# ADR-032: serve_master, strict 0/1 (CWE-20); default 0 (opt in since ADR-037, NIST CM-7).
case "${P2P_NODE_SERVE_MASTER:-0}" in
    1) serve_master=true ;;
    0) serve_master=false ;;
    *) die "P2P_NODE_SERVE_MASTER must be 0 or 1" ;;
esac

# ADR-037 P4: serve_public_network, strict 0/1 (CWE-20); default 0 (opt in, NIST CM-7). Go node only: the other
# nodes are deprecated (ADR-034) and a 1 they would not honour is refused instead of ignored (fail closed).
case "${P2P_NODE_SERVE_PUBLIC_NETWORK:-0}" in
    1) [ "$lang" = go ] || die "P2P_NODE_SERVE_PUBLIC_NETWORK is only supported by the Go node"; serve_public=true ;;
    0) serve_public=false ;;
    *) die "P2P_NODE_SERVE_PUBLIC_NETWORK must be 0 or 1" ;;
esac

# ADR-048 A7: concurrency_from_ollama, strict 0/1 (CWE-20); default 0. Go node only (the other nodes do not know the
# key, so a 1 is refused instead of ignored, fail closed). The node itself validates OLLAMA_NUM_PARALLEL (1..64).
case "${P2P_NODE_CONCURRENCY_FROM_OLLAMA:-0}" in
    1) [ "$lang" = go ] || die "P2P_NODE_CONCURRENCY_FROM_OLLAMA is only supported by the Go node"; conc_ollama=true ;;
    0) conc_ollama=false ;;
    *) die "P2P_NODE_CONCURRENCY_FROM_OLLAMA must be 0 or 1" ;;
esac

cfg=/tmp/node.json
# SECURITY: owner-only config file (it holds no secret, but nothing else needs to read it).
umask 077
{
    printf '{\n'
    printf '  "node_name": "%s",\n' "$node_name"
    printf '  "gateway_url": "%s",\n' "$gateway_url"
    printf '  "gateway_id": "%s",\n' "$gateway_id"
    printf '  "gateway_public_key_hex": "%s",\n' "$pub"
    printf '  "identity_key_file": "/data/node-%s.key",\n' "$lang"
    # Absent for an open join (ADR-037 P4): the node then sends no token.
    if [ -n "$token_file" ]; then printf '  "enroll_token_file": "%s",\n' "$token_file"; fi
    printf '  "ollama_url": "%s",\n' "$ollama_url"
    # ADR-038 E1, Go node only: values from the allow-lists above.
    if [ -n "$model_engine" ]; then printf '  "model_engine": "%s",\n' "$model_engine"; fi
    if [ -n "$nexus_url" ]; then printf '  "nexus_url": "%s",\n' "$nexus_url"; fi
    if [ -n "$nexus_token_file" ]; then printf '  "nexus_token_file": "%s",\n' "$nexus_token_file"; fi
    # ADR-039 M1c, Go node only: values from the allow-lists above.
    if [ -n "$upstreams_file" ]; then printf '  "upstreams_file": "%s",\n' "$upstreams_file"; fi
    if [ -n "$upstream_mode" ]; then printf '  "upstream_mode": "%s",\n' "$upstream_mode"; fi
    if [ -n "$help_dev" ]; then printf '  "help_dev_orchestrators": "%s",\n' "$help_dev"; fi
    if [ -n "$nexus_max_tokens" ]; then printf '  "nexus_max_tokens": %s,\n' "$nexus_max_tokens"; fi
    printf '  "allowed_models": [%s],\n' "$models_json"
    # SECURITY: never download models; only re-load an allowed model that is installed.
    printf '  "allow_pull": false,\n'
    printf '  "auto_load": true,\n'
    printf '  "heartbeat_interval_s": %s,\n' "$heartbeat"
    if [ -n "$cpu_line" ]; then printf '%s\n' "$cpu_line"; fi
    if [ -n "$ram_line" ]; then printf '%s\n' "$ram_line"; fi
    if [ -n "$tls_line" ]; then printf '%s\n' "$tls_line"; fi
    if [ -n "$proxy_line" ]; then printf '%s\n' "$proxy_line"; fi
    if [ -n "$hw_line" ]; then printf '%s\n' "$hw_line"; fi
    if [ -n "$platform_line" ]; then printf '%s\n' "$platform_line"; fi
    if [ -n "$sandbox_line" ]; then printf '%s\n' "$sandbox_line"; fi
    if [ -n "$web_line" ]; then printf '%s\n' "$web_line"; fi
    if [ -n "$compose_line" ]; then printf '%s\n' "$compose_line"; fi
    if [ -n "$lab_infer_socket_line" ]; then printf '%s\n' "$lab_infer_socket_line"; fi
    if [ -n "$lab_infer_model_line" ]; then printf '%s\n' "$lab_infer_model_line"; fi
    if [ -n "$lab_infer_tools_line" ]; then printf '%s\n' "$lab_infer_tools_line"; fi
    if [ -n "$lab_infer_num_ctx_line" ]; then printf '%s\n' "$lab_infer_num_ctx_line"; fi
    if [ -n "$mcp_line" ]; then printf '%s\n' "$mcp_line"; fi
    if [ -n "$st_line" ]; then printf '%s\n' "$st_line"; fi
    printf '  "serve_master": %s,\n' "$serve_master"
    # Fixed word from the allow-list above; written for the Go node only (other nodes do not know the key).
    if [ "$lang" = go ]; then printf '  "role": "%s",\n' "$role"; fi
    if [ "$lang" = go ]; then printf '  "serve_public_network": %s,\n' "$serve_public"; fi
    if [ "$lang" = go ] && [ "$conc_ollama" = true ]; then printf '  "concurrency_from_ollama": true,\n'; fi
    # SECURITY: the status server stays on loopback inside the container (CWE-668).
    # Last key, so it carries no trailing comma whichever optional lines were written.
    printf '  "status_listen": "127.0.0.1:8081"\n'
    printf '}\n'
} > "$cfg"

printf 'node-native-entrypoint: starting %s node %s\n' "$lang" "$node_name" >&2
# shellcheck disable=SC2086 # node_cmd is a fixed, trusted word list chosen above
exec $node_cmd --config "$cfg"
