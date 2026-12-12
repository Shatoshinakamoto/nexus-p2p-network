#!/usr/bin/env bash
# scripts/load-soak.sh -- start the two-node test stack, run scripts/load_test.py against it while
# sampling every container's CPU and memory, then stop the stack.
#
# Purpose: the load and soak step of NEXT_TODO gate G9 and docs/production-readiness.md ("no load
# or soak test"). One command gives the latency/error report of load_test.py and a CSV of resource
# use over time, so a soak run shows a leak (memory that only grows) or drift (p95 that only grows).
# Full reference: docs/commands/load-test.md.
#
# Synopsis: scripts/load-soak.sh [--mode capacity|shedding] [--lang LANG] [--duration S]
#                                [--concurrency N] [--rate R] [--keys N] [--window S]
#                                [--sample S] [--out DIR] [--keep] [--chaos WHAT] [--dry-run]
#                                [--allow-daemon-restart] [--allow-disk-fill] [--allow-memory-stress]
#                                [--chaos-disk-mb N] [--chaos-mem-limit-mb N] [--chaos-stress-mb N]
#                                [-- LOAD_TEST_ARGS...]
#   --mode capacity   raise the gateway's per-key and per-IP limits (test only) so the run measures
#                     gateway -> node -> backend; shedding keeps the gateway defaults (default capacity)
#   --lang LANG       node implementation: python (default), go, rust, typescript, cpp
#   --duration S      seconds of load (default 300; a soak is 3600 to 86400)
#   --concurrency N   client threads (default 4)       --rate R   total requests a second (default 0 = closed loop)
#   --keys N          throwaway API keys (default 2)   --window S report window in seconds (default 60)
#   --sample S        seconds between resource samples (default 30)
#   --out DIR         where report.json, stats.csv and the logs go (default: a new mktemp -d folder)
#   --keep            leave the stack running afterwards
#   --chaos WHAT      fault injection during the load (added 2026-11-14): "node" kills node-b (SIGKILL, a
#                     crash) at a third of --duration and starts it again at two thirds; "backend" does the
#                     same to node-b's mock Ollama; "gateway" restarts the gateway at half time;
#                     "partition" (added 2026-11-15) disconnects node-b from the stack's network at a third
#                     and connects it again at two thirds (a pulled cable: its open connections get no
#                     answer and no reset); "delay" (added 2026-11-15) gives node-b's link 200 ms +-50 ms of
#                     delay and 5 % packet loss for the middle third (tc netem from a TEST ONLY sidecar
#                     with NET_ADMIN in node-b's network namespace; deploy/Dockerfile.netem, built for the
#                     run and removed after it); "daemon", "disk" and "memory" (added 2026-12-12, PRC-E-17) are
#                     the destructive modes below and each needs its own --allow-* flag. Each step is written with its time to chaos.log. The per-window
#                     report shows the dip and the recovery; pass the error budget with --max-error-rate
#                     after --.
#   --dry-run         print the plan (what would run and when, with every command) and exit 0; starts nothing,
#                     calls no container command, writes no file (2026-12-12)
#   --allow-daemon-restart   opt in to --chaos daemon: restart the container daemon (`sudo -n systemctl restart
#                     docker`) at a third of --duration. Refused on Podman and on a remote daemon, and when any
#                     container outside project p2p-load is running (a restart would stop their service)
#   --allow-disk-fill        opt in to --chaos disk: node-b's /data is a size-bounded tmpfs (--chaos-disk-mb MiB,
#                     8..1024, default 64; deploy/compose.chaos-disk.yml) and is filled until ENOSPC at a third
#                     of --duration, then emptied at two thirds. Never the host root filesystem.
#   --allow-memory-stress    opt in to --chaos memory: node-b's memory limit is lowered to --chaos-mem-limit-mb MiB
#                     (32..2048, default 96) with `docker update`, a process INSIDE node-b holds --chaos-stress-mb
#                     MiB (16..2048, default 128) for the middle third, then the old limit is restored
#   Destructive modes (daemon, disk, memory) refuse to run unless every container of project p2p-load carries
#   the compose.load.yml config file label, i.e. is this script's throwaway stack (exit 2 otherwise).
#   --real-model M    (added 2026-11-17) both nodes serve model M from the HOST's Ollama through ollama-guard;
#                     the run then also needs at least 0.01 answered requests a second (--min-ok-rps 0.01, 2026-11-21)
#                     (deploy/compose.host-ollama.yml + deploy/compose.load-real.yml) instead of the mocks. M must
#                     already be pulled on the host; nothing is downloaded. --chaos backend needs the mocks.
#   -- ARGS           passed on to load_test.py (for example --allow-status 429,503 --min-ok-rps 1.8)
# Needs: Docker with Compose v2, Python 3.9+, bash (Git Bash on Windows works). Runs as a user that
# may use Docker; no root.
# Exit: load_test.py's exit code (0 pass, 1 a threshold failed, 2 usage); 2 for a bad option here;
# 3 when the stack does not start.
#
# Security:
#   - Test material only: fresh random secrets in a 0700 temp folder, removed at exit; nothing is
#     written into the repository (CWE-798, CWE-552). Secrets reach load_test.py through its
#     environment only, never its command line (CWE-214), and are never printed.
#   - The gateway API is published on loopback only (compose.load.yml); the nodes and mocks are on
#     the private Compose network (CIS Docker 5.13).
#   - SECURITY-WARNING: --mode capacity removes the gateway's flood limits for this throwaway stack;
#     it is a test setting, never a production one (NIST SC-5).
#   - The project name is fixed (p2p-load), and `down -v` removes only that project's volumes.
set -euo pipefail
# Container engine: Docker or Podman from P2P_CONTAINER_ENGINE; on Podman `docker` runs podman (W5,
# docs/features/container-engines.md). SECURITY: allow-listed, fixed command names only (CWE-78).
. "$(dirname "${BASH_SOURCE[0]}")/container-engine.sh"
export LC_ALL=C
umask 077

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mode=capacity lang=python duration=300 concurrency=4 rate=0 keys=2 window=60 sample=30 out="" keep=0 chaos="" real_model=""
dry_run=0 allow_daemon=0 allow_disk=0 allow_mem=0 chaos_disk_mb=64 chaos_mem_limit_mb=96 chaos_stress_mb=128
extra=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --mode) mode="${2:?}"; shift 2 ;;
        --lang) lang="${2:?}"; shift 2 ;;
        --duration) duration="${2:?}"; shift 2 ;;
        --concurrency) concurrency="${2:?}"; shift 2 ;;
        --rate) rate="${2:?}"; shift 2 ;;
        --keys) keys="${2:?}"; shift 2 ;;
        --window) window="${2:?}"; shift 2 ;;
        --sample) sample="${2:?}"; shift 2 ;;
        --out) out="${2:?}"; shift 2 ;;
        --keep) keep=1; shift ;;
        --chaos) chaos="${2:?}"; shift 2 ;;
        --real-model) real_model="${2:?}"; shift 2 ;;
        --dry-run) dry_run=1; shift ;;
        --allow-daemon-restart) allow_daemon=1; shift ;;
        --allow-disk-fill) allow_disk=1; shift ;;
        --allow-memory-stress) allow_mem=1; shift ;;
        --chaos-disk-mb) chaos_disk_mb="${2:?}"; shift 2 ;;
        --chaos-mem-limit-mb) chaos_mem_limit_mb="${2:?}"; shift 2 ;;
        --chaos-stress-mb) chaos_stress_mb="${2:?}"; shift 2 ;;
        --) shift; extra=("$@"); break ;;
        -h | --help) sed -n '2,70p' "$0"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done
# SECURITY: allow-list every value before it reaches a command line (CWE-20, CWE-78).
case "$mode" in capacity | shedding) ;; *) echo "--mode: capacity or shedding" >&2; exit 2 ;; esac
case "$lang" in python | go | rust | typescript | cpp) ;; *) echo "--lang: python, go, rust, typescript or cpp" >&2; exit 2 ;; esac
case "$chaos" in "" | node | backend | gateway | partition | delay | daemon | disk | memory) ;; *) echo "--chaos: node, backend, gateway, partition, delay, daemon, disk or memory" >&2; exit 2 ;; esac
# SECURITY: the destructive modes run only when the caller names them twice (--chaos X and --allow-*), and the
# size knobs are whole numbers inside fixed bounds so a typo cannot fill a disk or exhaust the host (CWE-400, CWE-20).
for v in "$chaos_disk_mb" "$chaos_mem_limit_mb" "$chaos_stress_mb"; do
    [[ "$v" =~ ^[0-9]{1,5}$ ]] || { echo "--chaos-*-mb must be whole numbers" >&2; exit 2; }
done
[ "$chaos_disk_mb" -ge 8 ] && [ "$chaos_disk_mb" -le 1024 ] || { echo "--chaos-disk-mb: 8 to 1024" >&2; exit 2; }
[ "$chaos_mem_limit_mb" -ge 32 ] && [ "$chaos_mem_limit_mb" -le 2048 ] || { echo "--chaos-mem-limit-mb: 32 to 2048" >&2; exit 2; }
[ "$chaos_stress_mb" -ge 16 ] && [ "$chaos_stress_mb" -le 2048 ] || { echo "--chaos-stress-mb: 16 to 2048" >&2; exit 2; }
[ "$chaos" != daemon ] || [ "$allow_daemon" -eq 1 ] || { echo "--chaos daemon needs --allow-daemon-restart" >&2; exit 2; }
[ "$chaos" != disk ] || [ "$allow_disk" -eq 1 ] || { echo "--chaos disk needs --allow-disk-fill" >&2; exit 2; }
[ "$chaos" != memory ] || [ "$allow_mem" -eq 1 ] || { echo "--chaos memory needs --allow-memory-stress" >&2; exit 2; }
# SECURITY: an --allow-* flag without its mode is a mistake, not an opt-in; refuse rather than ignore it.
{ [ "$allow_daemon" -eq 0 ] || [ "$chaos" = daemon ]; } && { [ "$allow_disk" -eq 0 ] || [ "$chaos" = disk ]; } &&
    { [ "$allow_mem" -eq 0 ] || [ "$chaos" = memory ]; } || { echo "an --allow-* flag needs its matching --chaos mode" >&2; exit 2; }
for v in "$duration" "$concurrency" "$keys" "$window" "$sample"; do
    [[ "$v" =~ ^[0-9]{1,6}$ ]] || { echo "durations and counts must be whole numbers" >&2; exit 2; }
done
[[ "$rate" =~ ^[0-9]{1,5}(\.[0-9]{1,3})?$ ]] || { echo "--rate must be a number" >&2; exit 2; }
# SECURITY: Ollama-style model names only (the same allow-list as load_test.py --model, CWE-20, CWE-78).
if [ -n "$real_model" ]; then
    [[ "$real_model" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,95}(:[A-Za-z0-9._-]{1,64})?$ ]] || { echo "--real-model: an Ollama model name" >&2; exit 2; }
    [ "$chaos" != backend ] || { echo "--chaos backend needs the mock backends (no --real-model)" >&2; exit 2; }
fi
# SECURITY: restarting the daemon stops every container on it; Podman has no daemon to restart (CWE-400).
[ "$chaos" != daemon ] || [ "${P2P_CTR:-docker}" = docker ] || { echo "--chaos daemon needs Docker (not Podman)" >&2; exit 2; }
# SECURITY: a remote daemon (tcp://, ssh://) is somebody else's host; destructive modes use the local one only.
if [[ "$chaos" =~ ^(daemon|disk|memory)$ ]]; then
    case "${DOCKER_HOST:-}" in "" | unix://* | npipe://*) ;; *) echo "destructive --chaos modes need a local daemon (DOCKER_HOST is remote)" >&2; exit 2 ;; esac
fi
model="${real_model:-mock-model:1b}"
if [ "$dry_run" -eq 1 ]; then
    # Prints the plan only: no container command, no temp file, nothing started (CWE-250: nothing privileged runs).
    third=$((duration / 3)) half=$((duration / 2))
    echo "PLAN (dry run): project p2p-load, lang $lang, mode $mode, model $model, duration ${duration}s, chaos ${chaos:-none}"
    echo "  0s      docker compose up --build --wait (project p2p-load, throwaway secrets), then load_test.py for ${duration}s"
    case "$chaos" in
        "") echo "  no chaos step" ;;
        node) echo "  ${third}s  compose kill -s SIGKILL node-b;  $((third * 2))s  compose start node-b" ;;
        backend) echo "  ${third}s  compose kill -s SIGKILL mock-ollama-b;  $((third * 2))s  compose start mock-ollama-b" ;;
        gateway) echo "  ${half}s  compose restart gateway" ;;
        partition) echo "  ${third}s  docker network disconnect <p2p net> node-b;  $((third * 2))s  docker network connect" ;;
        delay) echo "  ${third}s  tc netem delay 200ms 50ms loss 5% on node-b (sidecar, NET_ADMIN only);  $((third * 2))s  remove it" ;;
        daemon)
            echo "  precheck: every p2p-load container carries the compose.load.yml label; no other container is running; local daemon"
            echo "  ${third}s  sudo -n systemctl restart docker;  then wait up to 120s for the daemon and run compose start"
            ;;
        disk)
            echo "  precheck: every p2p-load container carries the compose.load.yml label; local daemon"
            echo "  0s      overlay deploy/compose.chaos-disk.yml: node-b /data = tmpfs of ${chaos_disk_mb} MiB (host disk untouched)"
            echo "  ${third}s  docker exec node-b: write /data/.chaos-fill until ENOSPC (at most $((chaos_disk_mb + 16)) MiB);  $((third * 2))s  remove it"
            ;;
        memory)
            echo "  precheck: every p2p-load container carries the compose.load.yml label; local daemon"
            echo "  ${third}s  docker update --memory ${chaos_mem_limit_mb}m --memory-swap ${chaos_mem_limit_mb}m node-b; docker exec node-b holds ${chaos_stress_mb} MiB for ${third}s"
            echo "  $((third * 2))s  restore node-b's previous memory limit"
            ;;
    esac
    echo "  end     stack logs and compose down -v (project p2p-load only); dry run: nothing above was executed"
    exit 0
fi
command -v docker >/dev/null || { echo "missing tool: docker" >&2; exit 3; }
py="$(command -v python3 || command -v python || true)"
[ -n "$py" ] || { echo "missing tool: python3" >&2; exit 3; }

work="$(mktemp -d)"
[ -n "$out" ] || out="$(mktemp -d)"
mkdir -p "$out"
env_file="$work/load.env"
compose=(docker compose -p p2p-load -f "$repo/deploy/compose.yml" -f "$repo/deploy/compose.multi.yml"
    -f "$repo/deploy/compose.load.yml" --env-file "$env_file")
if [ -n "$real_model" ]; then
    # The host-Ollama overlays go before the env file option; order matters for !override.
    compose=(docker compose -p p2p-load -f "$repo/deploy/compose.yml" -f "$repo/deploy/compose.multi.yml"
        -f "$repo/deploy/compose.host-ollama.yml" -f "$repo/deploy/compose.load.yml"
        -f "$repo/deploy/compose.load-real.yml" --env-file "$env_file")
fi
# --chaos disk: node-b's /data becomes a size-bounded tmpfs, so "disk full" is bounded and never the host root.
if [ "$chaos" = disk ]; then
    compose+=(-f "$repo/deploy/compose.chaos-disk.yml")
fi
sampler="" chaos_pid=""
# TEST ONLY image with `tc` for --chaos delay (deploy/Dockerfile.netem); removed at cleanup.
netem_img="p2p-load/netem:local"

# SECURITY: stays 0 until the destructive-mode safety checks passed; cleanup() then runs no compose command, so a
# refused run can never `down -v` a project that is not this script's throwaway stack (CWE-20).
stack_ok=0
cleanup() {
    if [ "$stack_ok" -eq 0 ]; then rm -rf "$work"; return; fi
    [ -n "$sampler" ] && kill "$sampler" 2>/dev/null || true
    [ -n "$chaos_pid" ] && kill "$chaos_pid" 2>/dev/null || true
    "${compose[@]}" logs --no-color >"$out/stack.log" 2>&1 || true
    [ "$chaos" = delay ] && docker rmi "$netem_img" >/dev/null 2>&1 || true
    if [ "$keep" -eq 0 ]; then
        "${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    else
        echo "kept: project p2p-load (env file $env_file)"
        return
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# Fresh secrets from the OS CSPRNG (CWE-338); the file is 0600 through umask 077.
"$py" -I -c '
import secrets, sys
v = lambda: secrets.token_urlsafe(32)
lines = ["GATEWAY_ADMIN_KEY=" + v(), "GATEWAY_ENROLL_TOKEN=" + v(), "GATEWAY_SIGNING_KEY=" + v(),
         "GATEWAY_METRICS_TOKEN=" + v(), "NODE_LANG=" + sys.argv[2]]
lines += ["LOAD_CHAOS_DISK_MB=" + sys.argv[5]]
if sys.argv[4]:
    # The real model both nodes serve (already checked against the name allow-list above).
    lines += ["P2P_MODEL=" + sys.argv[4]]
if sys.argv[1] == "capacity":
    # SECURITY-WARNING: TEST ONLY flood limits for the throwaway stack (NIST SC-5).
    lines += ["LOAD_KEY_RATE_RPS=10000", "LOAD_KEY_RATE_BURST=20000", "LOAD_IP_RATE_RPS=10000",
              "LOAD_IP_RATE_BURST=20000", "LOAD_MAX_CONCURRENT_PER_KEY=512", "LOAD_MAX_CONCURRENT_GLOBAL=1024"]
open(sys.argv[3], "w").write("\n".join(lines) + "\n")
' "$mode" "$lang" "$env_file" "$real_model" "$chaos_disk_mb"

# SECURITY: destructive chaos modes run only against this script's own throwaway stack. Every container already in
# project p2p-load must carry the config-file label of deploy/compose.load.yml (CWE-20; limits the blast radius).
assert_test_project() {
    local id files
    for id in $(docker ps -aq --filter label=com.docker.compose.project=p2p-load 2>/dev/null || true); do
        files="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$id" 2>/dev/null || true)"
        case "$files" in *compose.load.yml*) ;; *) echo "refusing destructive chaos: container $id of project p2p-load is not the load-test stack" >&2; return 1 ;; esac
    done
}
if [[ "$chaos" =~ ^(daemon|disk|memory)$ ]]; then
    assert_test_project || exit 2
    if [ "$chaos" = daemon ]; then
        # A daemon restart stops everything on the host's daemon: refuse when anything else is running.
        others="$(docker ps -q --filter label=com.docker.compose.project!=p2p-load 2>/dev/null | wc -l)"
        [ "${others// /}" = 0 ] || { echo "refusing --chaos daemon: ${others// /} container(s) outside project p2p-load are running" >&2; exit 2; }
        command -v systemctl >/dev/null || { echo "--chaos daemon needs systemctl (Linux with systemd)" >&2; exit 3; }
    fi
fi
stack_ok=1
"${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
if [ "$chaos" = delay ]; then
    # Built from stdin: no build context, so nothing from the repository goes into the image.
    if ! docker build -t "$netem_img" - <"$repo/deploy/Dockerfile.netem" >"$out/netem-build.log" 2>&1; then
        echo "the netem image did not build; see $out/netem-build.log" >&2
        exit 3
    fi
fi
if ! "${compose[@]}" up --build --wait >"$out/up.log" 2>&1; then
    echo "the stack did not start; see $out/up.log" >&2
    exit 3
fi
# Give both nodes time to attach and report their models.
sleep 10

# Resource sampler: one CSV line per container per sample (time, name, CPU %, memory, PIDs).
echo "utc,container,cpu_pct,mem_usage,mem_pct,pids" >"$out/stats.csv"
(
    while :; do
        ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        docker stats --no-stream --format '{{.Name}},{{.CPUPerc}},{{.MemUsage}},{{.MemPerc}},{{.PIDs}}' \
            $("${compose[@]}" ps -q) 2>/dev/null | sed "s|^|$ts,|" >>"$out/stats.csv" || true
        sleep "$sample"
    done
    # Background jobs write only to their files: one holding this script's stdout would keep a caller's output
    # pipe open after the run (on Windows the HistoryTest recorder then cannot remove its capture, 2026-11-14).
) </dev/null >/dev/null 2>&1 &
sampler=$!

# Fault injection (--chaos). Only services of this throwaway project are touched; the steps are fixed
# Compose commands with allow-listed service names, nothing from outside reaches them (CWE-78).
if [ -n "$chaos" ]; then
    (
        note() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" >>"$out/chaos.log"; }
        case "$chaos" in
            node | backend)
                svc=node-b
                [ "$chaos" = backend ] && svc=mock-ollama-b
                sleep $((duration / 3))
                note "kill $svc (SIGKILL)"
                "${compose[@]}" kill -s SIGKILL "$svc" >/dev/null 2>&1 && note "killed $svc" || note "kill $svc failed"
                sleep $((duration / 3))
                note "start $svc"
                "${compose[@]}" start "$svc" >/dev/null 2>&1 && note "started $svc" || note "start $svc failed"
                ;;
            gateway)
                sleep $((duration / 2))
                note "restart gateway"
                "${compose[@]}" restart gateway >/dev/null 2>&1 && note "gateway restarted" || note "gateway restart failed"
                ;;
            delay)
                # SECURITY-WARNING: TEST ONLY. A short-lived sidecar in node-b's network namespace with every
                # capability dropped except NET_ADMIN sets, and later removes, a netem qdisc on node-b's interface.
                # It touches nothing but node-b of this throwaway project; the container id comes from Compose and
                # the tc arguments are fixed here (CWE-78).
                cid="$("${compose[@]}" ps -q node-b)"
                tcrun() { docker run --rm --network "container:$cid" --cap-drop ALL --cap-add NET_ADMIN "$netem_img" "$@"; }
                sleep $((duration / 3))
                note "netem on node-b: delay 200ms 50ms loss 5%"
                tcrun qdisc add dev eth0 root netem delay 200ms 50ms loss 5% >/dev/null 2>&1 && note "netem on" || note "netem on failed"
                sleep $((duration / 3))
                note "netem off on node-b"
                tcrun qdisc del dev eth0 root >/dev/null 2>&1 && note "netem off" || note "netem off failed"
                ;;
            daemon)
                # SECURITY-WARNING: TEST ONLY and opt-in (--allow-daemon-restart). Restarts the local daemon with a fixed
                # command; assert_test_project and the "no other container" check ran before the stack started.
                sleep $((duration / 3))
                note "restart docker daemon"
                sudo -n systemctl restart docker >/dev/null 2>&1 && note "daemon restarted" || note "daemon restart failed"
                for _ in $(seq 1 60); do docker info >/dev/null 2>&1 && break; sleep 2; done
                docker info >/dev/null 2>&1 && note "daemon answers" || note "daemon did not come back in 120 s"
                # Containers have restart: "no": start whatever the restart stopped (the project's own services only).
                "${compose[@]}" start >/dev/null 2>&1 && note "compose start done" || note "compose start failed"
                ;;
            disk)
                # SECURITY-WARNING: TEST ONLY. Fills only node-b's /data, a tmpfs of --chaos-disk-mb MiB (overlay
                # compose.chaos-disk.yml). `dd` is bounded by count, so even a missing tmpfs limit writes at most
                # chaos_disk_mb+16 MiB. The container id comes from Compose (CWE-78).
                cid="$("${compose[@]}" ps -q node-b)"
                sleep $((duration / 3))
                note "fill node-b /data (tmpfs ${chaos_disk_mb} MiB)"
                docker exec "$cid" dd if=/dev/zero of=/data/.chaos-fill bs=1048576 count=$((chaos_disk_mb + 16)) >/dev/null 2>&1 || true
                note "node-b /data filled (ENOSPC expected)"
                sleep $((duration / 3))
                docker exec "$cid" rm -f /data/.chaos-fill >/dev/null 2>&1 && note "node-b /data emptied" || note "node-b /data empty failed"
                ;;
            memory)
                # SECURITY-WARNING: TEST ONLY. Lowers node-b's limit with `docker update` (reversible, node-b only) and
                # holds a bounded amount of memory in a shell variable INSIDE node-b, so the container's cgroup limit,
                # not the host, is what runs out. The old limit is restored at the end (CWE-400).
                cid="$("${compose[@]}" ps -q node-b)"
                old="$(docker inspect -f '{{.HostConfig.Memory}}' "$cid" 2>/dev/null || echo 0)"
                [[ "$old" =~ ^[0-9]+$ ]] || old=0
                sleep $((duration / 3))
                note "node-b memory limit ${chaos_mem_limit_mb} MiB (was $old bytes)"
                docker update --memory "${chaos_mem_limit_mb}m" --memory-swap "${chaos_mem_limit_mb}m" "$cid" >/dev/null 2>&1 && note "limit set" || note "limit set failed"
                note "stress ${chaos_stress_mb} MiB inside node-b"
                docker exec "$cid" sh -c 'x=$(head -c "$1" /dev/zero | tr "\\0" a); sleep "$2"' sh \
                    $((chaos_stress_mb * 1048576)) $((duration / 3)) >/dev/null 2>&1 && note "stress ended" || note "stress ended (killed or failed)"
                if [ "$old" -gt 0 ]; then
                    docker update --memory "$old" --memory-swap "$old" "$cid" >/dev/null 2>&1 && note "limit restored" || note "limit restore failed"
                else
                    docker update --memory 0 --memory-swap 0 "$cid" >/dev/null 2>&1 && note "limit removed (was unlimited)" || note "limit restore failed"
                fi
                ;;
            partition)
                # node-b loses its network for the middle third: disconnected from this project's own network
                # (the one its container is on whose name ends in _p2p), then connected again. The container id
                # and the network name come from Docker itself, never from outside input (CWE-78).
                cid="$("${compose[@]}" ps -q node-b)"
                net="$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" |
                    tr ' ' '\n' | grep '_p2p$' | head -1)"
                sleep $((duration / 3))
                note "disconnect node-b from $net"
                docker network disconnect "$net" "$cid" >/dev/null 2>&1 && note "disconnected node-b" || note "disconnect node-b failed"
                sleep $((duration / 3))
                note "connect node-b to $net"
                docker network connect "$net" "$cid" >/dev/null 2>&1 && note "connected node-b" || note "connect node-b failed"
                ;;
        esac
    ) </dev/null >/dev/null 2>&1 &
    chaos_pid=$!
fi

# With a real model a run in which no request was answered must not pass: on 2026-11-21 the nodes never advertised
# the model (a node bug), every request got the allowed 503 "no capacity", and the run said VERDICT pass. The floor
# goes before the -- ARGS, so a --min-ok-rps given there still wins (argparse keeps the last value).
floor=()
[ -z "$real_model" ] || floor=(--min-ok-rps 0.01)
set +e
(
    set -a
    # shellcheck disable=SC1090 # the env file is written above by this script
    . "$env_file"
    set +a
    exec "$py" -I "$repo/scripts/load_test.py" --gateway "http://127.0.0.1:${LOAD_API_PORT:-18080}" \
        --model "$model" --duration "$duration" --concurrency "$concurrency" --rate "$rate" \
        --keys "$keys" --window "$window" --out "$out/report.json" "${floor[@]}" "${extra[@]}"
) | tee "$out/load.log"
rc="${PIPESTATUS[0]}"
set -e
# Gateway counters at the end of the run (quarantines, busy refusals, in-flight).
(
    set -a
    . "$env_file"
    set +a
    curl -s --max-time 5 -H "Authorization: Bearer $GATEWAY_METRICS_TOKEN" \
        "http://127.0.0.1:${LOAD_API_PORT:-18080}/metrics" | grep -E '^p2p_gateway_(scheduler|inflight|requests_total)' || true
) >"$out/metrics-end.txt"
[ -n "$chaos_pid" ] && wait "$chaos_pid" 2>/dev/null || true
chaos_pid=""
echo "results in $out (report.json, stats.csv, load.log, metrics-end.txt, stack.log${chaos:+, chaos.log})"
exit "$rc"
