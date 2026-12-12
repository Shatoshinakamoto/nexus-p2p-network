#!/usr/bin/env python3
"""compose-hardening-check.py: check every Compose service for container hardening and limits.

Purpose
    The project's Compose files promise the same hardening on every service: no Linux
    capabilities, no privilege escalation, the Docker default seccomp profile, a read-only root
    filesystem, memory and process limits, and host ports bound to loopback only. This script
    checks that promise so a new or edited service cannot silently drop it.

    Two modes:
      * static (default): reads `docker compose config --format json` for the given files and
        profiles, and checks each service definition. Needs the docker CLI with the Compose
        plugin, but no running daemon, so it runs anywhere (also in a cloud sandbox).
      * --running PROJECT: inspects the running containers of a Compose project and, inside each,
        reads /proc/1/status to confirm the kernel really applies seccomp (mode 2, filter) and
        no_new_privs. Needs a Docker daemon.
    Docs: docs/commands/compose-hardening-check.md.

Inputs and trust boundaries
    * Command-line arguments (operator, trusted) and the Compose files they name (repository
      content, reviewed).
    * Output of `docker compose config` / `docker inspect` / `docker exec cat /proc/1/status`:
      parsed as JSON or as `Key:\tvalue` lines; nothing from it is executed (CWE-20).
    * Environment variables are passed through to `docker compose` for interpolation only. The
      script never prints the environment or the interpolated config, which can hold secrets
      such as GATEWAY_ADMIN_KEY (CWE-532).

Outputs
    One PASS/FAIL line per service and check on stdout, then a summary. Exit code 0 when all
    checks pass, 1 when any fails, 2 on a usage or tooling error.

Security controls checked (with references)
    * cap_drop contains ALL, and cap_add only holds capabilities on CAP_ALLOWLIST
      (CIS Docker 5.3; NIST AC-6 least privilege).
    * security_opt contains no-new-privileges:true (CIS Docker 5.25; CWE-269).
    * no seccomp=unconfined, apparmor=unconfined, label=disable or systempaths=unconfined, so
      the default seccomp and AppArmor/SELinux profiles stay on (CIS Docker 5.1, 5.2, 5.21).
    * not privileged; no host network, PID, IPC or UTS namespace; no docker.sock mount
      (CIS Docker 5.4, 5.9, 5.15, 5.16, 5.20, 5.31).
    * read_only root filesystem unless the service is on READ_WRITE_ALLOWLIST (CIS Docker 5.12).
    * mem_limit and pids_limit set (CIS Docker 5.10, 5.28; NIST SC-5 denial-of-service protection).
    * published ports bind 127.0.0.1 or ::1 unless --allow-public-ports (CIS Docker 5.13).

Security of the script itself
    * subprocess calls use fixed argument lists, never a shell (CWE-78).
    * Compose project and file names are validated with allow-list patterns before use (CWE-88).
    * every subprocess has a timeout, and output is size-capped (CWE-400).

Dependencies
    Python 3.9+ standard library only (nothing to audit), and the docker CLI with Compose v2.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from typing import Any

# Container engine: docker or podman, from P2P_CONTAINER_ENGINE (docs/features/container-engines.md).
# SECURITY: container_engine.choose() returns one of two fixed command names, never text from the environment
# (CWE-78, CWE-88).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import container_engine  # noqa: E402


def ctr() -> str:
    """The container engine command to run ("docker" or "podman"); Docker when neither is installed."""
    return container_engine.choose(fallback="docker")


# SECURITY: capabilities a service may add back after dropping ALL. Empty today: every service
# runs without capabilities. Adding one needs a reason in docs/commands/compose-hardening-check.md
# and a SECURITY-LOG entry (NIST CM-3 change control).
CAP_ALLOWLIST: frozenset[str] = frozenset()

# SECURITY: capabilities that one named service may add back, and why. Each entry is an accepted risk with a
# SECURITY-LOG entry and a row in docs/commands/compose-hardening-check.md (NIST CM-3 change control).
SERVICE_CAP_ALLOWLIST: dict[str, frozenset[str]] = {
    # Added 2026-11-12, requested by Pheonix ("with Windows" release, docs/features/volunteer-windows-vm.md,
    # docs/SECURITY-LOG.md "Windows VM container"): dockur's passt and dnsmasq change to unprivileged users.
    "windows": frozenset({"SETUID", "SETGID"}),
    "windows-prepare": frozenset({"SETUID", "SETGID"}),
    # Added 2026-12-12 (ADR-063 ARTEX lab engine, mode A; docs/SECURITY-LOG.md, docs/commands/compose-hardening-check.md).
    # The ARTEX lab runner runs as container-root (under a user namespace) so ARTEX can isolate its own
    # agents by dropping them to an unprivileged user, and so the driver can drop PostgreSQL to `postgres`
    # (Postgres refuses to run as root). These are the capabilities those setuid-drops and the per-run
    # file ownership need; no NET_* or SYS_* capability is added, the container has no network at all, and
    # no-new-privileges stays on. The native lab runner (lab-sandbox) keeps cap_drop ALL with none added.
    "lab-sandbox-artex": frozenset({"SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "FOWNER", "SETPCAP", "KILL"}),
}

# SECURITY: host devices a service may have, and why (CIS Docker 5.17: no host devices unless needed). /dev/kvm is
# allowed for the Windows VM services only; the GPU devices for any service (the Ollama GPU overlays).
DEVICE_ALLOWLIST: dict[str, str] = {
    "/dev/kfd": "AMD GPU compute (ROCm) for Ollama",
    "/dev/dri": "GPU render nodes for Ollama",
    "/dev/kvm": "hardware virtualization for the Windows VM",
}
KVM_SERVICES = frozenset({"windows", "windows-prepare"})

# Services allowed a writable root filesystem, and why. Each entry is also listed in the docs.
# SECURITY: `web` is no longer on this list: it runs read-only with size-capped noexec tmpfs mounts for
# /tmp and .next/cache (CIS Docker 5.12), so the check now fails if its read_only flag is removed.
READ_WRITE_ALLOWLIST: dict[str, str] = {
    # The C++ runtime tests may write scratch files next to the test binary.
    "p2p-runtime-tests": "test binary writes scratch files next to itself",
    # dockur/windows writes its runtime files into /run, /var and /etc (docs/SECURITY-LOG.md "Windows VM container").
    "windows": "dockur/windows writes into /run, /var and /etc; the VM, not the container, holds the job",
    "windows-prepare": "dockur/windows writes into /run, /var and /etc; the VM, not the container, holds the job",
}

# SECURITY: services that may mount the Docker engine's socket, and why (CIS Docker 5.31 says none should). The
# socket is root on the host, so each entry is an accepted risk with a SECURITY-LOG entry, and the check below also
# requires the service to have no network at all (network_mode: none), so nothing can reach it but its Unix socket.
DOCKER_SOCKET_ALLOWLIST: dict[str, str] = {
    # Added 2026-11-12, requested by Pheonix (compose tests on the volunteer's own engine behind a broker):
    # docs/features/compose-broker.md, docs/SECURITY-LOG.md "compose broker".
    "compose-broker": "the compose broker is the only holder of the engine socket; no network, signed jobs only",
}

# SECURITY: security_opt values that switch a kernel protection off (CIS Docker 5.1, 5.2, 5.21).
FORBIDDEN_SECURITY_OPTS = (
    re.compile(r"^seccomp[=:]unconfined$"),
    re.compile(r"^apparmor[=:]unconfined$"),
    re.compile(r"^label[=:]disable$"),
    re.compile(r"^systempaths[=:]unconfined$"),
)

# SECURITY: allow-list patterns for values passed on to docker (CWE-88 argument injection).
PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
PROFILE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
FILE_RE = re.compile(r"^[A-Za-z0-9_./\\:-]{1,512}$")
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,199}$")

# Variables the Compose files require (`${VAR:?...}`). With --placeholders, any of them that is
# unset gets this obviously fake value so `docker compose config` can interpolate. The values are
# never used to start anything: config only renders the file.
PLACEHOLDER_VARS = (
    "GATEWAY_ADMIN_KEY", "GATEWAY_ENROLL_TOKEN", "GATEWAY_SIGNING_KEY",
    "P2P_NODE_NAME", "P2P_GATEWAY_ID", "P2P_NODE_MODELS", "GATEWAY_ID",
    # deploy/sharded/compose.yml: the run's random admin key (scripts/p2p.py docker-sharded).
    "SHARD_ADMIN_KEY",
    # deploy/compose.federation.yml: the hub's and member B's per-run secrets (scripts/p2p.py docker-federation).
    "FED_HUB_ADMIN_KEY", "FED_HUB_SIGNING_KEY", "FED_B_ADMIN_KEY", "FED_B_ENROLL_TOKEN", "FED_B_SIGNING_KEY",
    # deploy/compose.hub-site.yml: the site's per-run admin key (scripts/p2p.py docker-hub-site).
    "SITE_ADMIN_KEY",
    # deploy/volunteer/compose.docker-tests.yml: the engine socket's group (setup.sh reads it; not a secret).
    "P2P_DOCKER_SOCKET_GID",
)
# Values that must have a form: a URL, or the gateway relay's host:port (deploy/peer-node/compose.yml, 2026-11-12).
PLACEHOLDER_URLS = {"P2P_GATEWAY_NODE_URL": "https://gateway.invalid:8090", "P2P_RELAY_TARGETS": "gateway.invalid:8090"}
PLACEHOLDER_VALUE = "placeholder-not-a-secret"

MAX_OUTPUT = 16 * 1024 * 1024  # 16 MiB cap on any docker output we parse (CWE-400).
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def run(args: list[str], timeout: int = 120, env: dict[str, str] | None = None) -> str:
    """Run a docker command and return its stdout.

    Args:
        args: the full argument list, starting with "docker". Never passed to a shell.
        timeout: seconds before the command is killed.
        env: environment for the child (default: this process's environment).
    Returns:
        stdout as text (at most MAX_OUTPUT bytes are accepted).
    Raises:
        RuntimeError: the command failed, timed out or produced too much output. The error
            carries only the first stderr line, which docker keeps free of secrets.
    Security:
        Argument list, no shell (CWE-78). stdout is not echoed because an interpolated Compose
        config contains the secrets from the environment (CWE-532).
    """
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{args[0]} {args[1] if len(args) > 1 else ''}: {type(exc).__name__}") from None
    if len(proc.stdout) > MAX_OUTPUT:
        raise RuntimeError("docker output too large")
    if proc.returncode != 0:
        first = proc.stderr.decode("utf-8", "replace").strip().splitlines()[:1]
        raise RuntimeError(f"docker exited {proc.returncode}: {first[0] if first else ''}")
    return proc.stdout.decode("utf-8", "replace")


class Report:
    """Collects PASS/FAIL results and prints each one as it is recorded."""

    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0

    def check(self, ok: bool, service: str, name: str, detail: str = "") -> None:
        """Record one check. `detail` is printed on failure only and never holds secrets."""
        if ok:
            self.passed += 1
            print(f"PASS {service}: {name}")
        else:
            self.failed += 1
            print(f"FAIL {service}: {name}{' (' + detail + ')' if detail else ''}")


def _limit_set(value: Any) -> bool:
    """True when a Compose memory/pids value is a positive limit (Compose gives strings or ints)."""
    try:
        return int(str(value)) > 0
    except (TypeError, ValueError):
        return False


def check_service(name: str, svc: dict[str, Any], report: Report, allow_public_ports: bool) -> None:
    """Check one service from `docker compose config --format json`.

    Args:
        name: the Compose service name.
        svc: its normalized definition.
        report: where results go.
        allow_public_ports: accept published ports on non-loopback addresses.
    Security:
        Implements the CIS Docker section 5 checks listed in the module docstring.
    """
    cap_drop = {str(c).upper().removeprefix("CAP_") for c in svc.get("cap_drop") or []}
    report.check("ALL" in cap_drop, name, "cap_drop: [ALL]", f"cap_drop={sorted(cap_drop)}")

    cap_add = {str(c).upper().removeprefix("CAP_") for c in svc.get("cap_add") or []}
    extra = sorted(cap_add - CAP_ALLOWLIST - SERVICE_CAP_ALLOWLIST.get(name, frozenset()))
    report.check(not extra, name, "no cap_add outside the allow-list", f"cap_add={extra}")

    # SECURITY: host devices only from the allow-list, and /dev/kvm only for the VM services (CIS Docker 5.17).
    bad_dev = []
    for dev in svc.get("devices") or []:
        src = str(dev.get("source", "") if isinstance(dev, dict) else str(dev).split(":", 1)[0])
        top = "/".join(src.split("/")[:3])  # /dev/dri/renderD128 -> /dev/dri
        if top not in DEVICE_ALLOWLIST or (top == "/dev/kvm" and name not in KVM_SERVICES):
            bad_dev.append(src)
    report.check(not bad_dev, name, "devices only from the allow-list", f"devices={sorted(bad_dev)}")

    opts = [str(o).strip() for o in svc.get("security_opt") or []]
    nnp = any(o.replace(" ", "") in ("no-new-privileges:true", "no-new-privileges=true", "no-new-privileges")
              for o in opts)
    report.check(nnp, name, "no-new-privileges:true")
    bad = [o for o in opts if any(p.match(o) for p in FORBIDDEN_SECURITY_OPTS)]
    report.check(not bad, name, "default seccomp/AppArmor/SELinux kept", f"security_opt={bad}")

    report.check(not svc.get("privileged"), name, "not privileged")
    for key in ("network_mode", "pid", "ipc", "uts"):
        report.check(str(svc.get(key) or "") != "host", name, f"no host {key}")
    sock = [v for v in svc.get("volumes") or [] if "docker.sock" in str(v.get("source", ""))]
    if sock and name in DOCKER_SOCKET_ALLOWLIST:
        # SECURITY: the allow-listed holder must have no network (NIST SC-7), so the socket's power is reachable
        # only through the broker's own Unix socket and its signature check.
        print(f"SKIP {name}: docker.sock mount (allow-listed: {DOCKER_SOCKET_ALLOWLIST[name]})")
        report.check(str(svc.get("network_mode") or "") == "none", name, "docker.sock holder has network_mode: none")
    else:
        report.check(not sock, name, "no docker.sock mount")

    if name in READ_WRITE_ALLOWLIST:
        print(f"SKIP {name}: read_only (allow-listed: {READ_WRITE_ALLOWLIST[name]})")
    else:
        report.check(bool(svc.get("read_only")), name, "read_only root filesystem")

    report.check(_limit_set(svc.get("mem_limit")), name, "mem_limit set")
    report.check(_limit_set(svc.get("pids_limit")), name, "pids_limit set")

    if not allow_public_ports:
        public = [p for p in svc.get("ports") or [] if str(p.get("host_ip") or "") not in LOOPBACK]
        report.check(not public, name, "published ports bind loopback only",
                     f"{len(public)} port(s) on all interfaces")


def static_check(files: list[str], profiles: list[str], env_file: str | None, report: Report,
                 allow_public_ports: bool, placeholders: bool = False) -> None:
    """Check every service the given Compose files and profiles define (no daemon needed).

    With `placeholders`, required variables that are unset get fake values (PLACEHOLDER_VARS),
    so the check runs without real secrets. Variables already set are left alone.
    """
    env = dict(os.environ)
    if placeholders:
        for var in PLACEHOLDER_VARS:
            env.setdefault(var, PLACEHOLDER_VALUE)
        for var, url in PLACEHOLDER_URLS.items():
            env.setdefault(var, url)
    args = [ctr(), "compose"]
    for f in files:
        args += ["-f", f]
    if env_file:
        args += ["--env-file", env_file]
    for p in profiles:
        args += ["--profile", p]
    args += ["config", "--format", "json"]
    config = json.loads(run(args, env=env))
    services = config.get("services") or {}
    if not services:
        raise RuntimeError("no services in the Compose config")
    for name in sorted(services):
        check_service(name, services[name], report, allow_public_ports)


def parse_proc_status(text: str) -> dict[str, str]:
    """Parse /proc/<pid>/status `Key:\\tvalue` lines into a dict (values are not trusted further)."""
    out: dict[str, str] = {}
    for line in text.splitlines()[:200]:
        key, sep, value = line.partition(":")
        if sep and re.fullmatch(r"[A-Za-z_]{1,32}", key):
            out[key] = value.strip()[:256]
    return out


def proc_status(cid: str, pid: int, helper_image: str) -> dict[str, str]:
    """Return /proc/1/status of container cid, read the first way that works.

    1. `docker exec cid cat /proc/1/status` (images with cat).
    2. /proc/PID/status on this machine, for images without any program (`scratch`: the egress proxy, the web
       runner, the compose broker) when the engine runs here (Linux).
    3. With --helper-image, a throw-away container of that image in cid's PID namespace runs cat (Docker Desktop,
       where the engine's processes are in a VM): no network, no capabilities, read-only.
    Raises RuntimeError when none works.
    Security: fixed argument lists (CWE-78); the helper gets no network and no privilege (CIS Docker 5.x).
    """
    try:
        return parse_proc_status(run([ctr(), "exec", cid, "cat", "/proc/1/status"], timeout=30))
    except RuntimeError as first:
        host = f"/proc/{pid}/status"
        if pid > 0 and os.path.isfile(host):
            try:
                with open(host, encoding="utf-8", errors="replace") as fh:
                    return parse_proc_status(fh.read(65536))
            except OSError:
                pass
        if helper_image:
            return parse_proc_status(run([ctr(), "run", "--rm", "--pid", f"container:{cid}", "--network", "none",
                                          "--cap-drop", "ALL", "--read-only", "--security-opt",
                                          "no-new-privileges:true", "--entrypoint", "cat", helper_image,
                                          "/proc/1/status"], timeout=60))
        raise RuntimeError(f"{first}; the image has no cat: run on the engine's machine or pass --helper-image") from None


def running_check(project: str, report: Report, helper_image: str = "") -> None:
    """Inspect the running containers of a Compose project and the kernel state inside each.

    Security:
        Confirms the effective settings rather than the file: HostConfig of each container, and
        `Seccomp: 2` (filter mode) plus `NoNewPrivs: 1` in /proc/1/status inside it.
    """
    ids = run([ctr(), "ps", "-q", "--filter", f"label=com.docker.compose.project={project}"]).split()
    if not ids:
        raise RuntimeError(f"no running containers in project {project}")
    for cid in ids:
        if not re.fullmatch(r"[0-9a-f]{12,64}", cid):
            raise RuntimeError("unexpected container id from docker ps")
        info = json.loads(run([ctr(), "inspect", cid]))[0]
        name = info.get("Config", {}).get("Labels", {}).get("com.docker.compose.service", cid[:12])
        host = info.get("HostConfig", {})
        caps = {str(c).upper().removeprefix("CAP_") for c in host.get("CapDrop") or []}
        report.check("ALL" in caps, name, "running: CapDrop ALL")
        report.check(not host.get("Privileged"), name, "running: not privileged")
        opts = [str(o) for o in host.get("SecurityOpt") or []]
        report.check(not [o for o in opts if any(p.match(o) for p in FORBIDDEN_SECURITY_OPTS)],
                     name, "running: no unconfined security_opt")
        report.check(int(host.get("Memory") or 0) > 0, name, "running: memory limit")
        report.check(int(host.get("PidsLimit") or 0) > 0, name, "running: pids limit")
        try:
            status = proc_status(cid, int(info.get("State", {}).get("Pid") or 0), helper_image)
        except RuntimeError as exc:
            report.check(False, name, "running: read /proc/1/status", str(exc))
            continue
        # Seccomp: 0 = off, 1 = strict, 2 = filter (the Docker default profile is a filter).
        report.check(status.get("Seccomp") == "2", name, "running: seccomp filter active",
                     f"Seccomp={status.get('Seccomp', '?')}")
        report.check(status.get("NoNewPrivs") == "1", name, "running: no_new_privs set",
                     f"NoNewPrivs={status.get('NoNewPrivs', '?')}")


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, run the chosen mode and return the exit code (0 pass, 1 fail, 2 error)."""
    ap = argparse.ArgumentParser(description="Check Compose services for hardening and resource limits.")
    ap.add_argument("-f", "--file", action="append", default=[], help="Compose file (repeatable)")
    ap.add_argument("--profile", action="append", default=[], help="Compose profile to include (repeatable)")
    ap.add_argument("--env-file", help="env file for interpolation")
    ap.add_argument("--running", metavar="PROJECT", help="inspect the running containers of PROJECT instead")
    ap.add_argument("--placeholders", action="store_true",
                    help="fill unset required variables with fake values (static mode only)")
    ap.add_argument("--allow-public-ports", action="store_true",
                    help="accept published ports on all interfaces (production behind a firewall)")
    ap.add_argument("--helper-image", default="",
                    help="running mode: an image with cat, to read /proc/1/status of containers without one")
    args = ap.parse_args(argv)

    # SECURITY: validate everything handed to docker (CWE-88).
    for f in args.file + ([args.env_file] if args.env_file else []):
        if not FILE_RE.fullmatch(f) or f.startswith("-"):
            print(f"error: invalid file name: {f!r}", file=sys.stderr)
            return 2
    for p in args.profile:
        if not PROFILE_RE.fullmatch(p):
            print(f"error: invalid profile name: {p!r}", file=sys.stderr)
            return 2
    if args.running and not PROJECT_RE.fullmatch(args.running):
        print("error: invalid project name", file=sys.stderr)
        return 2
    if args.helper_image and not IMAGE_RE.fullmatch(args.helper_image):
        print("error: invalid helper image name", file=sys.stderr)
        return 2

    report = Report()
    try:
        if args.running:
            running_check(args.running, report, args.helper_image)
        else:
            static_check(args.file or ["docker-compose.yml"], args.profile, args.env_file, report,
                         args.allow_public_ports, args.placeholders)
    except (RuntimeError, json.JSONDecodeError, KeyError, IndexError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"compose-hardening-check: {report.passed} passed, {report.failed} failed")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
