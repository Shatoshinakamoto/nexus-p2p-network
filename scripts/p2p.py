#!/usr/bin/env python3
"""One cross-platform entry point for P2P-AI setup, tests and local stacks.

Commands: setup, doctor, test, docker-node, docker-p2p, docker-multi, docker-negative, docker-restart,
docker-federation, docker-hub-site, docker-sharded, docker-selftrain, matrix, stack-up, stack-down and
dev up|down|status|debug|exec (docs/commands/p2p-dev.md)
(docs/commands/p2p-docker-smoke.md, docs/commands/p2p-docker-multi.md, docs/commands/p2p-docker-negative.md,
docs/commands/p2p-docker-restart.md, docs/commands/p2p-docker-federation.md, docs/commands/p2p-docker-hub-site.md,
docs/commands/p2p-docker-sharded.md, docs/commands/p2p-docker-selftrain.md, docs/commands/p2p-test-report.md).

Inputs: command-line options (allow-listed before use) and the local tool chain (git, docker).
Outputs: console progress; with --report a JSON test report, with --logs the run's container logs.

Security:
- Every subprocess is an argument list, never a shell string (CWE-78).
- Per-run credentials are random (``secrets``), kept in owner-only temp files, and passed to
  containers through env files, never on a command line (CWE-798, CWE-214).
- Reports and saved logs are written owner-only, never through a symbolic link, and the run's
  secrets and private paths are replaced before anything is written (CWE-532, CWE-59, CWE-276).
- Tool output copied into a report is one printable line of bounded length (CWE-117).
Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import venv
from pathlib import Path

# Same folder: the shared Docker/Podman choice (P2P_CONTAINER_ENGINE; docs/features/container-engines.md).
sys.path.insert(0, str(Path(__file__).resolve().parent))
import container_engine  # noqa: E402

# Podman: no "executing external compose provider" banner on every compose call.
os.environ.setdefault("PODMAN_COMPOSE_WARNING_LOGS", "false")


def ctr() -> str:
    """The container command for this run: "docker" or "podman" (P2P_CONTAINER_ENGINE, default auto).

    With no engine installed it returns "docker", so the step fails with the usual "not found" and the
    doctor reports it. An unknown P2P_CONTAINER_ENGINE value stops the program (container_engine.EngineError).
    """
    return container_engine.choose(fallback="docker")

ROOT = Path(__file__).resolve().parents[1]
VENV = ROOT / ".venv"


def venv_python() -> Path:
    return VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def environment() -> dict:
    env = os.environ.copy()
    bindir = str(VENV / ("Scripts" if os.name == "nt" else "bin"))
    env["PATH"] = bindir + os.pathsep + env.get("PATH", "")
    env["VIRTUAL_ENV"] = str(VENV)
    return env


def secure_temp_file(path: Path) -> None:
    """Make a file that is about to hold a secret readable by the invoking user only, on every OS.

    Security: on Windows ``/reset`` runs first. ``/inheritance:r /grant:r`` alone keeps entries set on the file
    itself, so an existing file (write_private_file overwrites one) could stay readable to others (CWE-732,
    NIST AC-3). Callers write the secret only after this returns; any icacls failure raises.
    """
    if os.name == "nt":
        icacls = shutil.which("icacls")
        if not icacls:
            raise RuntimeError("icacls is required to secure the temporary P2P secret file on Windows")
        for change in (["/reset"], ["/inheritance:r", "/grant:r", f"{getpass.getuser()}:(F)"]):
            result = subprocess.run([icacls, str(path), *change], capture_output=True, text=True, check=False)
            if result.returncode:
                raise RuntimeError("could not apply a private Windows ACL to the temporary P2P secret file: " +
                                   (result.stderr.strip() or result.stdout.strip()))
    else:
        os.chmod(path, 0o600)


def compose_host_port(base: list[str], service: str, target_port: int, env: dict) -> int:
    result = subprocess.run(base + ["port", service, str(target_port)],
                            cwd=ROOT, env=env, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"cannot discover published port for {service}:{target_port}: {result.stderr.strip()}")
    mapping = next((line.strip() for line in result.stdout.splitlines() if line.strip()), "")
    try:
        return int(mapping.rsplit(":", 1)[1])
    except (IndexError, ValueError) as exc:
        raise RuntimeError(f"unexpected Compose port mapping for {service}:{target_port}: {mapping!r}") from exc


# --- Machine-readable test reports (--report) and saved container logs (--logs) ---------------

# Version of the report's JSON layout. Change it when a field changes meaning or is removed.
REPORT_SCHEMA = "p2p-ai-test-report/1"
# SECURITY: bounds on what a report or saved log can hold, so a runaway tool cannot fill the disk
# through them (CWE-400).
MAX_REPORT_STEPS = 500
MAX_LOG_BYTES = 64 << 20


def clean_text(value: object, limit: int = 300) -> str:
    """Return ``value`` as one printable line of at most ``limit`` characters.

    Security: version strings, paths and commands go into a JSON report that people paste into
    pull requests and that other tools parse. Control characters (newlines, ANSI escapes) become
    "?" so a crafted value cannot forge lines in a terminal or a log viewer (CWE-117, CWE-150).
    """
    text = "".join(ch if ch.isprintable() else "?" for ch in str(value))
    return text if len(text) <= limit else text[: limit - 3] + "..."


class Redactor:
    """Replace the run's secrets and private paths in text before it is written to a file.

    ``secret(value)`` registers a per-run credential, shown as "[redacted]". ``path(p, label)``
    registers a local path, shown as ``label``. Longer values are replaced first, so a path inside
    another registered path keeps its own label.

    Security: reports and saved logs are meant to be shared, so they must never carry the run's
    admin key, enrollment token, signing key or web password, nor the user's home or temp paths
    (CWE-532, CWE-200). Values shorter than 8 characters are ignored, so a short common string
    is never blanked out of the output by accident.
    """

    def __init__(self) -> None:
        self._pairs: list[tuple[str, str]] = []

    def _add(self, old: str, new: str) -> None:
        if len(old) >= 8 and all(old != o for o, _ in self._pairs):
            self._pairs.append((old, new))
            self._pairs.sort(key=lambda pair: len(pair[0]), reverse=True)

    def secret(self, value: str) -> None:
        self._add(value, "[redacted]")

    def path(self, value: "Path | str", label: str) -> None:
        self._add(str(value), label)

    def __call__(self, text: str) -> str:
        for old, new in self._pairs:
            text = text.replace(old, new)
        return text


REDACT = Redactor()
REDACT.path(ROOT, "<repo>")
REDACT.path(Path.home(), "~")
REDACT.path(tempfile.gettempdir(), "<tmp>")


def tool_output(args: list[str], *, env=None, timeout: float = 30) -> str | None:
    """Run a read-only tool and return its stripped standard output, or None if it failed.

    Used for version and status questions (git, docker). Nothing is printed and a failure never
    stops a test; the report then shows null for that value.
    """
    try:
        result = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


# Cgroup controllers a rootless Podman must have delegated before a stack with resource limits can start.
REQUIRED_CGROUP_CONTROLLERS = ("memory", "pids", "cpu")


def rootless_podman_limits_problem(cmd: str | None = None) -> str | None:
    """Return why this rootless Podman cannot start the test stacks, or None when it can (or is not Podman).

    Rootless Podman sets the containers' memory, process and CPU limits only when the memory, pids and
    cpu cgroup controllers are delegated to the user. Podman's WSL machine on Windows has none, so the
    build finishes and then the first container fails with "crun: open memory.max" (PC run 2026-12-12).
    This asks ``podman info`` first, the same check deploy/volunteer/setup.sh makes, so the run stops
    before minutes of image builds.

    Security: the limits are part of each stack's isolation (CWE-400, NIST SC-6); stopping is the
    fail-closed answer, never starting without them. Only two named ``info`` fields are read (CWE-200).
    If ``podman info`` itself fails, None is returned and the normal steps report the engine error.
    """
    cmd = cmd or ctr()
    if container_engine.flavor(cmd) != "podman":
        return None
    if tool_output([cmd, "info", "--format", "{{.Host.Security.Rootless}}"], timeout=20) != "true":
        return None
    out = tool_output([cmd, "info", "--format", "{{range .Host.CgroupControllers}}{{.}} {{end}}"], timeout=20)
    if out is None:
        return None
    have = set(out.split())
    missing = [c for c in REQUIRED_CGROUP_CONTROLLERS if c not in have]
    if not missing:
        return None
    return ("this rootless Podman cannot set the stack's resource limits (cgroup controller(s) "
            + ", ".join(missing) + " not delegated), so containers fail with \"crun: open memory.max\". "
            "On Windows, Podman's WSL machine has none: use Docker Desktop (P2P_CONTAINER_ENGINE=docker). "
            "On Linux, use cgroup v2 with systemd's user delegation. See docs/features/container-engines.md")


def docker_engine_info() -> dict | None:
    """Return a few facts about the Docker daemon, or None when it cannot be reached.

    Keys: server_version, operating_system, kernel, os_type, architecture, cpus, memory_bytes and
    backend ("docker-desktop-wsl2", "docker-desktop-hyperv", "docker-desktop", "docker-engine", "podman",
    "podman-machine-wsl2", "podman-machine-hyperv" or "podman-machine"). The engine is the one
    P2P_CONTAINER_ENGINE picks (container_engine.py).

    Security: the format string names each field. ``docker info`` as a whole also prints proxy
    settings and registry configuration, which can hold credentials; those are never read here
    (CWE-200, least data).
    """
    cmd = ctr()
    podman = container_engine.flavor(cmd) == "podman"
    fields = (("Version.Version", "Host.Distribution.Distribution", "Host.Kernel", "Host.OS", "Host.Arch",
               "Host.CPUs", "Host.MemTotal", "Host.ServiceIsRemote") if podman else
              ("ServerVersion", "OperatingSystem", "KernelVersion", "OSType", "Architecture", "NCPU", "MemTotal"))
    fmt = "\t".join("{{." + f + "}}" for f in fields)
    out = tool_output([cmd, "info", "--format", fmt], timeout=20)
    if not out:
        return None
    parts = out.splitlines()[0].split("\t")
    if len(parts) != len(fields):
        return None
    server, os_name, kernel, os_type, arch, ncpu, mem = (clean_text(p, 120) for p in parts[:7])
    if podman:
        # A Podman "machine" (Windows, macOS) is a VM, on WSL 2 or Hyper-V on Windows; else a local Linux Podman.
        if parts[7].strip() == "true":
            if "microsoft" in kernel.lower() or "wsl" in kernel.lower():
                backend = "podman-machine-wsl2"
            elif os.name == "nt":
                backend = "podman-machine-hyperv"
            else:
                backend = "podman-machine"
        else:
            backend = "podman"
    elif "docker desktop" in os_name.lower():
        # WSL 2 kernels are named like "5.15.153.1-microsoft-standard-WSL2"; the Hyper-V VM and
        # macOS use a LinuxKit kernel.
        if "microsoft" in kernel.lower() or "wsl" in kernel.lower():
            backend = "docker-desktop-wsl2"
        elif os.name == "nt":
            backend = "docker-desktop-hyperv"
        else:
            backend = "docker-desktop"
    else:
        backend = "docker-engine"
    return {
        "server_version": server, "operating_system": os_name, "kernel": kernel, "os_type": os_type,
        "architecture": arch, "cpus": int(ncpu) if ncpu.isdigit() else None,
        "memory_bytes": int(mem) if mem.isdigit() else None, "backend": backend,
    }


def source_info() -> dict:
    """Return the checked-out commit, branch and whether tracked files differ from it."""
    commit = tool_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"])
    branch = tool_output(["git", "-C", str(ROOT), "rev-parse", "--abbrev-ref", "HEAD"])
    status = tool_output(["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"])
    return {
        # SECURITY: only a well-formed object id is kept (SHA-1 or SHA-256 repositories).
        "commit": commit if commit and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit) else None,
        "branch": clean_text(branch, 200) if branch else None,
        "dirty": None if status is None else bool(status),
    }


class RunReport:
    """Collects one Docker test command's steps, checks and environment for ``--report``.

    ``run()`` adds every command it starts as a step; ``check()`` adds a named pass/fail check
    that is not a command (the sharded test's log checks); ``fact()`` adds a value such as the
    model digest. ``phase`` is "test" until the command's cleanup starts, then "cleanup".
    ``write()`` stores the report as JSON (schema REPORT_SCHEMA, docs/commands/p2p-test-report.md).

    Security: commands pass through REDACT and clean_text before they are stored; the report holds
    no environment variables, no env-file contents and at most MAX_REPORT_STEPS steps.
    """

    def __init__(self, command: str, options: dict) -> None:
        self.command = command
        self.options = {k: (clean_text(v, 200) if isinstance(v, str) else v) for k, v in options.items()}
        self.started = time.time()
        self.steps: list[dict] = []
        self.checks: list[dict] = []
        self.facts: dict = {}
        self.phase = "test"
        self.dropped_steps = 0
        self.source = source_info()
        self.engine = docker_engine_info()
        self.compose = tool_output([ctr(), "compose", "version", "--short"], timeout=20)
        self.docker_client = tool_output([ctr(), "version", "--format", "{{.Client.Version}}"], timeout=20)

    def step(self, args: list, code: int, seconds: float) -> None:
        if len(self.steps) >= MAX_REPORT_STEPS:
            self.dropped_steps += 1
            return
        self.steps.append({"phase": self.phase, "command": clean_text(REDACT(" ".join(map(str, args))), 600),
                           "exit_code": code, "seconds": round(seconds, 2)})

    def check(self, name: str, ok: bool) -> None:
        if len(self.checks) < MAX_REPORT_STEPS:
            self.checks.append({"name": clean_text(name, 200), "ok": bool(ok)})

    def fact(self, key: str, value) -> None:
        self.facts[key] = clean_text(REDACT(value), 300) if isinstance(value, str) else value

    def to_dict(self, exit_code: int) -> dict:
        finished = time.time()

        def stamp(t: float) -> str:
            return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))

        failure = next((s for s in self.steps if s["phase"] == "test" and s["exit_code"] != 0), None)
        cleanup = [s for s in self.steps if s["phase"] == "cleanup"]
        return {
            "schema": REPORT_SCHEMA,
            "command": self.command,
            "options": self.options,
            "result": "pass" if exit_code == 0 else "fail",
            "exit_code": exit_code,
            "started_utc": stamp(self.started),
            "finished_utc": stamp(finished),
            "duration_seconds": round(finished - self.started, 1),
            "source": self.source,
            "host": {
                "os": clean_text(platform.system(), 60), "os_release": clean_text(platform.release(), 120),
                "os_version": clean_text(platform.version(), 200), "machine": clean_text(platform.machine(), 60),
                "python": platform.python_version(),
            },
            "tools": {
                "docker_client": clean_text(self.docker_client, 60) if self.docker_client else None,
                "docker_compose": clean_text(self.compose, 60) if self.compose else None,
                "docker_engine": self.engine,
            },
            **self.facts,
            "first_failed_step": failure,
            "cleanup_ok": all(s["exit_code"] == 0 for s in cleanup) if cleanup else None,
            "checks": self.checks,
            "steps": self.steps,
            "steps_not_recorded": self.dropped_steps,
        }

    def write(self, path: Path, exit_code: int) -> None:
        data = json.dumps(self.to_dict(exit_code), indent=2, ensure_ascii=True) + "\n"
        write_private_file(path, data.encode("ascii"))
        print(f"Test report written: {path}", flush=True)


# The report of the running command, or None when --report was not given.
REPORT: RunReport | None = None


def report_phase(phase: str) -> None:
    """Mark the following steps as part of ``phase`` ("test" or "cleanup") in the report."""
    if REPORT is not None:
        REPORT.phase = phase


def check_output_path(path: Path, *, directory: bool) -> Path:
    """Validate an output path given with --report (a file) or --logs (a directory) before the run.

    The test can take an hour; a bad path must fail at the start, not after the test.

    Security: refuses a symbolic link at the path, so a planted link cannot redirect the write
    to another file (CWE-59). A --logs directory is created owner-only (0700).
    """
    if path.is_symlink():
        raise RuntimeError(f"refusing an output path that is a symbolic link: {path}")
    if directory:
        if path.exists() and not path.is_dir():
            raise RuntimeError(f"--logs must name a directory: {path}")
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    else:
        if path.is_dir():
            raise RuntimeError(f"--report must name a file, not a directory: {path}")
        if not path.parent.is_dir():
            raise RuntimeError(f"the directory for --report does not exist: {path.parent}")
    return path


def write_private_file(path: Path, data: bytes) -> None:
    """Create or replace ``path`` with ``data``, readable and writable only by the invoking user.

    Security: refuses a symbolic link (``O_NOFOLLOW`` where the OS has it, plus a check for
    Windows) (CWE-59); a new file is created 0600 and an existing one is set to 0600 before any
    byte is written; on Windows a private ACL is applied first (secure_temp_file) (CWE-276).
    """
    if path.is_symlink():
        raise RuntimeError(f"refusing to write through a symbolic link: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as fh:
        if os.name == "nt":
            secure_temp_file(path)
        else:
            os.fchmod(fh.fileno(), 0o600)
        fh.write(data)


def save_logs(base: list[str], env: dict, name: str, logs_dir: Path | None) -> None:
    """Save every container log of the Compose project in ``base`` to ``<logs_dir>/<name>.log``.

    Called before cleanup removes the containers. A failure only prints a warning; it never
    changes the test's result. Keeps the last MAX_LOG_BYTES bytes if the logs are larger.

    Security: the run's secrets and private paths are replaced (REDACT) and the file is owner-only
    (write_private_file). Logs can still hold model output and internal addresses, so review them
    before sharing (CWE-532).
    """
    if logs_dir is None:
        return
    try:
        result = subprocess.run(base + ["logs", "--no-color", "--timestamps"], cwd=ROOT, env=env,
                                capture_output=True, timeout=180, check=False)
        data = result.stdout + result.stderr
        if len(data) > MAX_LOG_BYTES:
            data = b"[earlier log lines dropped: over the size limit]\n" + data[-MAX_LOG_BYTES:]
        text = REDACT(data.decode("utf-8", errors="replace"))
        path = logs_dir / (name + ".log")
        write_private_file(path, text.encode("utf-8"))
        print(f"Container logs saved: {path}", flush=True)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"WARNING: could not save the container logs: {clean_text(exc)}", file=sys.stderr, flush=True)


def ollama_model_facts(base: list[str], env: dict, service: str, model: str) -> dict:
    """Return the pulled model's identity as reported by the Ollama container ``service``.

    ``weights_sha256`` is the SHA-256 of the GGUF weights blob, read from the FROM line of
    ``ollama show --modelfile`` (Ollama stores blobs as ``sha256-<hex>``). ``ollama_id`` is the
    short manifest id from ``ollama list``. Either is None when it cannot be read.
    """
    shown = tool_output(base + ["exec", "-T", service, "ollama", "show", "--modelfile", model], env=env, timeout=60)
    found = re.search(r"^FROM\s+\S*sha256[-:]([0-9a-f]{64})\s*$", shown or "", re.MULTILINE)
    listed = tool_output(base + ["exec", "-T", service, "ollama", "list"], env=env, timeout=60) or ""
    ollama_id = None
    names = {model, model + ":latest"}
    for line in listed.splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 2 and cols[0] in names and re.fullmatch(r"[0-9a-f]{12}", cols[1]):
            ollama_id = cols[1]
            break
    return {"name": model, "weights_sha256": found.group(1) if found else None, "ollama_id": ollama_id}


def run(args: list[str], *, env=None, cwd=ROOT):
    """Print and run one command (argument list, no shell); return its exit code.

    With --report the command, exit code and duration are added to the report.
    """
    print("\n$ " + " ".join(map(str, args)), flush=True)
    started = time.monotonic()
    code = subprocess.run(args, cwd=cwd, env=env, check=False).returncode
    if REPORT is not None:
        REPORT.step(args, code, time.monotonic() - started)
    return code


def shell_script(name: str) -> list[str]:
    if os.name == "nt":
        ps = shutil.which("pwsh") or shutil.which("powershell")
        if not ps:
            raise RuntimeError("PowerShell is required. Install PowerShell 7 or Windows PowerShell.")
        return [ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "scripts" / name)]
    bash = shutil.which("bash")
    if not bash:
        raise RuntimeError("bash is required")
    return [bash, str(ROOT / "scripts" / name.replace(".ps1", ".sh"))]


def setup(skip_toolchains: bool) -> int:
    if not skip_toolchains:
        script = "setup-toolchains.ps1" if os.name == "nt" else "setup-toolchains.sh"
        code = run(shell_script(script))
        if code:
            return code
    print("\n==> Creating isolated Python environment", flush=True)
    if not venv_python().exists():
        venv.EnvBuilder(with_pip=True).create(VENV)
    py = str(venv_python())
    requirements = [
        # The Python gateway and NodeBridge were removed (ADR-031); only the Python node needs packages here.
        "P2P-AI-Nodes/Python/requirements.txt",
    ]
    for req in requirements:
        code = run([py, "-m", "pip", "install", "-r", str(ROOT / req)])
        if code:
            return code
    for folder in ["P2P-AI-Nodes/TypeScript", "P2P-AI-Web/TypeScript"]:
        print(f"\n==> Installing npm dependencies: {folder}", flush=True)
        lock = ROOT / folder / "package-lock.json"
        npm_args = ["npm", "ci"] if lock.exists() else ["npm", "install", "--no-package-lock"]
        code = run(npm_args, env=environment(), cwd=ROOT / folder)
        if code:
            return code
    print("\nSetup complete. Use: python scripts/p2p.py doctor|test|docker-node|docker-p2p|matrix|stack-up", flush=True)
    return doctor()


def doctor() -> int:
    checks = ["git", "go", "rustc", "cargo", "cmake", "ninja", "gcc", "g++", "node", "npm"]
    checks.append("mingw32-make" if os.name == "nt" else "make")
    missing = []
    print("P2P-AI development environment", flush=True)
    py_cmd = shutil.which("python") or shutil.which("python3")
    if py_cmd:
        print(f"OK       python: {py_cmd}")
    else:
        print("MISSING  python/python3")
        missing.append("python3")
    for name in checks:
        path = shutil.which(name)
        if not path:
            print(f"MISSING  {name}")
            missing.append(name)
        else:
            print(f"OK       {name}: {path}")
    py = venv_python()
    print(("OK       project venv: " if py.exists() else "MISSING  project venv: ") + str(py))
    if not py.exists():
        missing.append("project .venv (run setup)")
    docker = shutil.which(ctr())
    if docker:
        print(f"OK       container engine: {ctr()} ({container_engine.flavor(ctr())}; P2P_CONTAINER_ENGINE="
              f"{os.environ.get(container_engine.ENV_NAME, 'auto')})")
        result = subprocess.run([docker, "compose", "version"], capture_output=True, text=True)
        print(("OK       Docker Compose: " if result.returncode == 0 else "OPTIONAL  Docker Compose unavailable: ") +
              (result.stdout.strip() or result.stderr.strip()))
        # The docker-* commands need a running daemon, not only the client.
        engine = docker_engine_info()
        if engine is None:
            print("OPTIONAL  Docker daemon not reachable (start Docker Desktop or the Docker service; "
                  "needed for the docker-* commands)")
        else:
            memory = engine["memory_bytes"]
            print(f"OK       {ctr().capitalize()} {engine['server_version']}: {engine['operating_system']}, "
                  f"backend {engine['backend']}, {engine['cpus']} CPUs, "
                  + (f"{memory / (1 << 30):.1f} GiB memory" if memory else "memory unknown"))
            if engine["backend"] == "docker-desktop-hyperv":
                # Detection only; the Docker tests do not depend on the backend.
                print("NOTE     Docker Desktop is using the Hyper-V backend, not WSL 2. Docker Desktop's "
                      "Settings > General switches it.")
    else:
        print("OPTIONAL  Docker or Podman not found (needed for docker-node, docker-p2p and stack commands)")
    ollama = shutil.which("ollama")
    print(("OK       Ollama CLI: " + ollama) if ollama else "OPTIONAL  Ollama CLI not found (needed for live matrix unless using a remote URL)")
    return 1 if missing else 0


def test(e2e: bool) -> int:
    env = environment()
    if os.name == "nt":
        cmd = shell_script("test-all.ps1")
        if e2e:
            cmd.append("-E2e")
    else:
        cmd = shell_script("test-all.sh")
        if e2e:
            cmd.append("--e2e")
    return run(cmd, env=env)


# Node implementations with a deploy/Dockerfile.node.<lang> image (allow-list for --node-lang).
NODE_LANGS = ("python", "go", "rust", "typescript", "cpp")


def docker_node(keep: bool, logs_dir: Path | None = None) -> int:
    """Run the fast deploy/compose.yml stack: Go gateway + Python node + test-only mock Ollama.

    ``logs_dir`` (--logs) receives the stack's container logs before cleanup.
    """
    py = str(venv_python() if venv_python().exists() else Path(sys.executable))
    env_file = ROOT / "deploy/.env"
    if not env_file.exists():
        code = run([py, "deploy/generate_env.py"], env=environment())
        if code:
            return code
    base = [ctr(), "compose", "-f", "deploy/compose.yml", "--env-file", str(env_file)]
    try:
        code = run(base + ["up", "--build", "--wait"])
        if code:
            return code
        return run(base + ["--profile", "test", "run", "--rm", "smoke"])
    finally:
        save_logs(base, os.environ.copy(), "docker-node-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), logs_dir)
        report_phase("cleanup")
        if not keep:
            run(base + ["--profile", "test", "down", "--volumes"])
        else:
            print("Stack left running. Stop it with: docker compose -f deploy/compose.yml --env-file deploy/.env --profile test down", flush=True)


MULTI_COMPOSE = ["-f", str(ROOT / "deploy/compose.yml"), "-f", str(ROOT / "deploy/compose.multi.yml")]
# The phases of deploy/smoke_multi.py, in the order docker_multi runs them.
MULTI_PHASES = ("both", "b-ollama-down", "b-node-down", "b-back", "overload", "three-nodes")
NEGATIVE_COMPOSE = ["-f", str(ROOT / "deploy/compose.yml"), "-f", str(ROOT / "deploy/compose.negative.yml")]
RESTART_COMPOSE = ["-f", str(ROOT / "deploy/compose.yml"), "-f", str(ROOT / "deploy/compose.restart.yml")]
# The gateway's node-signing key on its volume, as the keytool service mounts it (deploy/compose.restart.yml).
RESTART_GATEWAY_KEY = "/gw/gateway-node.key"
FEDERATION_COMPOSE = ["-f", str(ROOT / "deploy/compose.yml"), "-f", str(ROOT / "deploy/compose.federation.yml")]
# The phases of deploy/smoke_federation.py after "setup", in the order docker_federation runs them.
FEDERATION_PHASES = ("pending", "routed", "revoke")
# The Federation Hub site test (slice 7j): the federation stack plus deploy/compose.hub-site.yml.
HUB_SITE_COMPOSE = [*FEDERATION_COMPOSE, "-f", str(ROOT / "deploy/compose.hub-site.yml")]
# ADR-026 phase 3: the federation stack with the hub behind one NAT and the members behind another, joined only
# through a relay (docker-federation --via-reach).
FEDERATION_REACH_COMPOSE = [*FEDERATION_COMPOSE, "-f", str(ROOT / "deploy/compose.federation-reach.yml")]
# The services that make up the relay path, started with the hub.
FEDERATION_REACH_SERVICES = ["relay", "fed-router-a", "fed-router-b", "hub-ns", "hub-reach", "member-ns", "reach-egress"]
# The federation phases the site test runs before its own (both members approved, nothing revoked).
HUB_SITE_FED_PHASES = ("pending", "routed")
# Per-run secrets of the hub and of member B (member A uses the three of isolated_project).
FEDERATION_SECRETS = ("FED_HUB_ADMIN_KEY", "FED_HUB_SIGNING_KEY", "FED_B_ADMIN_KEY", "FED_B_ENROLL_TOKEN",
                      "FED_B_SIGNING_KEY")
# Variables that must not reach an isolated test project from the caller's environment.
ISOLATED_ENV_DROP = ("GATEWAY_ADMIN_KEY", "GATEWAY_ENROLL_TOKEN", "GATEWAY_SIGNING_KEY", "GATEWAY_NODE_REQUIRE_APPROVAL",
                     "NODE_LANG", "P2P_MODEL", "P2P_MODEL_B", "P2P_NODE_RAM_GB", "P2P_NODE_MAX_CPU_UTIL_PCT",
                     "GATEWAY_EXEC", "FED_HUB_KEY", "FED_HUB_REACH_ID", "SITE_ADMIN_KEY", *FEDERATION_SECRETS,
                     "COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_ENV_FILES", "COMPOSE_PROJECT_NAME")


def isolated_project(prefix: str, node_lang: str, extra: tuple[str, ...] = ()) -> tuple[str, Path, dict]:
    """Create a per-run Compose project for the mock-Ollama tests (docker-multi, docker-negative, ...).

    Returns (project name, private env file, environment for docker). The env file holds three fresh
    secrets (admin key, enrollment token, gateway signing key), plus one for each name in ``extra``
    (docker-federation: the hub's and member B's). The caller removes it after teardown.

    Security: random project name and secrets (``secrets``, CSPRNG); the file is owner-only before any
    secret byte is written (an ACL on Windows); the secrets and the file path are registered with the
    redactor so no report or saved log shows them (CWE-532); ambient credentials, model names and
    Compose overrides are removed from the environment so they cannot change the run (ISOLATED_ENV_DROP).
    """
    project = prefix + secrets.token_hex(6)
    fd, env_name = tempfile.mkstemp(prefix=project + "-", suffix=".env")
    env_file = Path(env_name)
    secrets_ = {k: secrets.token_urlsafe(32)
                for k in ("GATEWAY_ADMIN_KEY", "GATEWAY_ENROLL_TOKEN", "GATEWAY_SIGNING_KEY", *extra)}
    # SECURITY: none of these may appear in a report or saved log (CWE-532).
    for value in secrets_.values():
        REDACT.secret(value)
    REDACT.path(env_file, "<env-file>")
    if REPORT is not None:
        REPORT.fact("project", project)
        REPORT.fact("backend", "mock")
    try:
        # SECURITY: private before any secret byte is written (Windows needs an explicit ACL).
        secure_temp_file(env_file)
        with os.fdopen(fd, "w", encoding="ascii") as secret_file:
            secret_file.write("".join(f"{k}={v}\n" for k, v in secrets_.items()))
    except Exception:
        try:
            env_file.unlink(missing_ok=True)
        finally:
            raise
    env = os.environ.copy()
    # SECURITY: ambient credentials, model names and Compose overrides must not change this run.
    for key in ISOLATED_ENV_DROP:
        env.pop(key, None)
    env.update({"NODE_LANG": node_lang, "GATEWAY_NODE_REQUIRE_APPROVAL": "false"})
    return project, env_file, env


def isolated_teardown(base: list[str], env: dict, project: str, env_file: Path, profile: str,
                      logs_dir: Path | None, keep: bool, label: str) -> None:
    """Save logs, then remove the project (unless ``keep``) and its env file once ``down`` succeeded.

    Security: ``down --volumes --remove-orphans`` on this project only, so it never touches another stack;
    the env file is kept when ``down`` fails, because it is the only way to tear the project down.
    """
    save_logs(base, env, project, logs_dir)
    report_phase("cleanup")
    down = base + ["--profile", profile, "down", "--volumes", "--remove-orphans"]
    if not keep:
        if run(down, env=env) == 0:
            env_file.unlink(missing_ok=True)
        else:
            # Keep the only credentials that can tear the project down, and say how.
            print("WARNING: Docker cleanup failed; private env file retained:", file=sys.stderr, flush=True)
            print(" ".join(map(str, down)), file=sys.stderr, flush=True)
    else:
        print(f"{label} left running. Credentials are in the private temp env file:", flush=True)
        print(str(env_file), flush=True)
        print("Stop it with:", flush=True)
        print(" ".join(map(str, down)), flush=True)


def run_capture(args: list[str], *, env=None, cwd=ROOT) -> tuple[int, list[str]]:
    """Like run(), but also return the command's output lines (printed as they arrive).

    Used where a later step needs a value the command prints (the multi-node smoke's PEER_B line).
    Output is bounded to the last 2000 lines kept in memory.
    """
    print("\n$ " + " ".join(map(str, args)), flush=True)
    started = time.monotonic()
    lines: list[str] = []
    with subprocess.Popen(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace") as proc:
        # stdout=PIPE always gives a pipe; an explicit check (not assert) also holds under python -O.
        if proc.stdout is None:
            raise RuntimeError("no output pipe from " + str(args[0]))
        for line in proc.stdout:
            print(line, end="", flush=True)
            lines.append(line.rstrip("\n"))
            del lines[:-2000]
        code = proc.wait()
    if REPORT is not None:
        REPORT.step(args, code, time.monotonic() - started)
    return code, lines


def docker_multi(keep: bool, node_lang: str = "python", logs_dir: Path | None = None,
                 build: bool = True) -> int:
    """Run the multi-node test: two nodes, each with its own mock Ollama (docs/commands/p2p-docker-multi.md).

    deploy/compose.yml + deploy/compose.multi.yml: node A serves model A, node B serves models A and B.
    deploy/smoke_multi.py runs once per phase while this function changes the stack in between:
    both nodes up; node B's Ollama stopped; node B stopped; node B started again. ``node_lang``
    picks the image of both nodes (NODE_LANGS). ``build`` False uses the p2p-ai/* images already on
    the host (--no-build). Returns the first failing step's exit code, 0 when every phase passes.

    Security: per-run project name, secrets and env file (owner-only, removed after a clean
    teardown, never printed); ambient credentials and Compose overrides are removed from the
    environment; the gateway publishes no host port (compose.multi.yml), so the run cannot touch a
    stack already on the host; node B's peer id from the first phase is checked against an
    allow-list before it is passed on (CWE-20).
    """
    # SECURITY: allow-list; the value becomes part of an image tag and a Dockerfile path (CWE-22, CWE-73).
    if node_lang not in NODE_LANGS:
        print("Invalid node language. Use one of: " + ", ".join(NODE_LANGS), file=sys.stderr)
        return 2
    project, env_file, env = isolated_project("p2p-ai-multi-", node_lang)
    print(f"Isolated multi-node Docker project: {project} (node language: {node_lang})", flush=True)

    base = [ctr(), "compose", "-p", project, *MULTI_COMPOSE, "--env-file", str(env_file)]
    smoke = base + ["--profile", "test-multi", "run", "--rm", "--no-deps"]
    services = ["gateway", "mock-ollama", "mock-ollama-b", "node", "node-b", "smoke-multi"]
    try:
        code = run(base + ["--profile", "test-multi", "config", "--quiet"], env=env)
        if code:
            return code
        if build:
            code = run(base + ["--profile", "test-multi", "build"], env=env)
            if code:
                return code
        code = run(base + ["up", "--no-build", "--wait", "--wait-timeout", "180", "-d"], env=env)
        if code:
            run(base + ["logs", "--tail=100"] + services[:-1], env=env)
            return code

        def phase(name: str, extra: list[str] | None = None) -> tuple[int, list[str]]:
            report_phase("test")
            got = run_capture(smoke + ["-e", "SMOKE_PHASE=" + name] + (extra or []) + ["smoke-multi"], env=env)
            if got[0]:
                run(base + ["logs", "--tail=60"] + services[:-1], env=env)
            return got

        code, lines = phase("both")
        if code:
            return code
        # SECURITY: only exactly 6 lowercase hex characters are passed on (CWE-20).
        peers = [m.group(1) for m in (re.fullmatch(r"PEER_B=([0-9a-f]{6})", ln.strip()) for ln in lines) if m]
        if not peers:
            print("ERROR: the first phase did not print node B's PEER_B line", file=sys.stderr, flush=True)
            return 1
        # Node B's provider goes away; node B stays attached.
        code = run(base + ["stop", "mock-ollama-b"], env=env)
        if code:
            return code
        code, _ = phase("b-ollama-down")
        if code:
            return code
        code = run(base + ["up", "--no-build", "--no-deps", "--wait", "--wait-timeout", "90", "-d", "mock-ollama-b"], env=env)
        if code:
            return code
        # Node B itself goes away.
        code = run(base + ["stop", "node-b"], env=env)
        if code:
            return code
        code, _ = phase("b-node-down")
        if code:
            return code
        # Node B comes back with the identity key on its volume.
        code = run(base + ["up", "--no-build", "--no-deps", "--wait", "--wait-timeout", "90", "-d", "node-b"], env=env)
        if code:
            return code
        code, _ = phase("b-back", ["-e", "SMOKE_PEER_B=" + peers[-1]])
        if code:
            return code
        # PRC-B-04: node B at its in-flight limit (GATEWAY_NODE_MAX_INFLIGHT=1 in compose.multi.yml).
        code, _ = phase("overload")
        if code:
            return code
        # PRC-B-04: a third node, started only now (compose profile multi3) so the phases above saw two nodes.
        code = run(base + ["--profile", "multi3", "up", "--no-build", "--no-deps", "--wait", "--wait-timeout", "120", "-d",
                           "mock-ollama-c", "node-c"], env=env)
        if code:
            run(base + ["--profile", "multi3", "logs", "--tail=100", "node-c", "mock-ollama-c"], env=env)
            return code
        code, _ = phase("three-nodes")
        return code
    finally:
        # "--profile multi3" so a node C started for the last phase is removed with its volume (PRC-B-04).
        isolated_teardown(base + ["--profile", "multi3"], env, project, env_file, "test-multi", logs_dir, keep,
                          "Multi-node stack")


# Settings of the self-training Docker test (docker_selftrain). Fixed values, not secrets.
SELFTRAIN_ENV = {
    "GATEWAY_SELF_TRAINING": "true",
    # Both nodes opt in through the container environment (deploy/node-native-entrypoint.sh allow-lists each value).
    "P2P_NODE_SELF_TRAINING": "1",
    "P2P_NODE_SELF_TRAINING_IDLE_AFTER_S": "60",
    # A container has no battery reading and the GPU belongs to the (mock) Ollama container, so these two rules are
    # relaxed for this test stack only (documented node settings; the idle gate, settling and caps stay on).
    "P2P_NODE_SELF_TRAINING_NEVER_ON_BATTERY": "0",
    "P2P_NODE_SELF_TRAINING_ALLOW_GPU_WITH_LOADED_MODELS": "1",
}


def docker_selftrain(keep: bool, node_lang: str = "python", logs_dir: Path | None = None,
                     build: bool = True) -> int:
    """Run the self-training Docker test (docs/commands/p2p-docker-selftrain.md, ADR-023).

    The two-node stack of docker_multi (deploy/compose.yml + deploy/compose.multi.yml, mock Ollamas, no host port)
    with GATEWAY_SELF_TRAINING=true and both node containers opted in through P2P_NODE_SELF_TRAINING=1
    (SELFTRAIN_ENV). deploy/smoke_selftrain.py then waits for the idle evaluation jobs and checks the score rows, the
    mocks' generation counts and the admin pause switch. ``node_lang`` picks both nodes' image (NODE_LANGS).
    ``build`` False uses the p2p-ai/* images already on the host (--no-build). Returns the smoke's exit code.

    Security: as docker_multi (per-run project, secrets and owner-only env file, no host port, ambient credentials
    dropped); the extra settings are fixed values from SELFTRAIN_ENV, never taken from the caller's environment.
    """
    # SECURITY: allow-list; the value becomes part of an image tag and a Dockerfile path (CWE-22, CWE-73).
    if node_lang not in NODE_LANGS:
        print("Invalid node language. Use one of: " + ", ".join(NODE_LANGS), file=sys.stderr)
        return 2
    project, env_file, env = isolated_project("p2p-ai-selftrain-", node_lang)
    env.update(SELFTRAIN_ENV)
    print(f"Isolated self-training Docker project: {project} (node language: {node_lang})", flush=True)
    base = [ctr(), "compose", "-p", project, *MULTI_COMPOSE, "--env-file", str(env_file)]
    smoke = base + ["--profile", "test-multi", "run", "--rm", "--no-deps"]
    services = ["gateway", "mock-ollama", "mock-ollama-b", "node", "node-b"]
    try:
        code = run(base + ["--profile", "test-multi", "config", "--quiet"], env=env)
        if code:
            return code
        if build:
            code = run(base + ["--profile", "test-multi", "build"], env=env)
            if code:
                return code
        code = run(base + ["up", "--no-build", "--wait", "--wait-timeout", "180", "-d"], env=env)
        if code:
            run(base + ["logs", "--tail=100"] + services, env=env)
            return code
        report_phase("test")
        code = run(smoke + ["smoke-multi", "python", "smoke_selftrain.py"], env=env)
        if code:
            run(base + ["logs", "--tail=60"] + services, env=env)
        return code
    finally:
        isolated_teardown(base, env, project, env_file, "test-multi", logs_dir, keep, "Self-training stack")


def docker_hub_site(keep: bool, node_lang: str = "python", logs_dir: Path | None = None,
                    build: bool = True) -> int:
    """Run the Federation Hub site test (docs/commands/p2p-docker-hub-site.md, platform roadmap slice 7j).

    The federation stack of docker_federation plus deploy/compose.hub-site.yml: the site (deploy/Dockerfile.site)
    reads the hub with a monitor key, changes clusters with the hub admin key and sends project chats to the
    hub's pool with a user key. Order: as docker_federation up to the hub's key; then site-setup makes the site's
    hub keys; everything starts; the federation phases pending and routed approve and check both members; the
    site phase of deploy/smoke_hub_site.py checks the site. Returns the first failing step's exit code.

    Security: as docker_federation, with one more per-run secret (the site's admin key, SITE_ADMIN_KEY).
    """
    return _federation_run(keep, node_lang, logs_dir, build, site=True)


def docker_federation(keep: bool, node_lang: str = "python", logs_dir: Path | None = None,
                      build: bool = True, via_reach: bool = False) -> int:
    """Run the federation test (docs/commands/p2p-docker-federation.md): a hub and two member gateways.

    deploy/compose.yml + deploy/compose.federation.yml. Order: fed-init makes the run's CA and the hub's
    TLS certificate; the hub starts; fed-setup issues one member token per member and prints the hub's
    command key, which this function adds to the env file; the members, their nodes and mock Ollamas
    start; deploy/smoke_federation.py runs the phases pending, routed and revoke; the hub is restarted;
    the last phase checks that approvals and the revocation survived. ``node_lang`` picks both nodes'
    image (NODE_LANGS). ``build`` False uses the p2p-ai/* images already on the host (--no-build).
    Returns the first failing step's exit code, 0 when every phase passes.

    Security: as docker_multi (per-run project, secrets and owner-only env file, no host port, ambient
    credentials dropped). The hub key read from fed-setup's output is public information, but it is
    still checked to be exactly 64 lowercase hex before it is written to the env file, so the output of
    a container can never add another line or variable to it (CWE-20, CWE-93).

    ``via_reach`` (ADR-026 phase 3) adds deploy/compose.federation-reach.yml: the hub behind one NAT, both members
    behind another, every member link through a relay (p2preach) via the members' GATEWAY_FEDERATION_PROXY. The
    hub's reach id that reach-keygen prints is checked to be exactly 40 lowercase hex before it reaches the env file
    (CWE-20, CWE-93); after the phases the relay's and agents' logs must show the hub registered and members dialed
    through it, and must hold no address of the test networks (CWE-532).
    """
    return _federation_run(keep, node_lang, logs_dir, build, site=False, via_reach=via_reach)


def _federation_run(keep: bool, node_lang: str, logs_dir: Path | None, build: bool, site: bool,
                    via_reach: bool = False) -> int:
    """The federation test steps; ``site`` adds the Federation Hub site (docker_hub_site)."""
    # SECURITY: allow-list; the value becomes part of an image tag and a Dockerfile path (CWE-22, CWE-73).
    if node_lang not in NODE_LANGS:
        print("Invalid node language. Use one of: " + ", ".join(NODE_LANGS), file=sys.stderr)
        return 2
    extra = (*FEDERATION_SECRETS, "SITE_ADMIN_KEY") if site else FEDERATION_SECRETS
    project, env_file, env = isolated_project("p2p-ai-hubsite-" if site else "p2p-ai-fed-", node_lang, extra)
    env["GATEWAY_EXEC"] = "off"
    label = "Federation Hub site" if site else ("federation (through a relay)" if via_reach else "federation")
    print(f"Isolated {label} Docker project: {project} (node language: {node_lang})", flush=True)

    files = HUB_SITE_COMPOSE if site else (FEDERATION_REACH_COMPOSE if via_reach else FEDERATION_COMPOSE)
    base = [ctr(), "compose", "-p", project, *files, "--env-file", str(env_file)]
    test = base + ["--profile", "test-fed"]
    one_shot = test + ["run", "--rm", "--no-deps"]
    services = ["hub", "gateway", "gateway-b", "node", "node-b", "mock-ollama", "mock-ollama-b"] + (["site"] if site else [])
    if via_reach:
        services += FEDERATION_REACH_SERVICES
    try:
        code = run(test + ["config", "--quiet"], env=env)
        if code:
            return code
        if build:
            code = run(test + ["build"], env=env)
            if code:
                return code
        report_phase("test")
        reach_id = ""
        if via_reach:
            # The hub's reach key (no network, owner-only, its own volume); its id names the hub behind NAT.
            code, lines = run_capture(one_shot + ["reach-keygen"], env=env)
            if code:
                return code
            # SECURITY: only exactly 40 lowercase hex characters are passed on (CWE-20, CWE-93).
            # keygen prints "<id> <id>.reach.p2p-ai.invalid"; the whole line must have that form.
            ids = [m.group(1) for m in (re.fullmatch(r"([0-9a-f]{40})(?: [0-9a-f]{40}\.reach\.p2p-ai\.invalid)?", ln.strip())
                                        for ln in lines) if m]
            if len(ids) != 1:
                print("ERROR: reach-keygen did not print exactly one reach id", file=sys.stderr, flush=True)
                return 1
            reach_id = ids[0]
            with open(env_file, "a", encoding="ascii") as f:
                f.write("FED_HUB_REACH_ID=" + reach_id + "\n")
            code = run(one_shot + ["reach-tls-init"], env=env)
            if code:
                return code
        code = run(one_shot + ["fed-init"], env=env)
        if code:
            return code
        code = run(base + ["up", "--no-build", "--no-deps", "-d", *(FEDERATION_REACH_SERVICES if via_reach else []), "hub"], env=env)
        if code:
            return code
        code, lines = run_capture(one_shot + ["fed-setup"], env=env)
        if code:
            run(base + ["logs", "--tail=60", "hub"], env=env)
            return code
        # SECURITY: only exactly 64 lowercase hex characters are passed on (CWE-20, CWE-93).
        keys = [m.group(1) for m in (re.fullmatch(r"FED_HUB_KEY=([0-9a-f]{64})", ln.strip()) for ln in lines) if m]
        if len(keys) != 1:
            print("ERROR: fed-setup did not print exactly one FED_HUB_KEY line", file=sys.stderr, flush=True)
            return 1
        with open(env_file, "a", encoding="ascii") as f:
            f.write("FED_HUB_KEY=" + keys[0] + "\n")
        if site:
            # The site's hub keys must exist before the site starts (it refuses missing key files).
            code = run(one_shot + ["site-setup"], env=env)
            if code:
                run(base + ["logs", "--tail=60", "hub"], env=env)
                return code
        code = run(base + ["up", "--no-build", "--wait", "--wait-timeout", "180", "-d"], env=env)
        if code:
            run(base + ["logs", "--tail=100"] + services, env=env)
            return code

        def phase(name: str) -> int:
            report_phase("test")
            got = run(one_shot + ["-e", "SMOKE_PHASE=" + name, "smoke-fed"], env=env)
            if got:
                run(base + ["logs", "--tail=60"] + services, env=env)
            return got

        for name in HUB_SITE_FED_PHASES if site else FEDERATION_PHASES:
            code = phase(name)
            if code:
                return code
        if site:
            report_phase("test")
            code = run(one_shot + ["smoke-site"], env=env)
            if code:
                run(base + ["logs", "--tail=60"] + services, env=env)
            return code
        # The hub restarts with its key and members file on its volume; members reconnect by themselves.
        code = run(base + ["restart", "hub"], env=env)
        if code:
            return code
        code = phase("restart")
        if code or not via_reach:
            return code
        return _federation_reach_checks(base, env, reach_id)
    finally:
        isolated_teardown(base, env, project, env_file, "test-fed", logs_dir, keep,
                          "Federation Hub site stack" if site else "Federation stack")


def _federation_reach_checks(base: list[str], env: dict, reach_id: str) -> int:
    """After docker-federation --via-reach: the logs must show the relay path was used, and no test address.

    Checks: the relay saw the hub's agent register (kind=register gateway=<id> outcome=ok); the members' sidecar
    carried a tunnel to the hub's relay name (egress kind=relay ... outcome=ok); the relay carried a dial to the hub. The phases have
    already proven federation works; these prove which path carried it. Returns 0 or 1.

    Security: the logs of the agents, the relay and the member gateways must hold none of the test networks'
    addresses (CWE-532, CWE-200: candidates and peer addresses are never logged). The hub's own request log is not
    checked: it records each client's address by design (audit, NIST AU-3), and its clients here are the operator's
    tools on the hub's LAN.
    """
    report_phase("test")

    def logs(svc: str) -> str:
        r = subprocess.run(base + ["logs", "--no-color", svc], env=env, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=120)
        return r.stdout + r.stderr

    relay, sidecar, agent = logs("relay"), logs("reach-egress"), logs("hub-reach")
    # The hub's request log records client_ip on purpose (audit, NIST AU-3), so it is left out; the member gateways
    # are checked because nothing of the relay path may surface in their logs.
    gateways = logs("gateway") + logs("gateway-b")
    checks = [
        (f"kind=register gateway={reach_id} outcome=ok" in relay, "the hub's agent registered at the relay"),
        (re.search(rf"egress kind=relay target={reach_id}\.reach\.p2p-ai\.invalid:8443 outcome=ok", sidecar) is not None,
         "the members' sidecar carried a hub link to the hub's relay name"),
        (f"kind=dial gateway={reach_id} outcome=ok" in relay, "the relay carried a member link to the hub (a finished one; the hub restart closes them)"),
        (re.search(r"10\.82\.|198\.18\.1\.", relay + sidecar + agent + gateways) is None,
         "no test network address in the logs of the relay, the agents or the member gateways"),
    ]
    failed = 0
    for ok, text in checks:
        print(f"{'PASS' if ok else 'FAIL'}: [via-reach] {text}", flush=True)
        failed += 0 if ok else 1
    # Informational: whether the background punch moved new links onto a direct QUIC path (cone NATs: expected).
    punched = f"kind=punch gateway={reach_id} outcome=ok" in sidecar
    print(f"via-reach: hole punch to the hub {'succeeded (QUIC path)' if punched else 'not seen (relay path only)'}", flush=True)
    return 1 if failed else 0


def docker_negative(keep: bool, node_lang: str = "python", logs_dir: Path | None = None,
                    build: bool = True) -> int:
    """Run the negative test (docs/commands/p2p-docker-negative.md): forged commands, rogue nodes, a stale node.

    deploy/compose.yml + deploy/compose.negative.yml: the node of language ``node_lang`` attaches to the
    test-only rogue gateway, which sends it forged and disallowed commands; deploy/smoke_negative.py then
    checks the rogue's report, attacks the real gateway's node port as a rogue node, and checks that a
    stale node fails fast. ``build`` False uses the p2p-ai/* images already on the host (--no-build).
    Returns the first failing step's exit code, 0 when every check passes.

    Security: as docker_multi (isolated_project, isolated_teardown); no host port is published.
    """
    # SECURITY: allow-list; the value becomes part of an image tag and a Dockerfile path (CWE-22, CWE-73).
    if node_lang not in NODE_LANGS:
        print("Invalid node language. Use one of: " + ", ".join(NODE_LANGS), file=sys.stderr)
        return 2
    project, env_file, env = isolated_project("p2p-ai-neg-", node_lang)
    print(f"Isolated negative-test Docker project: {project} (node language: {node_lang})", flush=True)
    base = [ctr(), "compose", "-p", project, *NEGATIVE_COMPOSE, "--env-file", str(env_file)]
    services = ["gateway", "mock-ollama", "rogue-gateway", "node"]
    try:
        code = run(base + ["--profile", "test-negative", "config", "--quiet"], env=env)
        if code:
            return code
        if build:
            code = run(base + ["--profile", "test-negative", "build"], env=env)
            if code:
                return code
        code = run(base + ["up", "--no-build", "--wait", "--wait-timeout", "180", "-d"], env=env)
        if code:
            run(base + ["logs", "--tail=100"] + services, env=env)
            return code
        report_phase("test")
        # --no-deps: the smoke must not restart or recreate anything the stack already runs.
        code = run(base + ["--profile", "test-negative", "run", "--rm", "--no-deps", "smoke-negative"], env=env)
        if code:
            run(base + ["logs", "--tail=100"] + services, env=env)
        return code
    finally:
        isolated_teardown(base, env, project, env_file, "test-negative", logs_dir, keep, "Negative-test stack")


def docker_restart(keep: bool, node_lang: str = "python", logs_dir: Path | None = None,
                   build: bool = True) -> int:
    """Run the restart and key-rotation test (docs/commands/p2p-docker-restart.md).

    deploy/compose.yml + deploy/compose.restart.yml: one gateway (API keys kept in GATEWAY_STATE_FILE), one
    node of language ``node_lang`` and its mock Ollama. deploy/smoke_restart.py runs once per phase while
    this function changes the stack in between:

      before               nothing changed yet; prints the node's PEER= suffix
      gateway-restarted    gateway stopped and started with its volumes
      gateway-key-rotated  gateway stopped, its node-signing key deleted, gateway started (new key)
      node-restarted       node stopped and started (reads the new gateway key, keeps its identity)
      node-key-rotated     node stopped, its identity key deleted, node started (new peer)

    ``build`` False uses the p2p-ai/* images already on the host (--no-build). Returns the first failing
    step's exit code, 0 when every phase passes.

    Security: as docker_multi (isolated_project, isolated_teardown); no host port is published. The key
    files the keytool removes are fixed paths, the node's built from the allow-listed language
    (CWE-22, CWE-73); the peer suffix from the first phase is allow-list checked before it is passed on
    (CWE-20). A missing key file fails the step (``rm`` without -f), so a rotation is never assumed.
    """
    # SECURITY: allow-list; the value becomes part of an image tag, a Dockerfile path and a key path (CWE-22, CWE-73).
    if node_lang not in NODE_LANGS:
        print("Invalid node language. Use one of: " + ", ".join(NODE_LANGS), file=sys.stderr)
        return 2
    project, env_file, env = isolated_project("p2p-ai-restart-", node_lang)
    print(f"Isolated restart-test Docker project: {project} (node language: {node_lang})", flush=True)
    base = [ctr(), "compose", "-p", project, *RESTART_COMPOSE, "--env-file", str(env_file)]
    # --no-deps: a one-shot container must never start or recreate a service this test stopped on purpose.
    tool = base + ["--profile", "test-restart", "run", "--rm", "--no-deps"]
    services = ["gateway", "mock-ollama", "node"]
    node_key = f"/node/node-{node_lang}.key"
    try:
        code = run(base + ["--profile", "test-restart", "config", "--quiet"], env=env)
        if code:
            return code
        if build:
            code = run(base + ["--profile", "test-restart", "build"], env=env)
            if code:
                return code
        code = run(base + ["up", "--no-build", "--wait", "--wait-timeout", "180", "-d"], env=env)
        if code:
            run(base + ["logs", "--tail=100"] + services, env=env)
            return code

        def phase(name: str, peer: str = "") -> tuple[int, list[str]]:
            report_phase("test")
            extra = ["-e", "SMOKE_PEER=" + peer] if peer else []
            got = run_capture(tool + ["-e", "SMOKE_PHASE=" + name] + extra + ["smoke-restart"], env=env)
            if got[0]:
                run(base + ["logs", "--tail=80"] + services, env=env)
            return got

        def restart(service: str, key_file: str = "") -> int:
            """Stop ``service``, optionally delete one of its key files, and start it again."""
            # `stop` sends SIGTERM: the gateway saves its state file before it exits.
            step = run(base + ["stop", service], env=env)
            if step == 0 and key_file:
                step = run(tool + ["keytool", key_file], env=env)
            if step == 0:
                step = run(base + ["up", "--no-build", "--no-deps", "--wait", "--wait-timeout", "90", "-d", service],
                           env=env)
            return step

        code, lines = phase("before")
        if code:
            return code
        # SECURITY: only exactly 6 lowercase hex characters are passed on (CWE-20).
        peers = [m.group(1) for m in (re.fullmatch(r"PEER=([0-9a-f]{6})", ln.strip()) for ln in lines) if m]
        if not peers:
            print("ERROR: the first phase did not print the node's PEER line", file=sys.stderr, flush=True)
            return 1
        steps = (("gateway", "", "gateway-restarted"), ("gateway", RESTART_GATEWAY_KEY, "gateway-key-rotated"),
                 ("node", "", "node-restarted"), ("node", node_key, "node-key-rotated"))
        for service, key_file, name in steps:
            code = restart(service, key_file)
            if code:
                return code
            code, _ = phase(name, peers[-1])
            if code:
                return code
        return 0
    finally:
        isolated_teardown(base, env, project, env_file, "test-restart", logs_dir, keep, "Restart-test stack")


# Most requests of each kind --latency-baseline may send (docs/commands/latency-baseline.md).
# --- docker-p2p options: models without a download, the e2e_check stage and the browser stage ----

# SECURITY: one path part of an Ollama model name (registry host, namespace, model, tag). It cannot start
# with "." so ".." and hidden names are refused before a name becomes a path (CWE-22).
MODEL_PART_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
BLOB_DIGEST_RE = re.compile(r"sha256:([0-9a-f]{64})")
MAX_MANIFEST_BYTES = 1 << 20


def default_models_dir() -> Path:
    """Return the local Ollama models folder: ``OLLAMA_MODELS`` if set, else ``~/.ollama/models``."""
    configured = os.environ.get("OLLAMA_MODELS", "").strip()
    return Path(configured) if configured else Path.home() / ".ollama" / "models"


# Where Ollama keeps manifests, newest layout first. Ollama 0.40.x on Windows writes
# manifests-v2/ollama.com/<namespace>/<name>/<tag> (PC run 2026-12-12); older versions and the stack's
# own Ollama use manifests/registry.ollama.ai/... . Fixed names, never taken from input (CWE-22).
MANIFEST_ROOTS = ("manifests-v2", "manifests")
DEFAULT_REGISTRY_HOSTS = ("ollama.com", "registry.ollama.ai")
# The layout the copy writes into the run's volume: the one the stack's Ollama is known to read.
SEED_MANIFEST_ROOT = "manifests"
SEED_REGISTRY_HOST = "registry.ollama.ai"


def model_manifest_files(models_dir: Path, model: str) -> tuple[str, str, list[str], str]:
    """Find ``model`` in an Ollama models folder and list what has to be copied.

    ``model`` is ``name[:tag]`` as Ollama takes it (``granite4:3b``, ``user/model:tag``,
    ``host/ns/model:tag``). Returns ``(manifest_dir, tag, blob_files, source_manifest)``: the folder the
    manifest goes to in the run's volume, relative to ``manifests/`` (always the registry.ollama.ai layout
    for a default-host name), its tag (file name), the ``sha256-<hex>`` blob files the manifest names, and
    the manifest's path relative to ``models_dir`` where it was found. Both layouts are searched:
    ``manifests-v2/ollama.com/...`` (Ollama 0.40 and newer) and ``manifests/registry.ollama.ai/...``.
    Raises ValueError with a plain message when the model is missing or the folder looks wrong.

    Security: every name part is allow-listed (no "..", no separators; CWE-22); the folder and host names
    searched are fixed constants; the manifest is read with a size cap (CWE-400) and must be a regular
    file, not a symbolic link (CWE-59), except a ``manifests-v2`` link that resolves directly into
    ``blobs/sha256-<hex>`` and whose bytes hash to that name (how Ollama 0.40+ stores it on Linux); every digest must be ``sha256:<64 hex>``. The blobs' contents are
    checked against those digests inside the copy container, after the copy, so a file changed between
    this check and the copy is still caught (CWE-367, NIST SI-7).
    """
    name, _, tag = model.partition(":")
    tag = tag or "latest"
    parts = name.split("/")
    explicit_host = len(parts) == 3
    if len(parts) == 1:
        parts = ["library"] + parts
    if len(parts) == 2:
        parts = [SEED_REGISTRY_HOST] + parts
    if len(parts) != 3 or not all(MODEL_PART_RE.fullmatch(x) for x in parts + [tag]):
        raise ValueError(f"model name {model!r} is not an Ollama name this runner can copy")
    hosts = (parts[0],) if explicit_host else DEFAULT_REGISTRY_HOSTS
    tried = []
    manifest = info = None
    for root in MANIFEST_ROOTS:
        for host in hosts:
            rel = Path(root, host, parts[1], parts[2], tag)
            tried.append(rel.as_posix())
            try:
                info = (models_dir / rel).lstat()
            except OSError:
                continue
            manifest = models_dir / rel
            break
        if manifest is not None:
            break
    if manifest is None or info is None:
        raise ValueError(f"{model} is not in {models_dir} (looked for {', '.join(tried)}); "
                         "pull it there first or drop --no-pull")
    expect_sha256 = None
    if stat.S_ISLNK(info.st_mode) and manifest.relative_to(models_dir).parts[0] == "manifests-v2":
        # Ollama 0.40+ on Linux stores a manifests-v2 entry as a symbolic link to the manifest's own blob
        # (`../../../../blobs/sha256-<hex>`; cloud replay 2026-12-19). SECURITY (CWE-59, CWE-22): only a link
        # that resolves to a regular, sha256-named file directly inside this folder's blobs/ is followed, and
        # the manifest's bytes must hash to that name (NIST SI-7); every other link is still refused below.
        try:
            target = manifest.resolve(strict=True)
            blobs_dir = (models_dir / "blobs").resolve(strict=True)
        except (OSError, RuntimeError):
            target = blobs_dir = None
        found_blob = re.fullmatch(r"sha256-([0-9a-f]{64})", target.name) if target is not None else None
        if target is not None and target.parent == blobs_dir and found_blob:
            manifest = target
            info = target.lstat()
            expect_sha256 = found_blob.group(1)
    source_manifest = manifest.relative_to(models_dir.resolve() if expect_sha256 else models_dir).as_posix()
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_MANIFEST_BYTES:
        raise ValueError(f"the manifest of {model} is not a regular file of at most 1 MiB")
    try:
        raw = manifest.read_bytes()
    except OSError:
        raise ValueError(f"the manifest of {model} is not an Ollama manifest") from None
    if expect_sha256 is not None and hashlib.sha256(raw).hexdigest() != expect_sha256:
        raise ValueError(f"the manifest of {model} does not match its blob name")
    try:
        data = json.loads(raw)
        digests = [data["config"]["digest"]] + [layer["digest"] for layer in data["layers"]]
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError(f"the manifest of {model} is not an Ollama manifest") from None
    blobs = []
    for digest in digests:
        found = BLOB_DIGEST_RE.fullmatch(str(digest))
        if not found:
            raise ValueError(f"the manifest of {model} names a digest that is not sha256")
        blob = "sha256-" + found.group(1)
        try:
            blob_info = (models_dir / "blobs" / blob).lstat()
        except OSError:
            raise ValueError(f"{model}: blob {blob} is missing from {models_dir / 'blobs'}") from None
        if not stat.S_ISREG(blob_info.st_mode):
            raise ValueError(f"{model}: blob {blob} is not a regular file")
        if blob not in blobs:
            blobs.append(blob)
    return "/".join(parts), tag, blobs, source_manifest


# The copy script run inside the throw-away copy container. Fixed text; the paths arrive as separate
# arguments ($1, $2, then the blob names), never through a shell string built here (CWE-78).
SEED_SCRIPT = (
    'set -eu; dir="$1"; tag="$2"; src="$3"; shift 3; '
    'mkdir -p "/dst/models/blobs" "/dst/models/manifests/$dir"; '
    'for b in "$@"; do cp "/seed/blobs/$b" "/dst/models/blobs/$b.part"; '
    'printf "%s  %s\\n" "${b#sha256-}" "/dst/models/blobs/$b.part" | sha256sum -c --quiet -; '
    'mv "/dst/models/blobs/$b.part" "/dst/models/blobs/$b"; done; '
    'cp "/seed/$src" "/dst/models/manifests/$dir/$tag"'
)


def seed_model(base: list[str], env: dict, project: str, models_dir: Path, model: str) -> int:
    """Copy ``model`` from a local Ollama models folder into this run's ``p2p-ollama`` volume (``--no-pull``).

    The copy runs in a throw-away container of the very image ``p2p-ollama`` runs (no pull), with no
    network, no capabilities, no new privileges and a read-only root; the models folder is mounted
    read-only. Each blob is checked against its SHA-256 name before it is put in place, so a damaged or
    changed file never reaches Ollama (NIST SI-7, CWE-494). Returns 0 on success.
    """
    try:
        manifest_dir, tag, blobs, source_manifest = model_manifest_files(models_dir, model)
    except ValueError as exc:
        print("--no-pull: " + str(exc), file=sys.stderr, flush=True)
        return 2
    container = tool_output(base + ["ps", "-q", "p2p-ollama"], env=env, timeout=60) or ""
    image = tool_output(["docker", "inspect", "-f", "{{.Image}}", container.strip()], env=env,
                        timeout=60) if container.strip() else ""
    volume = tool_output(["docker", "volume", "ls", "-q",
                          "--filter", "label=com.docker.compose.project=" + project,
                          "--filter", "label=com.docker.compose.volume=p2p_ollama_data"], env=env, timeout=60)
    image, volume = (image or "").strip(), (volume or "").strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", volume):
        print("--no-pull: cannot find the run's p2p-ollama image or volume", file=sys.stderr, flush=True)
        return 2
    print(f"Copying {model} ({len(blobs)} files) from the local models folder instead of downloading it", flush=True)
    code = run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges:true", "--read-only",
                "--mount", f"type=bind,src={models_dir},dst=/seed,readonly",
                "--mount", f"type=volume,src={volume},dst=/dst",
                "--entrypoint", "sh", image, "-c", SEED_SCRIPT, "sh", manifest_dir, tag, source_manifest, *blobs], env=env)
    if code:
        return code
    # Load it once, as p2p-model-init does after a pull, so the first test request does not wait for it.
    return run(base + ["exec", "-T", "p2p-ollama", "ollama", "run", model, "Reply with exactly: ready"], env=env)


def port_open(host: str, port_number: int) -> bool:
    """Return True when something accepts TCP connections on ``host:port_number`` (a 1 s probe)."""
    try:
        with socket.create_connection((host, port_number), timeout=1):
            return True
    except OSError:
        return False


def browser_stage(env: dict, web_port: str, model: str, web_admin_email: str, web_admin_password: str,
                  chromium: Path | None) -> int:
    """Run the web app's Compose Playwright test (P2P-AI-Web/TypeScript/tests/compose) against this stack.

    A real Chromium signs in through the ingress, chats through the P2P route and checks that it cannot
    reach Ollama (docs/commands/p2p-docker-smoke.md, "Browser stage"). Needs ``npm ci`` in
    P2P-AI-Web/TypeScript first. Returns Playwright's exit code, or 2 when it cannot start.

    Security: the web admin's password reaches Playwright through its environment only, never argv
    (CWE-214); the environment is the runner's minus the run's other secrets. A host Ollama on 11434 is
    outside this stack, so when one answers there the host-port probes are left out and that is said.
    """
    web_dir = ROOT / "P2P-AI-Web" / "TypeScript"
    npx = shutil.which("npx")
    if not npx or not (web_dir / "node_modules" / "@playwright" / "test").is_dir():
        print("--browser needs Node.js and `npm ci` in P2P-AI-Web/TypeScript", file=sys.stderr, flush=True)
        return 2
    probes = ["http://p2p-ollama:11434/api/tags", "http://ollama:11434/api/tags"]
    if port_open("127.0.0.1", 11434):
        print("INFO: something on this host answers on 127.0.0.1:11434 (a host Ollama, not this stack); "
              "the browser stage does not probe that port", flush=True)
    else:
        probes += ["http://127.0.0.1:11434/api/tags", "http://localhost:11434/api/tags"]
    pw_env = {k: v for k, v in env.items() if not k.startswith(("GATEWAY_", "WEB_"))}
    pw_env.update({
        "E2E_COMPOSE_WEB_URL": "http://127.0.0.1:" + web_port,
        "E2E_MODEL": model,
        "E2E_WEB_ADMIN_EMAIL": web_admin_email,
        "E2E_WEB_ADMIN_PASSWORD": web_admin_password,
        "E2E_OLLAMA_PROBES": ",".join(probes),
    })
    if chromium is not None:
        pw_env["PW_CHROMIUM_PATH"] = str(chromium)
    return run([npx, "playwright", "test"], env=pw_env, cwd=web_dir)


def e2e_check_stage(py: str, env: dict, admin_key: str, model: str) -> int:
    """Run scripts/e2e_check.py (the native matrix's API check) through the ingress of this stack.

    Security: the admin key goes through ``E2E_ADMIN_KEY`` in the child's environment, never argv (CWE-214).
    """
    check_env = env.copy()
    check_env["E2E_ADMIN_KEY"] = admin_key
    return run([py, str(ROOT / "scripts/e2e_check.py"),
                "--gateway", "http://127.0.0.1:" + env["P2P_GATEWAY_HOST_PORT"],
                "--model", model, "--min-nodes", "1"], env=check_env)


MAX_BASELINE_REQUESTS = 200


def latency_baseline(py: str, env: dict, admin_key: str, metrics_token: str, model: str, requests: int) -> int:
    """Run scripts/latency_baseline.py against the running docker-p2p stack; return its exit code.

    It sends ``requests`` streamed and ``requests`` non-streamed fixed chat requests through the
    ingress and records the gateway's latency histograms (latency stage 0). With --report the
    numbers become the report fact ``latency_baseline``.

    Security: the admin key and the run's metrics token reach the script only through its
    environment, never its command line (visible in process lists and saved in the report). The
    JSON output holds numbers only; its temporary file is owner-only and removed afterwards
    (CWE-532, CWE-377).
    """
    fd, out_name = tempfile.mkstemp(prefix="p2p-latency-", suffix=".json")
    os.close(fd)
    out = Path(out_name)
    REDACT.path(out, "<baseline-json>")
    try:
        secure_temp_file(out)
        script_env = env.copy()
        script_env.update({"GATEWAY_ADMIN_KEY": admin_key, "GATEWAY_METRICS_TOKEN": metrics_token})
        code = run([py, "-I", str(ROOT / "scripts/latency_baseline.py"),
                    "--gateway", "http://127.0.0.1:" + env["P2P_GATEWAY_HOST_PORT"],
                    "--model", model, "--requests", str(requests), "--out", str(out)], env=script_env)
        if REPORT is not None:
            try:
                if out.stat().st_size:
                    REPORT.fact("latency_baseline", json.loads(out.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                pass  # the step's exit code already records the failure
        return code
    finally:
        out.unlink(missing_ok=True)


# --- Opt-in GPU backend for docker-p2p (PRC-A-14; docs/features/docker-gpu-backend.md) -------------------------------
# SECURITY / safety: the GPU may also draw the screen. Nothing here runs unless the person types `--backend gpu`
# (docs/security rules: no GPU work without a yes, bounded jobs, one job at a time, never in the cloud). The default,
# `--backend cpu`, adds no device reservation and no extra setting (NIST CM-7, SC-5; CWE-400, CWE-770).
GPU_MAX_COUNT = 8              # SECURITY: upper bound on reserved devices (CWE-770); the default is 1.
GPU_CONTEXT_TOKENS = 4096      # SECURITY: bounds each job's KV cache and its time on the device (CWE-400).
GPU_VENDORS = ("auto", "nvidia", "rocm")
GPU_WARNING = ("WARNING: --backend gpu reserves {count} GPU device(s) ({vendor}) for the Ollama container. The GPU may also "
               "draw your screen: a long job can freeze or flicker the display (on Windows the driver resets a "
               "device that stays busy over about 2 s). Jobs are bounded (one at a time, {ctx}-token context, 2 min "
               "load limit, model released after 5 min idle). Close other GPU programs first and stop the run with "
               "Ctrl+C if the screen misbehaves.")


def gpu_compose_override(count: int, vendor: str = "auto") -> str:
    """Return the Compose override text that gives the ``p2p-ollama`` service ``count`` GPUs and bounds its jobs.

    ``count`` is an int, 1..GPU_MAX_COUNT (checked here; anything else raises ValueError). ``vendor`` is one of
    ``auto``, ``nvidia`` (uses ``deploy.resources.reservations.devices`` with capabilities [gpu], Compose
    Specification) or ``rocm`` (PRC-E-02: maps ``/dev/kfd`` and ``/dev/dri`` with ``video``/``render`` groups on
    Linux). Both modes reserve nothing else and set Ollama's own bounds: OLLAMA_NUM_PARALLEL=1 and
    OLLAMA_MAX_LOADED_MODELS=1 (one GPU job at a time), OLLAMA_CONTEXT_LENGTH (job size), OLLAMA_LOAD_TIMEOUT
    (bounded wait) and OLLAMA_KEEP_ALIVE (the model leaves the GPU after 5 minutes idle instead of staying forever
    as the base file's "-1" does).
    Security: the values are built from an int, an allow-listed vendor string and constants only, never from user
    text (CWE-94).
    """
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= GPU_MAX_COUNT:
        raise ValueError(f"GPU count must be 1-{GPU_MAX_COUNT}")
    if vendor not in GPU_VENDORS:
        raise ValueError(f"GPU vendor must be one of: {', '.join(GPU_VENDORS)}")
    header = (
        "# Generated by scripts/p2p.py --backend gpu (opt-in). Merged over docker-compose.yml.\n"
        "services:\n"
        "  p2p-ollama:\n"
        "    environment:\n"
        "      OLLAMA_NUM_PARALLEL: \"1\"\n"
        "      OLLAMA_MAX_LOADED_MODELS: \"1\"\n"
        f"      OLLAMA_CONTEXT_LENGTH: \"{GPU_CONTEXT_TOKENS}\"\n"
        "      OLLAMA_LOAD_TIMEOUT: 2m\n"
        "      OLLAMA_KEEP_ALIVE: 5m\n"
    )
    if vendor == "rocm":
        # PRC-E-02: AMD ROCm containers require kernel device nodes /dev/kfd and /dev/dri on Linux.
        return header + (
            "    devices:\n"
            "      - /dev/kfd\n"
            "      - /dev/dri\n"
            "    group_add:\n"
            "      - video\n"
            "      - render\n"
        )
    return header + (
        "    deploy:\n"
        "      resources:\n"
        "        reservations:\n"
        "          devices:\n"
        # No `driver:` key on purpose: the engine picks the installed GPU driver (vendor neutral).
        f"            - count: {count}\n"
        "              capabilities: [gpu]\n"
    )


def gpu_stack_env() -> dict[str, str]:
    """Gateway settings that keep GPU jobs small: one request per node at a time and a 4096-token default context."""
    return {"GATEWAY_NODE_MAX_INFLIGHT": "1", "GATEWAY_DEFAULT_CONTEXT_TOKENS": str(GPU_CONTEXT_TOKENS)}


def docker_p2p(model: str, keep: bool, node_lang: str = "python", logs_dir: Path | None = None,
               baseline: int = 0, *, build: bool = True, models_dir: Path | None = None,
               e2e_check: bool = False, browser: bool = False, chromium: Path | None = None,
               backend: str = "cpu", gpu_count: int = 1, gpu_vendor: str = "auto") -> int:
    """Run an isolated real-Ollama P2P path with per-run credentials, volumes and ports.

    Path under test: web/API -> gateway (built-in node attachment on :8090) -> p2p-node -> its own
    Ollama. ``node_lang`` picks the node image (deploy/Dockerfile.node.<lang>); it must be one of
    NODE_LANGS. ``logs_dir`` (--logs) receives every container log before cleanup. ``baseline``
    (--latency-baseline, 0 = off, at most MAX_BASELINE_REQUESTS) turns on the gateway's metrics
    with a per-run token and runs the latency baseline after the smoke checks. Returns the first
    failing step's exit code, 0 when every stage passes.

    ``build`` False (--no-build) uses the p2p-ai/* images already on this host. ``models_dir``
    (--no-pull) copies the model from that local Ollama models folder instead of downloading it
    (seed_model). ``e2e_check`` (--e2e-check) also runs scripts/e2e_check.py through the ingress, and
    ``browser`` (--browser, optional ``chromium`` binary) the web app's real-browser Compose test.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}", model):
        print("Invalid model name. Use an Ollama model tag without shell characters.", file=sys.stderr)
        return 2
    # SECURITY: allow-list; the value becomes part of a Dockerfile path (CWE-22, CWE-73).
    if node_lang not in NODE_LANGS:
        print("Invalid node language. Use one of: " + ", ".join(NODE_LANGS), file=sys.stderr)
        return 2
    if not 0 <= baseline <= MAX_BASELINE_REQUESTS:
        print(f"--latency-baseline must be 0-{MAX_BASELINE_REQUESTS}.", file=sys.stderr)
        return 2
    # SECURITY: allow-list; the GPU is touched only on an explicit `--backend gpu` (PRC-A-14).
    if backend not in ("cpu", "gpu"):
        print("--backend must be cpu or gpu.", file=sys.stderr)
        return 2
    if backend == "gpu":
        if isinstance(gpu_count, bool) or not isinstance(gpu_count, int) or not 1 <= gpu_count <= GPU_MAX_COUNT:
            print(f"--gpu-count must be 1-{GPU_MAX_COUNT}.", file=sys.stderr)
            return 2
        if gpu_vendor not in GPU_VENDORS:
            print(f"--gpu-vendor must be one of: {', '.join(GPU_VENDORS)}.", file=sys.stderr)
            return 2
        if gpu_vendor == "rocm" and gpu_count != 1:
            print("NOTE: --gpu-vendor rocm maps /dev/kfd and /dev/dri directly; --gpu-count is ignored by ROCm mapping.",
                  file=sys.stderr, flush=True)
        print(GPU_WARNING.format(count=gpu_count, vendor=gpu_vendor, ctx=GPU_CONTEXT_TOKENS), file=sys.stderr, flush=True)
    elif gpu_count != 1 or gpu_vendor != "auto":
        print("--gpu-count and --gpu-vendor need --backend gpu.", file=sys.stderr)
        return 2

    project = "p2p-ai-p2p-" + secrets.token_hex(6)
    fd, env_name = tempfile.mkstemp(prefix=project + "-", suffix=".env")
    env_file = Path(env_name)
    admin_key = secrets.token_urlsafe(32)
    enroll_token = secrets.token_urlsafe(32)
    signing_key = secrets.token_urlsafe(32)
    web_admin_email = "p2p-smoke-" + secrets.token_hex(6) + "@example.test"
    web_admin_password = secrets.token_urlsafe(32)
    # The web's data key (32 random bytes, base64), as the production Compose files set it: with it the web
    # issues each user their own gateway key (per-user keys, the default mode "auto"), which the browser
    # stage's chat uses. Without it the base stack has no completion key until the web smoke adds one.
    web_data_key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    # The metrics endpoint stays off (empty token) unless the latency baseline needs it.
    metrics_token = secrets.token_urlsafe(32) if baseline else ""
    # SECURITY: none of these may appear in a report or saved log (CWE-532).
    for value in (admin_key, enroll_token, signing_key, web_admin_password, metrics_token, web_data_key):
        REDACT.secret(value)
    REDACT.path(env_file, "<env-file>")
    if REPORT is not None:
        REPORT.fact("project", project)
        # Without --backend gpu the Compose files reserve no GPU device, so Ollama runs on the CPU in this test.
        REPORT.fact("backend", backend)
        if backend == "gpu":
            REPORT.fact("gpu_count", gpu_count)
            REPORT.fact("gpu_vendor", gpu_vendor)
    try:
        # Restrict access before any secret bytes are written (especially important
        # on Windows, where tempfile creation alone does not guarantee a private ACL).
        secure_temp_file(env_file)
        with os.fdopen(fd, "w", encoding="ascii") as secret_file:
            secret_file.write(
                "GATEWAY_ADMIN_KEY=" + admin_key + "\n"
                "GATEWAY_ENROLL_TOKEN=" + enroll_token + "\n"
                "GATEWAY_SIGNING_KEY=" + signing_key + "\n"
                "WEB_ADMIN_EMAIL=" + web_admin_email + "\n"
                "WEB_ADMIN_PASSWORD=" + web_admin_password + "\n"
                "WEB_DATA_KEY=" + web_data_key + "\n"
            )
    except Exception:
        try:
            env_file.unlink(missing_ok=True)
        finally:
            raise

    env = os.environ.copy()
    # Do not let ambient credentials, external Redis, web keys or image overrides
    # leak into or alter this disposable integration environment.
    for key in (
        "GATEWAY_ADMIN_KEY", "GATEWAY_ENROLL_TOKEN", "GATEWAY_SIGNING_KEY",
        "WEB_ADMIN_EMAIL", "WEB_ADMIN_PASSWORD", "WEB_DATA_KEY", "WEB_GATEWAY_PER_USER_KEYS",
        "P2P_GATEWAY_IMAGE", "P2P_WEB_IMAGE", "P2P_NODE_IMAGE",
        "P2P_INGRESS_IMAGE", "P2P_RUNTIME_TEST_IMAGE", "NODE_LANG",
        "COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_ENV_FILES",
    ):
        env.pop(key, None)
    # Explicitly disable every optional path that could create a hidden route/state dependency.
    env.update({
        "GATEWAY_OLLAMA_URL": "",
        "GATEWAY_REDIS_URL": "",
        "GATEWAY_METRICS_TOKEN": metrics_token,  # "" (off) unless --latency-baseline
        "WEB_GATEWAY_API_KEY": "",
    })
    # Empty host-port values ask Compose/Docker to allocate ephemeral loopback ports.
    # This avoids the bind-close-rebind race from probing free ports in advance.
    env.update({"GATEWAY_LANG": "go", "GATEWAY_OLLAMA_URL": "", "NODE_LANG": node_lang,
                "OLLAMA_MODEL": model, "P2P_NODE_MAX_CPU_UTIL_PCT": "100",
                "P2P_GATEWAY_HOST_PORT": "", "P2P_WEB_HOST_PORT": ""})
    print(f"Isolated P2P Docker project: {project} (node language: {node_lang})", flush=True)

    base = [ctr(), "compose", "-p", project, "-f",
            str(ROOT / "docker-compose.yml"), "--env-file", str(env_file)]
    gpu_file: Path | None = None
    if backend == "gpu":
        # Owner-only temp override (same handling as the env file); removed in the finally block below.
        gfd, gname = tempfile.mkstemp(prefix=project + "-gpu-", suffix=".yml")
        gpu_file = Path(gname)
        with os.fdopen(gfd, "w", encoding="ascii") as gfh:
            gfh.write(gpu_compose_override(gpu_count, vendor=gpu_vendor))
        secure_temp_file(gpu_file)
        base = [ctr(), "compose", "-p", project, "-f", str(ROOT / "docker-compose.yml"), "-f", str(gpu_file),
                "--env-file", str(env_file)]
        env.update(gpu_stack_env())
    try:
        code = run(base + ["--profile", "p2p-node", "config", "--quiet"], env=env)
        if code:
            return code
        # --no-build: the images already on this host (built from the same Dockerfiles); Compose must not
        # try to pull them either, because the p2p-ai/* names exist only locally.
        build_flags = ["--build"] if build else ["--pull", "never"]
        code = run(base + ["--profile", "p2p-node", "--profile", "direct-ollama",
                           "up", "--no-deps", *build_flags, "--wait", "--wait-timeout", "120", "-d",
                           "gateway", "web", "ollama", "p2p-ollama"], env=env)
        if code:
            run(base + ["logs", "--tail=100", "p2p-ollama"], env=env)
            return code
        if models_dir is not None:
            # --no-pull: no download; the model comes from a local Ollama models folder, checked by digest.
            code = seed_model(base, env, project, models_dir, model)
        else:
            code = run(base + ["--profile", "p2p-node", "run", "--rm", "p2p-model-init"], env=env)
        if code:
            run(base + ["logs", "--tail=100", "p2p-ollama"], env=env)
            return code
        if REPORT is not None:
            REPORT.fact("model", ollama_model_facts(base, env, "p2p-ollama", model))
            REPORT.fact("model_source", "local folder (--no-pull)" if models_dir is not None else "pulled")
        code = run(base + ["--profile", "p2p-node", "up", "--no-deps", "--wait",
                           "--wait-timeout", "90", "-d", "gateway", "web"], env=env)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web"], env=env)
            return code
        # The gateway has written its public node key (it is healthy); start the node, which
        # attaches to the gateway's node port, and the host-facing ingress.
        code = run(base + ["--profile", "p2p-node", "up", "--no-deps", *build_flags, "--wait",
                           "--wait-timeout", "180", "-d", "p2p-node", "ingress"], env=env)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node",
                        "ollama", "p2p-ollama", "ingress"], env=env)
            return code

        # The smoke image (deploy/Dockerfile.node: Python, smoke.py) also runs the network
        # checker's probes inside the node's network namespace, because the go, rust and cpp node
        # images have no Python. Build it now so a stale local image is never used.
        code = run(base + ["--profile", "p2p-node", "--profile", "p2p-test", "build", "p2p-smoke"],
                   env=env) if build else 0
        if code:
            return code

        env["P2P_GATEWAY_HOST_PORT"] = str(compose_host_port(base, "ingress", 8080, env))
        env["P2P_WEB_HOST_PORT"] = str(compose_host_port(base, "ingress", 3000, env))
        print(f"Gateway: http://127.0.0.1:{env['P2P_GATEWAY_HOST_PORT']}", flush=True)
        print(f"Web:     http://127.0.0.1:{env['P2P_WEB_HOST_PORT']}", flush=True)

        py = str(venv_python() if venv_python().exists() else Path(sys.executable))
        code = run([py, str(ROOT / "scripts/p2p-network-check.py"),
                    "--project", project, "--env-file", str(env_file)], env=env)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node",
                        "ollama", "p2p-ollama", "ingress"], env=env)
            return code
        code = run(base + ["--profile", "p2p-node", "--profile", "p2p-test",
                           "run", "--no-deps", "--rm", "p2p-smoke"], env=env)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node",
                        "ollama", "p2p-ollama", "ingress"], env=env)
            return code

        # Opt-in stages on the healthy stack, before the web smoke: the web smoke recreates the web with a
        # temporary gateway key and revokes that key at its end, so after it the web has no working key.
        # --e2e-check: the native matrix's API check (scripts/e2e_check.py) through the ingress;
        # --browser: a real Chromium through the ingress and the P2P route, which must not reach Ollama.
        if e2e_check:
            code = e2e_check_stage(py, env, admin_key, model)
            if code:
                run(base + ["logs", "--tail=100", "gateway", "p2p-node", "p2p-ollama"], env=env)
                return code
        if browser:
            code = browser_stage(env, env["P2P_WEB_HOST_PORT"], model, web_admin_email, web_admin_password, chromium)
            if code:
                run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node", "ingress"], env=env)
                return code

        # Use the same authenticated web-server smoke for the success and outage paths.
        # It exercises login/session/CSRF and /api/chat through the P2P-only gateway.
        def web_smoke(expect_unavailable: bool = False) -> int:
            smoke_env = env.copy()
            smoke_env.update({
                "COMPOSE_PROJECT_NAME": project,
                "GATEWAY_ADMIN_KEY": admin_key,
                "WEB_ADMIN_EMAIL": web_admin_email,
                "WEB_ADMIN_PASSWORD": web_admin_password,
                "COMPOSE_FILE": str(ROOT / "docker-compose.yml"),
            })
            command = [
                py, str(ROOT / "scripts/compose-smoke.py"),
                "--gateway", "http://127.0.0.1:" + env["P2P_GATEWAY_HOST_PORT"],
                "--web", "http://127.0.0.1:" + env["P2P_WEB_HOST_PORT"],
                "--model", model,
                "--compose-file", str(ROOT / "docker-compose.yml"),
                "--compose-env-file", str(env_file),
                "--timeout", "240",
            ]
            if expect_unavailable:
                command.append("--expect-unavailable")
            return run(command, env=smoke_env)

        code = web_smoke()
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node",
                        "ollama", "p2p-ollama", "ingress"], env=env)
            return code

        # The web smoke restarts the gateway; confirm the peer has re-registered and
        # all forbidden Ollama routes remain blocked afterward.
        code = run([py, str(ROOT / "scripts/p2p-network-check.py"),
                    "--project", project, "--env-file", str(env_file)], env=env)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node",
                        "ollama", "p2p-ollama", "ingress"], env=env)
            return code

        # Latency stage 0 baseline (opt-in): fixed requests through the ingress, then the
        # gateway's latency histograms, before the negative checks stop anything.
        if baseline:
            code = latency_baseline(py, env, admin_key, metrics_token, model, baseline)
            if code:
                run(base + ["logs", "--tail=100", "gateway", "p2p-node"], env=env)
                return code

        # Negative 1: remove the only P2P worker. The gateway must return 5xx,
        # not route to either Ollama service or synthesize a response.
        code = run(base + ["stop", "p2p-node"], env=env)
        if code:
            return code
        code = run(base + ["--profile", "p2p-node", "--profile", "p2p-test",
                           "run", "--no-deps", "--rm", "-e", "SMOKE_EXPECT_UNAVAILABLE=1",
                           "-e", "SMOKE_EXPECT_NODE_OFFLINE=1", "p2p-smoke"], env=env)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "p2p-node",
                        "ollama", "p2p-ollama"], env=env)
            return code
        code = web_smoke(expect_unavailable=True)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node",
                        "ollama", "p2p-ollama"], env=env)
            return code
        code = run(base + ["--profile", "p2p-node", "up", "--no-deps", "--wait",
                           "--wait-timeout", "90", "-d", "p2p-node"], env=env)
        if code:
            return code
        code = run([py, str(ROOT / "scripts/p2p-network-check.py"),
                    "--project", project, "--env-file", str(env_file)], env=env)
        if code:
            return code

        # Negative 2: keep the peer online but stop its provider Ollama. Inference
        # must fail closed instead of being handled by the gateway or legacy canary.
        code = run(base + ["stop", "p2p-ollama"], env=env)
        if code:
            return code
        code = run(base + ["--profile", "p2p-node", "--profile", "p2p-test",
                           "run", "--no-deps", "--rm", "-e", "SMOKE_EXPECT_UNAVAILABLE=1",
                           "p2p-smoke"], env=env)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "p2p-node",
                        "ollama", "p2p-ollama"], env=env)
            return code
        code = web_smoke(expect_unavailable=True)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node",
                        "ollama", "p2p-ollama"], env=env)
            return code
        code = run(base + ["--profile", "p2p-node", "up", "--no-deps", "--wait",
                           "--wait-timeout", "120", "-d", "p2p-ollama"], env=env)
        if code:
            return code
        code = run(base + ["restart", "p2p-node"], env=env)
        if code:
            return code
        code = run([py, str(ROOT / "scripts/p2p-network-check.py"),
                    "--project", project, "--env-file", str(env_file)], env=env)
        if code:
            return code

        # Recovery: after restoring the provider, inference must work again.
        code = run(base + ["--profile", "p2p-node", "--profile", "p2p-test",
                           "run", "--no-deps", "--rm", "p2p-smoke"], env=env)
        if code:
            run(base + ["logs", "--tail=100", "gateway", "web", "p2p-node",
                        "ollama", "p2p-ollama", "ingress"], env=env)
        return code
    finally:
        save_logs(base, env, project, logs_dir)
        report_phase("cleanup")
        if gpu_file is not None:
            # Only generated Compose text (no secrets); `down` does not need it, so it is always removed.
            gpu_file.unlink(missing_ok=True)
        if not keep:
            cleanup_code = run(base + ["--profile", "p2p-node", "--profile", "p2p-test",
                                       "--profile", "direct-ollama",
                                       "down", "--volumes", "--remove-orphans"], env=env)
            if cleanup_code == 0:
                env_file.unlink(missing_ok=True)
            else:
                # Do not discard the only per-run credentials/config needed to tear
                # down an orphaned project. Preserve the owner-only env file and
                # print a deterministic recovery command instead.
                print("WARNING: Docker cleanup failed; private env file retained:", file=sys.stderr, flush=True)
                print(str(env_file), file=sys.stderr, flush=True)
                print("Retry:", file=sys.stderr, flush=True)
                print("docker compose -p " + project + " -f docker-compose.yml --env-file " +
                      str(env_file) + " --profile p2p-node --profile p2p-test --profile direct-ollama down --volumes --remove-orphans",
                      file=sys.stderr, flush=True)
        else:
            print("P2P Docker stack left running. Credentials are in the private temp env file:", flush=True)
            print(str(env_file), flush=True)
            print("Stop it with:", flush=True)
            print("docker compose -p " + project + " -f docker-compose.yml --env-file " +
                  str(env_file) + " --profile p2p-node --profile p2p-test --profile direct-ollama down --volumes --remove-orphans",
                  flush=True)


SHARD_COMPOSE = ROOT / "deploy/sharded/compose.yml"
# Model cache shared by every docker-sharded run (deploy/sharded/compose.yml declares it external).
SHARD_MODEL_VOLUME = "p2p-ai-shard-models"


def shard_model_facts() -> dict:
    """Return the sharded test's pinned model (file name, SHA-256, upstream revision).

    Read from deploy/sharded/shard_e2e.py, the one place the pin is defined; model-init refuses a
    download whose digest differs, so a passing run used exactly this file.
    """
    try:
        source = (ROOT / "deploy/sharded/shard_e2e.py").read_text(encoding="utf-8")
    except OSError:
        source = ""

    def pinned(name: str, pattern: str) -> str | None:
        m = re.search(r"^" + name + r' = "(' + pattern + r')"', source, re.MULTILINE)
        return m.group(1) if m else None

    return {"file": pinned("MODEL_FILE", r"[A-Za-z0-9._-]{1,120}"),
            "weights_sha256": pinned("MODEL_SHA256", r"[0-9a-f]{64}"),
            "revision": pinned("MODEL_REVISION", r"[0-9a-f]{40}")}


def compose_logs(base: list[str], service: str, env: dict) -> str:
    """Return a service's logs as text (empty on error). Used to check the stages' audit lines."""
    r = subprocess.run(base + ["logs", "--no-color", service], cwd=ROOT, env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    return r.stdout if r.returncode == 0 else ""


def docker_sharded(keep: bool, net_prefix: str, logs_dir: Path | None = None) -> int:
    """Run the two-container sharded inference test with a real model (deploy/sharded/compose.yml).

    Path under test: the Go gateway signs execution plans; p2p_stage_head (stage 0) and p2p_stage_worker
    (stage 1) run in separate containers on an internal network and talk over mutual TLS with the pinned
    Qwen2.5-0.5B-Instruct Q4_0 model. ``net_prefix`` is the first three octets of that network's /24.
    ``logs_dir`` (--logs) receives every container log before cleanup. Returns 0 when every step
    passes, the failing step's exit code otherwise, 2 for bad arguments.

    Security: the gateway admin key is random per run and kept in an owner-only temporary env file
    (secure_temp_file) that is deleted after cleanup; every Docker call is an argument list (no shell).
    """
    m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})", net_prefix)
    # SECURITY: allow-list; the value becomes container addresses and a certificate SAN (CWE-20).
    if not m or any(int(x) > 255 for x in m.groups()):
        print("Invalid --net-prefix. Use three IPv4 octets, for example 10.213.77.", file=sys.stderr)
        return 2
    project = "p2p-ai-shard-" + secrets.token_hex(6)
    fd, env_name = tempfile.mkstemp(prefix=project + "-", suffix=".env")
    env_file = Path(env_name)
    admin_key = secrets.token_urlsafe(32)
    # SECURITY: neither may appear in a report or saved log (CWE-532).
    REDACT.secret(admin_key)
    REDACT.path(env_file, "<env-file>")
    if REPORT is not None:
        REPORT.fact("project", project)
        REPORT.fact("backend", "cpu")  # the runtime has CPU stages only so far
        REPORT.fact("model", shard_model_facts())
    try:
        secure_temp_file(env_file)  # private before any secret is written
        with os.fdopen(fd, "w", encoding="ascii") as secret_file:
            secret_file.write("SHARD_ADMIN_KEY=" + admin_key + "\n"
                              "SHARD_NET_PREFIX=" + net_prefix + "\n")
    except Exception:
        try:
            env_file.unlink(missing_ok=True)
        finally:
            raise
    env = os.environ.copy()
    # The env file must win: drop ambient values that Compose would otherwise prefer.
    for key in ("SHARD_ADMIN_KEY", "SHARD_NET_PREFIX", "COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_ENV_FILES"):
        env.pop(key, None)
    base = [ctr(), "compose", "-p", project, "-f", str(SHARD_COMPOSE), "--env-file", str(env_file)]
    profiles = ["--profile", "init", "--profile", "test"]
    print(f"Isolated sharded-inference Docker project: {project} (network {net_prefix}.0/24)", flush=True)
    try:
        code = run(base + profiles + ["config", "--quiet"], env=env)
        if code:
            return code
        code = run([ctr(), "volume", "create", SHARD_MODEL_VOLUME], env=env)
        if code:
            return code
        # Builds llama.cpp and runs the runtime's ctest inside the image build (slow the first time).
        code = run(base + profiles + ["build"], env=env)
        if code:
            return code
        code = run(base + profiles + ["run", "--rm", "model-init"], env=env)
        if code:
            return code
        code = run(base + ["up", "-d", "--wait", "--wait-timeout", "120", "gateway"], env=env)
        if code:
            run(base + ["logs", "--tail=50", "gateway"], env=env)
            return code
        code = run(base + profiles + ["run", "--rm", "shard-init"], env=env)
        if code:
            return code
        code = run(base + ["up", "-d", "--no-deps", "tail"], env=env)
        if code:
            return code
        # The tail hashes the model and loads its layers before it listens.
        deadline = time.monotonic() + 600
        while "event=listening" not in compose_logs(base, "tail", env):
            exited = subprocess.run(base + ["ps", "-a", "-q", "--status", "exited", "tail"], cwd=ROOT, env=env,
                                    capture_output=True, text=True, check=False).stdout.strip()
            if exited or time.monotonic() > deadline:
                print("The tail worker did not start listening.", file=sys.stderr, flush=True)
                if REPORT is not None:
                    REPORT.check("tail worker started listening", False)
                run(base + ["logs", "--tail=50", "tail"], env=env)
                return 1
            time.sleep(3)
        head_code = run(base + profiles + ["run", "--rm", "--no-deps", "head-check"], env=env)
        tests_code = run(base + profiles + ["run", "--rm", "model-tests"], env=env)

        # The tail's and the gateway's audit lines must agree with what the head saw.
        tail_log = compose_logs(base, "tail", env)
        gateway_log = compose_logs(base, "gateway", env)
        checks = {
            "tail served exactly two sessions": tail_log.count("event=session_ok") == 2,
            "tail refused the replayed plan (PlanReplay)": "code=PlanReplay" in tail_log,
            "tail logged no prompt text": "The capital of France" not in tail_log,
            "gateway logged three signed plans": gateway_log.count('"plan signed"') == 3,
        }
        for name, ok in checks.items():
            print(("PASS " if ok else "FAIL ") + name, flush=True)
            if REPORT is not None:
                REPORT.check(name, ok)
        failed = [n for n, ok in checks.items() if not ok]
        if head_code or tests_code or failed:
            run(base + ["logs", "--tail=40", "tail"], env=env)
            print(f"SHARDED E2E: FAIL (head checks exit {head_code}, model tests exit {tests_code}, "
                  f"{len(failed)} log checks failed)", flush=True)
            return head_code or tests_code or 1
        print("SHARDED E2E: PASS", flush=True)
        return 0
    finally:
        save_logs(base, env, project, logs_dir)
        report_phase("cleanup")
        down = base + profiles + ["down", "--volumes", "--remove-orphans"]
        if not keep:
            # Removes the project's volumes (keys, plans, ledger); the external model cache stays.
            if run(down, env=env) == 0:
                env_file.unlink(missing_ok=True)
            else:
                print("WARNING: Docker cleanup failed; private env file retained:", file=sys.stderr, flush=True)
                print(str(env_file), file=sys.stderr, flush=True)
                print("Retry: " + " ".join(down), file=sys.stderr, flush=True)
        else:
            print("Sharded stack left running. Stop it with:", flush=True)
            print(" ".join(down), flush=True)
            print(f"The model cache volume {SHARD_MODEL_VOLUME} is kept; remove it with: docker volume rm {SHARD_MODEL_VOLUME}",
                  flush=True)


def stack(action: str) -> int:
    script = "dev-stack.ps1" if os.name == "nt" else "dev-stack.sh"
    cmd = shell_script(script)
    if action == "down":
        cmd.append("down")
    return run(cmd, env=environment())


# --- dev up|down|status (PRC-G-26, NX-5): one dev stack, one shared project store -----------------
DEV_PROJECT = "p2p-ai-dev"
DEV_STORE_VOLUME = "p2p-projects"
DEV_STORE_MOUNT = "/data/projects"
DEV_UID_GID = "10001:10001"          # the node and gateway images' own non-root user
DEV_PORT_RE = re.compile(r"[0-9]{4,5}")


def dev_compose_plan(*, port: int = 8080, node_lang: str = "python") -> dict:
    """Return the dev stack as a Compose document (a dict; JSON is valid Compose YAML).

    Services: ``projects-init`` (one-shot: owner-only store), ``gateway``, ``tools-node`` and ``ide``.
    All Linux containers; on Windows they run in Docker Desktop's WSL2 VM, the same file everywhere.

    Security (CM-6, AC-6, SC-7, CWE-250, CWE-276):
    - The only volume mounted into more than one service is the named store ``p2p-projects``; it is
      mounted read-write only into these dev services and nowhere else.
    - Every long-running service is non-root, cap_drop ALL, no-new-privileges, read-only root, never
      privileged. ``projects-init`` is the one exception: it runs as root for a single chown/chmod
      with CHOWN+FOWNER only and no network, then exits.
    - The only host port is the gateway API, bound to 127.0.0.1. Images are the repo's own builds
      (their Dockerfiles pin base images by digest); no image is pulled by tag from here.
    """
    if not isinstance(port, int) or not 1024 <= port <= 65535:
        raise ValueError("--port must be 1024-65535")
    if node_lang not in NODE_LANGS:
        raise ValueError(f"--node-lang must be one of {', '.join(NODE_LANGS)}")
    store = f"{DEV_STORE_VOLUME}:{DEV_STORE_MOUNT}:rw"
    hardening = {
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "read_only": True,
        "tmpfs": ["/tmp"], "restart": "no", "networks": ["dev"], "user": DEV_UID_GID,
        "pids_limit": 256, "mem_limit": "512m", "privileged": False,
    }
    node_image = f"p2p-ai/node:{node_lang}"
    return {
        "name": DEV_PROJECT,
        "services": {
            "projects-init": {
                "image": "p2p-ai/node:dev", "user": "0:0", "network_mode": "none", "read_only": True,
                "cap_drop": ["ALL"], "cap_add": ["CHOWN", "FOWNER"], "privileged": False,
                "security_opt": ["no-new-privileges:true"], "restart": "no", "volumes": [store],
                # SECURITY: owner-only store (NX-5): uid 10001, mode 0700.
                "command": ["python", "-c",
                            f"import os;p='{DEV_STORE_MOUNT}';os.chown(p,10001,10001);os.chmod(p,0o700)"],
            },
            "gateway": {
                **hardening, "image": "p2p-ai/gateway:dev",
                "build": {"context": str(ROOT), "dockerfile": "deploy/Dockerfile.gateway"},
                "depends_on": {"projects-init": {"condition": "service_completed_successfully"}},
                "environment": {
                    "GATEWAY_LISTEN": "0.0.0.0:8080", "GATEWAY_ID": "p2p-gateway",
                    # SECURITY: secrets come from the caller's environment / --env-file, never this file.
                    "GATEWAY_ADMIN_KEY": "${GATEWAY_ADMIN_KEY:?run python deploy/generate_env.py}",
                    "GATEWAY_ENROLL_TOKEN": "${GATEWAY_ENROLL_TOKEN:?run python deploy/generate_env.py}",
                    "GATEWAY_SIGNING_KEY": "${GATEWAY_SIGNING_KEY:?run python deploy/generate_env.py}",
                    "GATEWAY_NODE_LISTEN": "0.0.0.0:8090", "GATEWAY_NODE_KEY_FILE": "/data/gateway-node.key",
                    "GATEWAY_NODE_PUBKEY_FILE": "/pub/gateway_public_key_hex",
                    "GATEWAY_P2P_ONLY": "true", "GATEWAY_ALLOW_PRIVATE_NODES": "false",
                    # SECURITY-WARNING: INSECURE - DEV ONLY. Plain HTTP; the port is loopback-only.
                    "GATEWAY_ALLOW_INSECURE_HTTP": "true",
                    "GATEWAY_WORKSPACE_DIR": f"{DEV_STORE_MOUNT}/workspaces",
                    "GATEWAY_WORKSPACE_SYNC": "true", "GATEWAY_CONTEXT_POOL": "true",
                },
                "volumes": [store, "gateway_data:/data", "gateway_pub:/pub"],
                "ports": [f"127.0.0.1:{port}:8080"],
            },
            "tools-node": {
                **hardening, "image": node_image,
                "build": {"context": str(ROOT), "dockerfile": f"deploy/Dockerfile.node.{node_lang}"},
                "depends_on": {"gateway": {"condition": "service_started"}},
                "environment": {
                    "P2P_NODE_NAME": "dev-tools-node", "P2P_NODE_GATEWAY_URL": "http://gateway:8090",
                    "P2P_NODE_GATEWAY_ID": "p2p-gateway",
                    "P2P_NODE_GATEWAY_PUBKEY_FILE": "/keys/gateway_public_key_hex",
                    "P2P_NODE_ENROLL_TOKEN": "${GATEWAY_ENROLL_TOKEN:?run python deploy/generate_env.py}",
                    "P2P_NODE_OLLAMA_URL": "${P2P_NODE_OLLAMA_URL:-http://host.docker.internal:11434}",
                    "P2P_NODE_MODELS": "${P2P_MODEL:-mock-model:1b}",
                    "P2P_PROJECT_STORE": DEV_STORE_MOUNT,
                },
                "volumes": [store, "gateway_pub:/keys:ro"],
            },
            "ide": {
                # The IDE's view of the same store (NX-5): a long-lived shell container, no ports.
                **hardening, "image": "p2p-ai/node:dev", "depends_on": {"projects-init": {
                    "condition": "service_completed_successfully"}},
                "command": ["python", "-c", "import time;time.sleep(10**9)"],
                "working_dir": DEV_STORE_MOUNT, "volumes": [store],
            },
        },
        "networks": {"dev": {}},
        "volumes": {DEV_STORE_VOLUME: {}, "gateway_data": {}, "gateway_pub": {}},
    }


# --- dev debug / dev exec (PRC-H-11, G-08): opt-in debugger variants of a dev service ----------------
# Versions checked 2026-12-12: `go list -m -versions github.com/go-delve/delve` (latest stable v1.27.2) and
# `pip index versions debugpy` (latest 1.8.22); OSV.dev query for both versions returned no advisories.
# Bump deliberately; the Dockerfiles take them as build args so the plan and the images cannot drift.
DEBUG_DELVE_VERSION = "v1.27.2"
DEBUG_DEBUGPY_VERSION = "1.8.22"
# service -> (kind, container port, debug Dockerfile)
DEBUG_SERVICES = {
    "gateway": ("go", 2345, "deploy/Dockerfile.debug.gateway"),
    "tools-node": ("python", 5678, "deploy/Dockerfile.debug.node-python"),
}
DEBUG_WARNING = (
    "WARNING: a debugger attached to a container gives its user CODE EXECUTION inside that container, with the\n"
    "container's data and secrets (the debug protocol has no authentication). The port is published on 127.0.0.1\n"
    "only; any other process or user on this machine can still reach it. Use for local development, never on a\n"
    "shared or exposed host. Stop it with: python scripts/p2p.py dev up  (restores the normal service)."
)
DEV_EXEC_SERVICES = ("gateway", "tools-node", "ide")


def dev_debug_overlay(doc: dict, service: str, host_port: int) -> dict:
    """Return ``doc`` with ``service`` switched to its debug variant (opt-in; the normal plan has no debugger).

    Go (gateway): image built from deploy/Dockerfile.debug.gateway, delve headless, single client.
    Python (tools-node, only with --node-lang python): debugpy. The host side of the published port is
    127.0.0.1 only (SC-7, CWE-306). Inside the container the debugger listens on all container interfaces,
    because a container-loopback listener cannot be reached through a published port; so other containers on
    the ``dev`` network can reach it. SECURITY-WARNING: dev only, see DEBUG_WARNING.
    Go adds only the SYS_PTRACE capability (delve needs it); nothing else is loosened.
    """
    if service not in DEBUG_SERVICES:
        raise ValueError(f"debug supports: {', '.join(DEBUG_SERVICES)}")
    if not isinstance(host_port, int) or not 1024 <= host_port <= 65535:
        raise ValueError("--debug-port must be 1024-65535")
    kind, cport, dockerfile = DEBUG_SERVICES[service]
    svc = doc["services"][service]
    if kind == "python" and svc["image"] != "p2p-ai/node:python":
        raise ValueError("debug tools-node needs --node-lang python")
    svc["image"] = f"p2p-ai/{service}:dev-debug"
    args = {"DELVE_VERSION": DEBUG_DELVE_VERSION} if kind == "go" else {"DEBUGPY_VERSION": DEBUG_DEBUGPY_VERSION}
    svc["build"] = {"context": str(ROOT), "dockerfile": dockerfile, "args": args}
    # SECURITY: loopback-only host publish (CWE-668); never "0.0.0.0:" or a bare port.
    svc["ports"] = [*svc.get("ports", []), f"127.0.0.1:{host_port}:{cport}"]
    if kind == "go":
        svc["cap_add"] = ["SYS_PTRACE"]
    return doc


def dev_launch_config(service: str, host_port: int) -> dict:
    """A VS Code ``launch.json`` document that attaches to the debug variant of ``service`` on 127.0.0.1."""
    kind = DEBUG_SERVICES[service][0]
    if kind == "go":
        conf = {"name": f"p2p dev: attach {service} (delve)", "type": "go", "request": "attach", "mode": "remote",
                "host": "127.0.0.1", "port": host_port,
                "substitutePath": [
                    {"from": "${workspaceFolder}/P2P-AI-Gateways/Go", "to": "/src/P2P-AI-Gateways/Go"},
                    {"from": "${workspaceFolder}/P2P-AI-Nodes/Go", "to": "/src/P2P-AI-Nodes/Go"}]}
    else:
        conf = {"name": f"p2p dev: attach {service} (debugpy)", "type": "debugpy", "request": "attach",
                "connect": {"host": "127.0.0.1", "port": host_port},
                "pathMappings": [{"localRoot": "${workspaceFolder}/P2P-AI-Nodes/Python/p2pnode",
                                  "remoteRoot": "/app/p2pnode"}]}
    return {"version": "0.2.0", "configurations": [conf]}


def write_new_file(path: Path, data: bytes, *, force: bool) -> None:
    """Write ``data`` to a user-chosen path; never replace an existing file unless ``force`` (CWE-59, CWE-367).

    Without force the file is created with O_EXCL (atomic: no check-then-write race). A symbolic link at
    the path is always refused. Mode 0600; the parent directory must already exist (it is not created).
    """
    if path.is_symlink():
        raise RuntimeError(f"refusing an output path that is a symbolic link: {path}")
    if path.is_dir():
        raise RuntimeError(f"the launch file must be a file, not a directory: {path}")
    if not path.parent.is_dir():
        raise RuntimeError(f"the directory for the launch file does not exist: {path.parent}")
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise RuntimeError(f"{path} exists; pass --force to overwrite it") from None
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def dev_plan_text(doc: dict) -> str:
    """One-screen summary of the plan for --dry-run (no secrets: only variable names appear)."""
    lines = [f"project {doc['name']}: {len(doc['services'])} Linux services, store volume {DEV_STORE_VOLUME}"]
    for name, svc in doc["services"].items():
        mounts = [v for v in svc.get("volumes", []) if v.startswith(DEV_STORE_VOLUME + ":")]
        lines.append(f"  {name}: image {svc['image']} user {svc.get('user', '?')} "
                     f"store {'rw' if mounts else '-'} ports {svc.get('ports', []) or 'none'}")
    return "\n".join(lines)


def dev_command(a: argparse.Namespace) -> int:
    """dev up|down|status: write the plan to an owner-only temp folder and run ``compose`` on it.

    ``down`` keeps the store volume unless --purge is given (the project data survives a restart).
    """
    doc = dev_compose_plan(port=a.port, node_lang=a.node_lang)
    action = a.dev_action
    argv = list(a.argv or [])
    if argv and argv[0] == "--":
        argv = argv[1:]
    launch_path = None
    if action == "debug":
        if a.service not in DEBUG_SERVICES:
            print(f"debug needs a service: {', '.join(DEBUG_SERVICES)}", file=sys.stderr)
            return 2
        if not a.launch_file:
            print("debug needs --launch-file PATH (where to write the attach config)", file=sys.stderr)
            return 2
        host_port = a.debug_port or DEBUG_SERVICES[a.service][1]
        doc = dev_debug_overlay(doc, a.service, host_port)
        launch_path = Path(a.launch_file)
        # Checked before anything starts: a refused path must not leave a debugger running unannounced.
        if launch_path.exists() and not a.force or launch_path.is_symlink():
            print(f"{launch_path} exists or is a link; pass --force to overwrite a file", file=sys.stderr)
            return 2
    elif action == "exec":
        # SECURITY: allow-listed service, argv list straight to compose exec: no shell, no --privileged,
        # no --user (runs as the service's own non-root user) (CWE-78).
        if a.service not in DEV_EXEC_SERVICES or not argv:
            print(f"exec usage: dev exec <{'|'.join(DEV_EXEC_SERVICES)}> -- <command> [args...]", file=sys.stderr)
            return 2
    if action == "up" and a.dry_run:
        print(dev_plan_text(doc))
        print(json.dumps(doc, indent=2))
        return 0
    env_file = a.env_file
    if env_file is None and (ROOT / "deploy/.env").is_file():
        env_file = ROOT / "deploy/.env"
    if env_file is not None and not env_file.is_file():
        print(f"--env-file {env_file} is not a file", file=sys.stderr)
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="p2p-dev-"))  # mkdtemp is 0700 (CWE-276)
    try:
        path = tmp / "compose.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        base = [*container_engine.compose(ctr()), "-p", DEV_PROJECT, "-f", str(path)]
        if env_file is not None:
            base += ["--env-file", str(env_file)]
        if action == "debug":
            print(DEBUG_WARNING, file=sys.stderr, flush=True)
            if a.dry_run:
                print(dev_plan_text(doc))
                print(json.dumps(doc, indent=2))
                return 0
            write_new_file(launch_path, (json.dumps(dev_launch_config(a.service, host_port), indent=2) + "\n").encode(),
                           force=a.force)
            print(f"Attach config written to {launch_path}", flush=True)
            if DEBUG_SERVICES[a.service][0] == "python":
                # The debug image builds on the normal node image; make sure it exists and is current.
                code = run([ctr(), "build", "-f", str(ROOT / f"deploy/Dockerfile.node.{a.node_lang}"),
                            "-t", "p2p-ai/node:python", str(ROOT)], env=environment())
                if code != 0:
                    return code
            return run([*base, "up", "-d", "--build", "--wait", a.service], env=environment())
        if action == "exec":
            tty = [] if sys.stdin.isatty() else ["-T"]
            return run([*base, "exec", *tty, a.service, *argv], env=environment())
        if a.dev_action == "up":
            return run([*base, "up", "-d", "--build", "--wait"], env=environment())
        if a.dev_action == "down":
            return run([*base, "down", *(["--volumes"] if a.purge else [])], env=environment())
        return run([*base, "ps"], env=environment())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def docker_command(a: argparse.Namespace) -> int:
    """Run one docker-* command with its optional --report and --logs outputs.

    Both output paths are checked before the test starts. The report is written after cleanup,
    so it also says whether cleanup worked. If the test passed but the report cannot be written,
    the exit code is 2: a caller that asked for a report must not take a missing one for a pass.
    """
    global REPORT
    report_path = check_output_path(Path(a.report), directory=False) if a.report else None
    logs_dir = check_output_path(Path(a.logs), directory=True) if a.logs else None
    if report_path is not None:
        options: dict = {"keep": a.keep}
        if a.command == "docker-p2p":
            options.update(model=a.model, node_lang=a.node_lang, latency_baseline=a.latency_baseline,
                           backend=a.backend, gpu_count=a.gpu_count,
                           build=not a.no_build, no_pull=a.no_pull, e2e_check=a.e2e_check, browser=a.browser)
        elif a.command in ("docker-multi", "docker-negative", "docker-restart", "docker-federation", "docker-hub-site",
                           "docker-selftrain"):
            options.update(node_lang=a.node_lang, build=not a.no_build)
        elif a.command == "docker-sharded":
            options.update(net_prefix=a.net_prefix)
        REPORT = RunReport(a.command, options)
    code = 2  # stays 2 if the test raises; main() then prints the error
    report_written = True
    try:
        # Stop before any image build when rootless Podman cannot apply the stacks' limits (PC finding 2026-12-12).
        problem = rootless_podman_limits_problem()
        if problem:
            print("Cannot run " + a.command + ": " + problem, file=sys.stderr)
            code = 3
            return code
        if a.command == "docker-node":
            code = docker_node(a.keep, logs_dir)
        elif a.command == "docker-p2p":
            models_dir = None
            if a.no_pull:
                # SECURITY: an existing folder, resolved once, mounted read-only into the copy container.
                models_dir = (a.models_dir or default_models_dir()).expanduser().resolve()
                if not models_dir.is_dir():
                    print(f"--no-pull: models folder {models_dir} does not exist", file=sys.stderr)
                    return 2
            elif a.models_dir is not None:
                print("--models-dir needs --no-pull", file=sys.stderr)
                return 2
            if a.chromium is not None and (not a.browser or not a.chromium.is_file()):
                print("--chromium needs --browser and an existing file", file=sys.stderr)
                return 2
            code = docker_p2p(a.model, a.keep, a.node_lang, logs_dir, a.latency_baseline,
                              build=not a.no_build, models_dir=models_dir, e2e_check=a.e2e_check,
                              browser=a.browser, chromium=a.chromium, backend=a.backend, gpu_count=a.gpu_count,
                              gpu_vendor=a.gpu_vendor)
        elif a.command == "docker-multi":
            code = docker_multi(a.keep, a.node_lang, logs_dir, build=not a.no_build)
        elif a.command == "docker-negative":
            code = docker_negative(a.keep, a.node_lang, logs_dir, build=not a.no_build)
        elif a.command == "docker-restart":
            code = docker_restart(a.keep, a.node_lang, logs_dir, build=not a.no_build)
        elif a.command == "docker-federation":
            code = docker_federation(a.keep, a.node_lang, logs_dir, build=not a.no_build, via_reach=a.via_reach)
        elif a.command == "docker-hub-site":
            code = docker_hub_site(a.keep, a.node_lang, logs_dir, build=not a.no_build)
        elif a.command == "docker-selftrain":
            code = docker_selftrain(a.keep, a.node_lang, logs_dir, build=not a.no_build)
        else:
            code = docker_sharded(a.keep, a.net_prefix, logs_dir)
    finally:
        # Written even when the test raised, so a failed run still leaves its report.
        if REPORT is not None and report_path is not None:
            try:
                REPORT.write(report_path, code)
            except (OSError, RuntimeError) as exc:
                print(f"ERROR: could not write the test report: {clean_text(exc)}", file=sys.stderr, flush=True)
                report_written = False
            REPORT = None
    return 2 if code == 0 and not report_written else code


def main() -> int:
    if sys.version_info < (3, 10):
        print("Python 3.10+ is required. Install it with the platform setup script, then rerun this command.", file=sys.stderr)
        return 2
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("setup", help="install toolchains and isolated project dependencies")
    s.add_argument("--skip-toolchains", action="store_true", help="only create the venv and install project dependencies")
    sub.add_parser("doctor", help="check installed development tools")
    t = sub.add_parser("test", help="run all unit/build checks")
    t.add_argument("--e2e", action="store_true", help="also run the live Ollama node matrix")
    d = sub.add_parser("docker-node", help="run the Docker Go gateway + Python node smoke stack (mock Ollama)")
    d.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the smoke test")
    dp = sub.add_parser("docker-p2p", help="run the real Ollama + Go gateway + node Docker integration")
    dp.add_argument("--model", default="llama3.2:1b")
    dp.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the smoke test")
    dp.add_argument("--node-lang", default="python", choices=NODE_LANGS,
                    help="node implementation to run (default: python)")
    dp.add_argument("--latency-baseline", type=int, default=0, metavar="N",
                    help="after the smoke checks, send N streamed and N non-streamed fixed requests and "
                         f"record the gateway's latency histograms (0 = off, default; at most {MAX_BASELINE_REQUESTS})")
    dp.add_argument("--no-build", action="store_true",
                    help="use the p2p-ai/* images already on this host instead of building them")
    dp.add_argument("--no-pull", action="store_true",
                    help="do not download the model: copy it from a local Ollama models folder (--models-dir)")
    dp.add_argument("--models-dir", type=Path, default=None, metavar="DIR",
                    help="with --no-pull: the Ollama models folder to copy from "
                         "(default: OLLAMA_MODELS, else ~/.ollama/models)")
    dp.add_argument("--backend", default="cpu", choices=("cpu", "gpu"),
                    help="cpu (default): no GPU device is reserved. gpu: opt-in, reserves GPU device(s) for Ollama "
                         "through Compose and bounds the jobs; the GPU may also draw your screen (see the warning)")
    dp.add_argument("--gpu-count", type=int, default=1, metavar="N",
                    help=f"with --backend gpu: number of GPU devices to reserve, 1-{GPU_MAX_COUNT} (default 1)")
    dp.add_argument("--gpu-vendor", default="auto", choices=GPU_VENDORS,
                    help="with --backend gpu: auto/nvidia uses Compose device reservations; "
                         "rocm maps /dev/kfd and /dev/dri with video/render groups on Linux (PRC-E-02)")
    dp.add_argument("--e2e-check", action="store_true",
                    help="also run scripts/e2e_check.py (the native matrix's API check) through the stack's ingress")
    dp.add_argument("--browser", action="store_true",
                    help="also run the web app's real-browser Compose test (needs `npm ci` in P2P-AI-Web/TypeScript)")
    dp.add_argument("--chromium", type=Path, default=None, metavar="FILE",
                    help="with --browser: a Chromium binary for Playwright instead of its own download")
    dm = sub.add_parser("docker-multi",
                        help="run the two-node Docker test (mock Ollama): routing per model, failover, restart")
    dm.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the test")
    dm.add_argument("--node-lang", default="python", choices=NODE_LANGS,
                    help="node implementation of both nodes (default: python)")
    dm.add_argument("--no-build", action="store_true",
                    help="use the p2p-ai/* images already on this host instead of building them")
    dst = sub.add_parser("docker-selftrain",
                         help="run the self-training Docker test (mock Ollama): idle evaluation jobs from opted-in node containers")
    dst.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the test")
    dst.add_argument("--node-lang", default="python", choices=NODE_LANGS,
                     help="node implementation of both nodes (default: python)")
    dst.add_argument("--no-build", action="store_true",
                     help="use the p2p-ai/* images already on this host instead of building them")
    dn = sub.add_parser("docker-negative",
                        help="run the negative Docker test (mock Ollama): forged commands, rogue nodes, a stale node")
    dn.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the test")
    dn.add_argument("--node-lang", default="python", choices=NODE_LANGS,
                    help="node implementation under test (default: python)")
    dn.add_argument("--no-build", action="store_true",
                    help="use the p2p-ai/* images already on this host instead of building them")
    dr = sub.add_parser("docker-restart",
                        help="run the restart and key-rotation Docker test (mock Ollama): gateway and node restarts, new keys")
    dr.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the test")
    dr.add_argument("--node-lang", default="python", choices=NODE_LANGS,
                    help="node implementation under test (default: python)")
    dr.add_argument("--no-build", action="store_true",
                    help="use the p2p-ai/* images already on this host instead of building them")
    df = sub.add_parser("docker-federation",
                        help="run the federation Docker test (mock Ollama): a hub, two member gateways, approval, trust, revocation")
    df.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the test")
    df.add_argument("--node-lang", default="python", choices=NODE_LANGS,
                    help="node implementation of both members' nodes (default: python)")
    df.add_argument("--no-build", action="store_true",
                    help="use the p2p-ai/* images already on this host instead of building them")
    df.add_argument("--via-reach", action="store_true",
                    help="hub behind one NAT, members behind another, member links only through a relay (ADR-026 phase 3)")
    dh = sub.add_parser("docker-hub-site",
                        help="run the Federation Hub site Docker test (mock Ollama): the federation stack plus the site, pool requests, clusters")
    dh.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the test")
    dh.add_argument("--node-lang", default="python", choices=NODE_LANGS,
                    help="node implementation of both members' nodes (default: python)")
    dh.add_argument("--no-build", action="store_true",
                    help="use the p2p-ai/* images already on this host instead of building them")
    ds = sub.add_parser("docker-sharded",
                        help="run the two-container sharded inference test (gateway-signed plan, real model, mTLS)")
    ds.add_argument("--keep", action="store_true", help="leave the containers and volumes running after the test")
    ds.add_argument("--net-prefix", default="10.213.77",
                    help="first three octets of the test network's /24 (default: 10.213.77)")
    for docker_cmd in (d, dp, dm, dst, dn, dr, df, dh, ds):
        docker_cmd.add_argument("--report", metavar="FILE",
                                help="also write a JSON test report to FILE (docs/commands/p2p-test-report.md)")
        docker_cmd.add_argument("--logs", metavar="DIR",
                                help="save all container logs of the run to DIR/<project>.log before cleanup")
    m = sub.add_parser("matrix", help="run live Go gateway x node-language matrix against host Ollama")
    m.add_argument("--gateways", default="go", choices=["go"], help="go (the only gateway since ADR-031)")
    m.add_argument("--nodes", default="all", help="python,ts,go,rust,cpp or all")
    m.add_argument("--model", default="granite4:3b")
    m.add_argument("--ollama-url", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))
    sub.add_parser("stack-up", help="start the root web + Go gateway + Ollama development stack (the gateway asks Ollama directly; no node runs)")
    sub.add_parser("stack-down", help="stop the root development stack")
    dv = sub.add_parser("dev", help="dev up|down|status: Windows+Linux dev stack with one shared project store (NX-5)")
    dv.add_argument("dev_action", choices=("up", "down", "status", "debug", "exec"))
    dv.add_argument("service", nargs="?", help="debug/exec: the service (debug: gateway or tools-node)")
    dv.add_argument("argv", nargs=argparse.REMAINDER, help="exec: -- <command> [args...] (no shell)")
    dv.add_argument("--launch-file", metavar="PATH", help="debug: write the VS Code attach config here")
    dv.add_argument("--force", action="store_true", help="debug: overwrite an existing --launch-file")
    dv.add_argument("--debug-port", type=int, default=None, help="debug: host loopback port (default 2345 Go, 5678 Python)")
    dv.add_argument("--dry-run", action="store_true", help="up: print the plan and the Compose document, start nothing")
    dv.add_argument("--port", type=int, default=8080, help="loopback port of the gateway API (default 8080)")
    dv.add_argument("--node-lang", default="python", choices=NODE_LANGS, help="tools node implementation (default python)")
    dv.add_argument("--env-file", type=Path, default=None, help="secrets file (default deploy/.env when present)")
    dv.add_argument("--purge", action="store_true", help="down: also delete the volumes, including the project store")
    a = ap.parse_args()
    try:
        if a.command == "dev":
            return dev_command(a)
        if a.command == "setup":
            return setup(a.skip_toolchains)
        if a.command == "doctor":
            return doctor()
        if a.command == "test":
            return test(a.e2e)
        if a.command in ("docker-node", "docker-p2p", "docker-multi", "docker-negative", "docker-restart",
                         "docker-federation", "docker-hub-site", "docker-sharded", "docker-selftrain"):
            return docker_command(a)
        if a.command == "matrix":
            py = str(venv_python() if venv_python().exists() else Path(sys.executable))
            cmd = [py, str(ROOT / "scripts/e2e-matrix.py"), "--gateways", a.gateways,
                   "--nodes", a.nodes, "--model", a.model, "--ollama-url", a.ollama_url]
            return run(cmd, env=environment())
        if a.command == "stack-up":
            problem = rootless_podman_limits_problem()
            if problem:
                print("Cannot run stack-up: " + problem, file=sys.stderr)
                return 3
            return stack("up")
        if a.command == "stack-down":
            return stack("down")
    except (OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
