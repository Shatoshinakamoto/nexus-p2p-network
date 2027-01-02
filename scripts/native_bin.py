#!/usr/bin/env python3
"""native_bin.py: build and check the built-in sandbox programs the desktop installers ship (ADR-057).

Purpose
    The desktop app's Built-in sandbox engine (P2P-AI-Desktop/core/src/builtin.rs) runs three programs (and, on Linux, the web runner p2pweb, NB7) and the hosting program p2phost from
    `<setup>/native-bin/`: the Go node `p2pnode`, the sandbox runner `p2psandbox` and the Rust helper
    `p2p-nativebox`. This script builds them for the host operating system into one folder with a
    `SHA256SUMS` list, and checks such a folder. `scripts/release_app.py build --native-bin <folder>` then
    puts the folder into the installer as the resource `native-bin/`, and the app copies the programs into
    the setup after checking every hash (builtin::install_bundled).
    Subcommands:
      build   --out DIR   build the programs for this OS (Linux or Windows; p2phost on both, p2pweb on Linux) into DIR and write SHA256SUMS.
      verify  --dir DIR   check that DIR holds exactly the programs for --os and that they match SHA256SUMS.
    Docs: docs/commands/native-bin.md.

Inputs and trust boundaries
    * Arguments (release operator, trusted). --os is an allow-list; DIR must be a new or empty folder for build
      (nothing outside it is written) (CWE-20, CWE-73).
    * The source tree of this repository (reviewed commits). Go modules and crates are verified by go.sum and
      Cargo.lock (`go build -mod=readonly`, `cargo build --locked`) (CWE-494).

Security controls
    * subprocess argument lists only, never a shell (CWE-78); fixed program names (CWE-22, CWE-426).
    * Reproducible-leaning builds: `go build -trimpath` and CGO off, so no build paths or user names end up in the
      programs (CWE-200); `cargo build --release --locked`.
    * Integrity: SHA256SUMS over every program (NIST SI-7); the release's own signed SHA256SUMS covers the
      installer that carries them (release_app.py sign). The app re-checks every hash before it copies a program.
    * The Windows helper is built with nativebox/.cargo/config.toml, which keeps Microsoft's MXC telemetry
      component out of the build (docs/SECURITY-LOG.md 2026-12-06).

Dependencies
    Python 3.9+ standard library; Go (the version in P2P-AI-Nodes/Go/go.mod); Rust stable (on Windows the MSVC
    toolchain, as release_app.py uses).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GO_DIR = ROOT / "P2P-AI-Nodes" / "Go"
NATIVEBOX_DIR = ROOT / "P2P-AI-Nodes" / "nativebox"
# The three programs, in the order builtin.rs lists them (builtin::PROGRAMS).
PROGRAMS = ("p2pnode", "p2psandbox", "p2p-nativebox")
# Go programs besides the engine's three: the brokered web runner p2pweb (ADR-057 NB7, Linux only so far) and the hosting
# program p2phost (the app's Storage and sites page, docs/features/peer-hosting.md).
# builtin.rs treats them as optional in SHA256SUMS, but when one is listed its hash is checked like the others.
EXTRA_GO = {"linux": ("p2pweb", "p2phost"), "windows": ("p2phost",)}
OSES = ("linux", "windows")
SUMS = "SHA256SUMS"
# Largest program accepted (the app refuses anything larger too, builtin::MAX_PROGRAM_BYTES).
MAX_BYTES = 256 << 20


class NativeBinError(Exception):
    """A build or check step failed; the message is safe to print."""


def host_os() -> str:
    """The OS name of this computer, from OSES; anything else is an error (macOS comes with NB6)."""
    if sys.platform.startswith("linux"):
        return "linux"
    if os.name == "nt":
        return "windows"
    raise NativeBinError("the built-in sandbox programs are built on Linux or Windows only (macOS: NB6)")


def file_names(target_os: str) -> list[str]:
    """The program file names for an OS (with .exe on Windows): the three programs, then EXTRA_GO for that OS."""
    return [p + (".exe" if target_os == "windows" else "") for p in PROGRAMS + EXTRA_GO.get(target_os, ())]


def sha256(path: Path) -> str:
    """SHA-256 of a file as lowercase hex, refusing files larger than MAX_BYTES (resource limit, CWE-400)."""
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            total += len(chunk)
            if total > MAX_BYTES:
                raise NativeBinError(f"{path.name} is larger than {MAX_BYTES} bytes")
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], cwd: Path, env: dict[str, str]) -> None:
    """Run one build command (argument list, no shell) and fail on a non-zero exit."""
    print("==>", " ".join(cmd), flush=True)
    # SECURITY: list form, never shell=True (CWE-78).
    rc = subprocess.run(cmd, cwd=cwd, env=env, check=False, timeout=3600).returncode
    if rc != 0:
        raise NativeBinError(f"{cmd[0]} exited with {rc}")


def tool(name: str) -> str:
    """Full path of a host tool (go, cargo); an error when it is missing."""
    found = shutil.which(name)
    if not found:
        raise NativeBinError(f"{name} not found on PATH")
    return found


def build(out: Path) -> Path:
    """Build the programs for this OS into `out` (new or empty) and write SHA256SUMS; return the list path."""
    target_os = host_os()
    out = out.expanduser().resolve()
    if out.exists() and any(out.iterdir()):
        # SECURITY: never mix in files from an earlier build or another source (NIST SI-7).
        raise NativeBinError(f"{out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    names = file_names(target_os)
    env = dict(os.environ)
    # SECURITY: no cgo (no C toolchain in the trust base), module files must not change during the build.
    env.update({"CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"})
    go_progs = PROGRAMS[:2] + EXTRA_GO.get(target_os, ())
    go_names = names[:2] + names[3:]
    for prog, name in zip(go_progs, go_names):
        # SECURITY: fixed ./cmd/<name> package paths from this repository only (CWE-426).
        run([tool("go"), "build", "-trimpath", "-ldflags=-s -w", "-o", str(out / name), f"./cmd/{prog}"], GO_DIR, env)
    renv = dict(os.environ)
    if target_os == "windows":
        renv.setdefault("RUSTUP_TOOLCHAIN", "stable-x86_64-pc-windows-msvc")
    run([tool("cargo"), "build", "--release", "--locked"], NATIVEBOX_DIR, renv)
    shutil.copyfile(NATIVEBOX_DIR / "target" / "release" / names[2], out / names[2])
    if target_os == "linux":
        for n in names:
            (out / n).chmod(0o755)
    lines = "".join(f"{sha256(out / n)}  {n}\n" for n in names)
    (out / SUMS).write_text(lines, encoding="ascii", newline="\n")
    print(f"wrote {out / SUMS}")
    return out / SUMS


def verify(folder: Path, target_os: str) -> None:
    """Check that `folder` holds exactly SHA256SUMS and the programs for target_os (file_names), all matching.

    Raises NativeBinError on any extra file, missing file, bad line or hash mismatch (fail closed, CWE-20).
    """
    folder = folder.expanduser().resolve()
    names = file_names(target_os)
    present = sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []
    if present != sorted(names + [SUMS]):
        raise NativeBinError(f"{folder} must hold exactly {', '.join(names)} and {SUMS}")
    want: dict[str, str] = {}
    for line in (folder / SUMS).read_text(encoding="ascii").splitlines():
        if not line:
            continue
        digest, sep, name = line.partition("  ")
        ok = sep and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest) and name in names
        if not ok or name in want:
            raise NativeBinError(f"{SUMS} has a line that is not valid")
        want[name] = digest
    if sorted(want) != sorted(names):
        raise NativeBinError(f"{SUMS} does not list every program")
    for name, digest in want.items():
        if sha256(folder / name) != digest:
            raise NativeBinError(f"{name} does not match {SUMS}")


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and run one subcommand. Exit 0 on success, 1 on failure, 2 on usage."""
    ap = argparse.ArgumentParser(description="Build and check the built-in sandbox programs for the desktop installers.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the programs for this OS (three, plus p2phost, and p2pweb on Linux)")
    b.add_argument("--out", required=True, help="new or empty folder for the programs and SHA256SUMS")
    v = sub.add_parser("verify", help="check a native-bin folder")
    v.add_argument("--dir", required=True, help="folder written by build")
    v.add_argument("--os", choices=OSES, default=None, help="OS the programs are for (default: this computer's)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "build":
            build(Path(a.out))
        else:
            verify(Path(a.dir), a.os or host_os())
            print("native-bin OK")
    except (NativeBinError, OSError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
