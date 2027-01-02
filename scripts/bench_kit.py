#!/usr/bin/env python3
"""bench_kit.py: build and check the benchmark kit that the desktop installers can ship (plan rows NBS-40, NBS-42).

Purpose
    With this kit the desktop app can offer the computer as a benchmark provider without any other installation. It is one
    folder with everything `p2pbench` needs to score Hugging Face models on the processor:
      bin/        p2pbench (this repository), nexus-runtime and nexus-bench (nexus-engine)
      adapters/   the NEXUS adapters of nexus-engine and this repository's runner
      packs/      the signed test packs, one folder per benchmark
      python/     Windows only: the pinned Python from python.org (Linux uses the system's)
      licences/   the licence texts of all of it
      KIT.json    what the kit is made of; SHA256SUMS  every other file with its digest
    `scripts/release_app.py build --bench-kit DIR` puts it into the installer as the resource `bench-kit/`. The app
    (P2P-AI-Desktop/core/src/bench_kit.rs) checks every file before it starts anything from it.
    Subcommands:
      packs   make the signed test packs from their pinned public sources
      build   put a kit for this operating system together
      verify  check a kit folder
    Docs: docs/commands/bench-kit.md.

Inputs and trust boundaries
    * Arguments (release operator, trusted). The out folder must be new or empty (CWE-73).
    * This repository, a nexus-engine checkout and the nexus-database checkout beside it: reviewed commits, all written into
      KIT.json. Go modules and crates are verified by go.sum and Cargo.lock (CWE-494).
    * Test packs: `nexus-bench pack verify` checks signature, licence and digests of each. python.org: accepted only with
      the SHA-256 pinned in P2P-AI-Nodes/Go/internal/packs/manifest.json (CWE-494).

Security controls
    * subprocess argument lists only, never a shell (CWE-78). Every name in a kit must match NAME, no links, no file that is
      not listed: nothing unexpected rides along in an installer (CWE-22, CWE-59, NIST SI-7).
    * The programs contain no path of the person who built them (CWE-200): Go with -trimpath, Rust with remapped prefixes,
      and the finished files are searched for the home folder.
    * Licence gate: a crate or Go module whose licence is not on the allow-list of third_party_notices.py stops the build
      (NIST SP 800-161 SR-3).
    * A kit made from changed files or from programs that were built before (--prebuilt) is marked `test_build`, and
      release_app.py refuses it for a release (NIST CM-2).

Dependencies
    Python 3.11+ standard library (the adapters need the same); git; Go; cargo (also with --prebuilt, for the licences).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_bin  # same folder: run, tool and sha256 of the other programs an installer ships
import third_party_notices

ROOT = Path(__file__).resolve().parent.parent
NODES = ROOT / "P2P-AI-Nodes" / "Go"
PINS = NODES / "internal" / "packs" / "manifest.json"
FORMAT = "p2p-bench-kit-v1"
KIT, SUMS = "KIT.json", "SHA256SUMS"
OSES = ("linux", "windows")
PROGRAMS = ("p2pbench", "nexus-runtime", "nexus-bench")
ENGINE_PROGRAMS = PROGRAMS[1:]
RUNNER = "p2pbench_nexus_hf_runner.py"
ADAPTERS = ("nbs_adapters.py", "ifeval_checks.py")
SUITES = ("gsm8k", "math-500", "bbh", "mmlu-pro", "ifeval")
PACK_FILES = ("pack.json", "items.jsonl")
# Every file name a kit may have. bench_kit.rs has the same rule.
NAME = re.compile(r"KIT\.json|bin/(p2pbench|nexus-runtime|nexus-bench)(\.exe)?|packs/[a-z0-9-]{1,64}/(pack\.json|items\.jsonl)"
                  r"|(adapters|licences|python)/[A-Za-z0-9_][A-Za-z0-9._-]{0,79}")
MAX_ZIP = 64 << 20  # the pinned Python is about 12 MB (CWE-400)


class KitError(native_bin.NativeBinError):
    """A step failed; the message is safe to print."""


def host_os() -> str:
    """The OS of this computer, from OSES."""
    name = {"linux": "linux", "win32": "windows"}.get(sys.platform)
    if not name:
        raise KitError("the benchmark kit is built on Linux or Windows")
    return name


def exe(program: str, target_os: str) -> str:
    """The file name of a program on `target_os`."""
    return program + (".exe" if target_os == "windows" else "")


def new_folder(path: Path) -> Path:
    """`path` as an absolute, empty folder. SECURITY: never mix in files from an earlier build (NIST SI-7)."""
    path = path.expanduser().resolve()
    if path.exists() and any(path.iterdir()):
        raise KitError(f"{path} is not empty")
    path.mkdir(parents=True, exist_ok=True)
    return path


def commit_of(repo: Path) -> tuple[str, bool]:
    """(commit, whether a tracked file was changed since) of a git checkout."""
    def git(*args: str) -> str:
        done = subprocess.run([native_bin.tool("git"), *args], cwd=repo, capture_output=True, text=True, timeout=120, check=False)
        if done.returncode != 0:
            raise KitError(f"git {args[0]} failed in {repo}")
        return done.stdout.strip()
    return git("rev-parse", "HEAD"), bool(git("status", "--porcelain", "--untracked-files=no"))


def engine_env(engine: Path) -> dict[str, str]:
    """The environment for building the engine's programs: stripped, and without this computer's folder names.

    SECURITY: Rust writes the paths of the sources into panic messages, so a user name would be public (CWE-200). The
    encoded form allows spaces in a path, and it replaces RUSTFLAGS and Cargo's own setting, so no flag of this computer
    (`target-cpu=native`) reaches a program that others run. The compiler is the one that nexus-engine pins.
    """
    home = Path.home()
    # Where sources can be; nexus-engine builds with nexus-database beside it. rustc uses the last prefix that fits.
    names = {home: "home", engine: "nexus-engine", engine.parent / "nexus-database": "nexus-database",
             Path(os.environ.get("CARGO_HOME") or home / ".cargo"): "cargo"}
    flags = [f"--remap-path-prefix={path}={name}" for path, name in names.items()]
    return {**os.environ, "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags), "CARGO_PROFILE_RELEASE_STRIP": "symbols",
            "CARGO_TARGET_DIR": str(engine / "target")}


def refuse_home_path(program: Path) -> None:
    """Fails when `program` contains the path of the home folder, and with it the name of whoever builds it (CWE-200)."""
    home = Path.home()
    if home == Path("/root"):
        return  # nobody's name, and nexus-runtime has it on its own list of folders to stay out of
    data, text = program.read_bytes(), str(home) + os.sep
    for form in {text, text.replace("\\", "/"), text.replace("\\", "\\\\")}:
        if form.encode() in data:
            # Microsoft's C compiler has no documented option that maps paths, so there the sources must lie elsewhere.
            raise KitError(f"{program.name} contains the path of your home folder; set CARGO_HOME to a folder outside it, "
                           "and keep the checkouts outside it too")


def engine_program(engine: Path, name: str) -> Path:
    """A built program of nexus-engine, for the steps that only use it."""
    for kind in ("release", "debug"):
        path = engine / "target" / kind / exe(name, host_os())
        if path.is_file():
            return path
    raise KitError(f"{name} is not built in {engine / 'target'}")


def make_packs(engine: Path, out: Path, key_dir: Path, suites: list[str]) -> None:
    """Downloads each test set at its pinned revision, converts it and signs it as a pack into out/<suite>."""
    adapters, bench = engine / "scripts" / "bench" / ADAPTERS[0], engine_program(engine, "nexus-bench")
    out = new_folder(out)
    for suite in suites:
        with tempfile.TemporaryDirectory(prefix="p2p-bench-packs-") as t:
            src, items = Path(t) / "src", Path(t) / "items"
            for step in (["fetch", suite, "--out-dir", str(src)], ["items", suite, "--src", str(src), "--out-dir", str(items)]):
                native_bin.run([sys.executable, "-I", "-B", str(adapters), *step], ROOT, dict(os.environ))
            native_bin.run([str(bench), "pack", "build", str(items / "spec.json"), "--items", str(items / "items.jsonl"),
                            "--out-dir", str(out / suite), "--key-dir", str(key_dir), "--pq"], ROOT, dict(os.environ))


def add_packs(bench: Path, packs: Path, out: Path) -> dict[str, int]:
    """Copies every verified pack below `packs` into out/<suite>. Returns the number of questions per suite."""
    count = {}
    for folder in sorted(p for p in packs.iterdir() if p.is_dir()):
        suite = folder.name
        if suite not in SUITES or sorted(p.name for p in folder.iterdir()) != sorted(PACK_FILES):
            raise KitError(f"{folder} is not a pack that a kit can hold ({' and '.join(PACK_FILES)} of {', '.join(SUITES)})")
        done = subprocess.run([str(bench), "pack", "verify", str(folder)], capture_output=True, text=True, timeout=600, check=False)
        if done.returncode != 0:
            raise KitError(f"pack {suite} refused: {done.stderr.strip()[:200]}")
        info = json.loads(done.stdout)
        # SECURITY: a pack in the wrong folder would score models with other questions than the job names (CWE-345).
        if info["benchmark"] != suite or not info["items_checked"]:
            raise KitError(f"pack {suite} is for {info['benchmark']} or has no questions")
        (out / suite).mkdir(parents=True)
        for name in PACK_FILES:
            shutil.copyfile(folder / name, out / suite / name)
        count[suite] = info["items"]["count"]
    if not count:
        raise KitError(f"no pack in {packs}")
    return count


def add_python(zip_file: Path | None, out: Path) -> str:
    """Unpacks the pinned Python for Windows into `out` and returns its version. Downloads it when no file is given."""
    pin = next(p for p in json.loads(PINS.read_text(encoding="utf-8"))["packs"] if p["name"] == "python" and p["os"] == "windows")
    if zip_file:
        data = zip_file.read_bytes()
    else:
        print("==> download", pin["url"], flush=True)
        # A fixed https address from a reviewed file; the proxy settings and certificates of the system apply.
        with urllib.request.urlopen(pin["url"], timeout=60) as answer:
            data = answer.read(MAX_ZIP + 1)
    # SECURITY: nothing is unpacked before the digest is right (CWE-494).
    if hashlib.sha256(data).hexdigest() != pin["sha256"]:
        raise KitError("the Python download does not have the pinned SHA-256")
    out.mkdir()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            # SECURITY: plain names only, so nothing is written outside `out` (CWE-22).
            if not NAME.fullmatch(f"python/{info.filename}"):
                raise KitError("the Python download has a file name that a kit can't hold")
            (out / info.filename).write_bytes(z.read(info))
    return pin["version"]


def add_licences(engine: Path, target_os: str, out: Path) -> None:
    """Writes every licence text the kit needs into `out`, after the licence gate."""
    out.mkdir()
    texts = {"NEXUS-P2P-LICENSE.txt": ROOT / "LICENSE", "NEXUS-P2P-NOTICE.txt": ROOT / "NOTICE",
             "TEST-SETS.txt": ROOT / "scripts" / "bench" / "test-sets-notice.txt"}
    texts |= {f"NEXUS-ENGINE-{name}.txt": engine / name for name in ("LICENSE-MIT", "LICENSE-APACHE", "NOTICE")}
    # NOTICE of nexus-engine points to these; it also says which of them only name programs that are not included.
    texts |= {f"NEXUS-ENGINE-{p.name}": p for p in sorted((engine / "third_party" / "licenses").glob("*.txt"))}
    for name, source in texts.items():
        shutil.copyfile(source, out / name)
    target = {"linux": "x86_64-unknown-linux-gnu", "windows": "x86_64-pc-windows-msvc"}[target_os]
    try:
        packages = third_party_notices.cargo_packages(engine / "Cargo.toml", [target], ENGINE_PROGRAMS)
        packages += third_party_notices.go_packages(NODES, "./cmd/p2pbench", target_os)
    except third_party_notices.NoticeError as exc:
        raise KitError(str(exc)) from exc
    text, refused = third_party_notices.build_notices("The NEXUS P2P benchmark kit", packages)
    if refused:
        raise KitError("licences that are not allowed: " + "; ".join(refused))
    (out / third_party_notices.OUTPUT_NAME).write_text(text, encoding="utf-8", newline="\n")


def build(engine: Path, packs: Path, out: Path, prebuilt: bool = False, python_zip: Path | None = None) -> dict:
    """Puts a kit for this computer's OS into the new or empty folder `out` and returns its KIT.json."""
    target_os, engine, out = host_os(), engine.expanduser().resolve(), new_folder(out)
    if platform.machine().lower() not in ("x86_64", "amd64"):
        raise KitError("the benchmark kit is built for x86_64 only so far")
    sources = {"network": ROOT, "engine": engine, "database": engine.parent / "nexus-database"}
    commits = {name: commit_of(repo) for name, repo in sources.items()}
    (out / "bin").mkdir()
    env = {**os.environ, "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"}
    native_bin.run([native_bin.tool("go"), "build", "-trimpath", "-ldflags=-s -w", "-o",
                    str(out / "bin" / exe("p2pbench", target_os)), "./cmd/p2pbench"], NODES, env)
    if not prebuilt:
        native_bin.run([native_bin.tool("cargo"), "build", "--release", "--locked",
                        *(a for p in ENGINE_PROGRAMS for a in ("-p", p))], engine, engine_env(engine))
    for program in ENGINE_PROGRAMS:
        name = exe(program, target_os)
        shutil.copyfile(engine / "target" / "release" / name, out / "bin" / name)
    if not prebuilt:
        for program in (out / "bin").iterdir():
            refuse_home_path(program)
    (out / "adapters").mkdir()
    for source in (*(engine / "scripts" / "bench" / a for a in ADAPTERS), ROOT / "scripts" / "bench" / RUNNER):
        shutil.copyfile(source, out / "adapters" / source.name)
    for program in (out / "bin").iterdir():
        program.chmod(0o755)
    kit = {"format": FORMAT, "os": target_os, "arch": "x86_64",
           "questions": add_packs(out / "bin" / exe("nexus-bench", target_os), packs.expanduser().resolve(), out / "packs"),
           "python": add_python(python_zip, out / "python") if target_os == "windows" else "",
           "commits": {name: commit for name, (commit, _) in commits.items()},
           "test_build": prebuilt or any(changed for _, changed in commits.values())}
    add_licences(engine, target_os, out / "licences")
    (out / KIT).write_text(json.dumps(kit, indent=1) + "\n", encoding="utf-8", newline="\n")
    names = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    (out / SUMS).write_text("".join(f"{native_bin.sha256(out / n)}  {n}\n" for n in names), encoding="ascii", newline="\n")
    return verify(out, target_os)


def verify(folder: Path, target_os: str) -> dict:
    """Checks a kit folder for `target_os` and returns its KIT.json.

    Raises KitError when a file is missing, changed, not listed, a link or oddly named, and when a needed one is not
    there (fail closed, CWE-20, NIST SI-7).
    """
    folder = folder.expanduser().resolve()
    if not (folder / SUMS).is_file():
        raise KitError(f"{folder} is not a benchmark kit")
    want: dict[str, str] = {}
    for line in (folder / SUMS).read_text(encoding="ascii", errors="replace").splitlines():
        digest, _, name = line.partition("  ")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or not NAME.fullmatch(name) or name in want:
            raise KitError(f"{SUMS} has a line that is not valid")
        want[name] = digest
    found = set()
    for path in folder.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise KitError(f"{path.name} is not a plain file")
        if path.is_file():
            found.add(path.relative_to(folder).as_posix())
    need = {KIT, *(f"bin/{exe(p, target_os)}" for p in PROGRAMS), *(f"adapters/{a}" for a in (*ADAPTERS, RUNNER)),
            f"licences/{third_party_notices.OUTPUT_NAME}"} | ({"python/python.exe"} if target_os == "windows" else set())
    if found != {*want, SUMS} or not need <= found:
        odd = sorted((found ^ {*want, SUMS}) | (need - found))
        raise KitError(f"files that are missing or not expected: {', '.join(odd[:5])}")
    for name, digest in want.items():
        if native_bin.sha256(folder / name) != digest:
            raise KitError(f"{name} does not match {SUMS}")
    kit = json.loads((folder / KIT).read_text(encoding="utf-8"))
    suites = {n.split("/")[1] for n in want if n.startswith("packs/")}
    if (kit.get("format"), kit.get("os")) != (FORMAT, target_os) or not suites or suites != set(kit.get("questions", {})) \
            or any(f"packs/{s}/{f}" not in want for s in suites for f in PACK_FILES):
        raise KitError(f"{KIT} does not fit this kit")
    return kit


def main(argv: list[str] | None = None) -> int:
    """Runs one subcommand. Exit 0 on success, 1 on failure, 2 on usage."""
    ap = argparse.ArgumentParser(description="Build and check the benchmark kit for the desktop installers.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("packs", help="make the signed test packs from their pinned public sources")
    p.add_argument("--engine", required=True, help="nexus-engine checkout with a built nexus-bench")
    p.add_argument("--out", required=True, help="new or empty folder; gets one folder per suite")
    p.add_argument("--key-dir", required=True, help="folder with the key that signs the packs (made on first use)")
    p.add_argument("--suite", action="append", choices=SUITES, help="only this one (repeatable; default: all)")
    b = sub.add_parser("build", help="put a kit for this OS together")
    b.add_argument("--engine", required=True, help="nexus-engine checkout")
    b.add_argument("--packs", required=True, help="folder with one pack folder per suite")
    b.add_argument("--out", required=True, help="new or empty folder for the kit")
    b.add_argument("--prebuilt", action="store_true", help="take the engine's programs from target/release as they are (test kit)")
    b.add_argument("--python-zip", default=None, help="Windows: the pinned Python download, if it is on this computer already")
    v = sub.add_parser("verify", help="check a kit folder")
    v.add_argument("--dir", required=True, help="folder written by build")
    v.add_argument("--os", choices=OSES, default=None, help="OS the kit is for (default: this computer's)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "packs":
            make_packs(Path(a.engine).expanduser().resolve(), Path(a.out), Path(a.key_dir).expanduser().resolve(), a.suite or list(SUITES))
            return 0
        if a.cmd == "build":
            kit = build(Path(a.engine), Path(a.packs), Path(a.out), a.prebuilt, Path(a.python_zip) if a.python_zip else None)
        else:
            kit = verify(Path(a.dir), a.os or host_os())
    except (native_bin.NativeBinError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print("benchmark kit OK:", ", ".join(f"{s} ({n})" for s, n in kit["questions"].items()), "- TEST BUILD" if kit["test_build"] else "")
    return 0


if __name__ == "__main__":
    sys.exit(main())
