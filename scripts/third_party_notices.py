#!/usr/bin/env python3
"""third_party_notices.py: licence check and THIRD-PARTY-NOTICES.txt for the Tauri desktop apps.

Purpose
    The P2P-AI desktop app (P2P-AI-Desktop/app) and the P2P-AI IDE (separate repository) ship
    third-party Rust crates and npm packages inside their installers. Their licences (MIT, BSD,
    Apache-2.0, MPL-2.0, ...) require the copyright and licence text to travel with every binary
    copy. This script:
      1. lists every third-party package that can end up in the app: the Rust crates Cargo
         resolves for the given target triples, and the npm packages in package-lock.json that are
         not dev-only (the bundled web UI);
      2. checks each declared licence against an allow-list (POLICY below) and fails on anything
         else, such as GPL, AGPL, SSPL, a missing licence or a licence file reference only;
      3. writes THIRD-PARTY-NOTICES.txt: each distinct licence text once, with the packages and
         versions it covers, sorted so the output is the same on every machine.
    The release script (scripts/release_app.py) runs `--check` before every installer build, so
    an installer never ships with a stale or failing notices file. The file is committed next to
    tauri.conf.json and bundled as an app resource.
    scripts/bench_kit.py uses the same functions for the programs of the benchmark kit (Rust crates and Go modules).

Usage
    python3 -I scripts/third_party_notices.py --app-dir P2P-AI-Desktop/app [--check]
    (docs/commands/third-party-notices.md lists every flag.)

Inputs and trust boundaries
    * --app-dir (operator, trusted path): a Tauri app folder with package.json, package-lock.json,
      node_modules/ (after `npm ci`) and src-tauri/Cargo.toml.
    * package-lock.json, `cargo metadata` JSON and the licence files inside node_modules/ and the
      Cargo registry are third-party data (untrusted content). They are only parsed and copied as
      text; nothing in them is executed. Package names are allow-list checked before they are
      used in a path (CWE-22), licence files are read with a size cap (CWE-400) and decoded as
      UTF-8 with replacement, and control characters are stripped before writing (CWE-116).

Security controls
    * Supply chain licence gate (NIST SP 800-161 SR-3/SR-4, SSDF PO.1.3, CISA Secure by Design):
      deny by default; only licences on the reviewed allow-list pass.
    * No network: Cargo runs with --locked --offline, npm data comes from the lockfile and the
      installed tree (`npm ci` already verified integrity hashes).
    * subprocess argument lists only, no shell (CWE-78); bounded run time (CWE-400).

Dependencies
    Python 3.9+ standard library and cargo (already required to build the apps). No new packages.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import licence_review  # same folder: recognises the licence of a Go module by its text

# Target triples whose crates can be compiled into a shipped app (Windows, Linux, macOS on x64/arm64).
# Passing all of them makes one notices file valid for every installer.
DEFAULT_TARGETS = [
    "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin", "aarch64-apple-darwin",
]

# SECURITY: licence allow-list (deny by default). Reviewed 2026-11-17 for an Apache-2.0 project that
# ships binaries (docs/files/licence-review.md has the reasoning per licence). MPL-2.0 is allowed
# because it is file-level copyleft: unmodified MPL files may ship in a larger work under other
# terms, as long as their source stays available (it is, on crates.io / npm, and the notices file
# says so). Anything else, including GPL/LGPL/AGPL, needs a new review and a new entry here.
POLICY = {
    "MIT", "MIT-0", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Zlib", "0BSD", "CC0-1.0", "Unlicense", "BSL-1.0", "Unicode-3.0", "Unicode-DFS-2016",
    "MPL-2.0", "CDLA-Permissive-2.0", "BlueOak-1.0.0",
}
# MPL-2.0 packages get a pointer to their source in the notices file (MPL-2.0 section 3.2).
SOURCE_NOTE_LICENCES = {"MPL-2.0"}

# Package names as npm and crates.io allow them; checked before a name becomes part of a path (CWE-22).
NPM_NAME_RE = re.compile(r"^(@[a-z0-9][a-z0-9._-]{0,213}/)?[a-z0-9][a-z0-9._-]{0,213}$")
LICENCE_FILE_RE = re.compile(r"^(licen[cs]e|copying|notice|unlicense)([-._][a-z0-9._-]{0,40})?$", re.IGNORECASE)
MAX_LICENCE_BYTES = 256 * 1024  # SECURITY: cap per licence file (CWE-400).
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
OUTPUT_NAME = "THIRD-PARTY-NOTICES.txt"


class NoticeError(Exception):
    """A check failed; the message is safe to print."""


def licence_ok(expr: str) -> bool:
    """Return True if an SPDX-style licence expression is satisfied by POLICY.

    Args:
        expr: the package's declared licence, e.g. "MIT OR Apache-2.0", "(MIT OR Apache-2.0) AND
            Unicode-3.0" or the old Cargo form "MIT/Apache-2.0".
    Returns:
        True when every AND-term has at least one allowed OR-alternative. Unknown syntax is
        treated as not allowed (fail closed).
    """
    if not expr or not expr.strip():
        return False
    text = expr.replace("/", " OR ").strip()
    # Remove one level of parentheses per term: SPDX expressions in these lockfiles are shallow.
    for term in re.split(r"\s+AND\s+", text):
        term = term.strip().strip("()").strip()
        options = [o.strip().strip("()").strip() for o in re.split(r"\s+OR\s+", term)]
        if not any(o in POLICY for o in options):
            return False
    return True


def read_text(path: Path) -> str:
    """Read a licence file as text with a size cap, removing control characters (CWE-116, CWE-400)."""
    data = path.read_bytes()[:MAX_LICENCE_BYTES]
    text = data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    return CONTROL_RE.sub("", text).strip() + "\n"


def licence_files(pkg_dir: Path) -> list[Path]:
    """Licence-like files at the top of a package folder (LICENSE, LICENSE-MIT, COPYING, NOTICE...)."""
    if not pkg_dir.is_dir():
        return []
    return sorted(p for p in pkg_dir.iterdir() if p.is_file() and not p.is_symlink() and LICENCE_FILE_RE.match(p.name))


def crates_of(meta: dict, programs: tuple[str, ...]) -> set[str]:
    """Package ids that are compiled into the workspace crates `programs`, or run to build them (no test-only crates)."""
    nodes = {node["id"]: node["deps"] for node in meta["resolve"]["nodes"]}
    todo = [p["id"] for p in meta["packages"] if not p.get("source") and p["name"] in programs]
    if len(todo) != len(programs):
        raise NoticeError(f"the workspace does not have all of {', '.join(programs)}")
    found = set(todo)
    while todo:
        for dep in nodes[todo.pop()]:
            if dep["pkg"] not in found and any(k["kind"] != "dev" for k in dep["dep_kinds"]):
                found.add(dep["pkg"])
                todo.append(dep["pkg"])
    return found


def cargo_packages(manifest: Path, targets: list[str], programs: tuple[str, ...] = ()) -> list[dict]:
    """Return third-party crates Cargo resolves for any of `targets`; with `programs`, only those of these crates.

    Each entry: {"eco": "crate", "name", "version", "license", "dir", "source"}.
    Raises:
        NoticeError: cargo failed (for example a stale Cargo.lock, which --locked refuses).
    """
    found: dict[tuple[str, str], dict] = {}
    for target in targets:
        # SECURITY: --locked keeps Cargo.lock authoritative; --offline means no network (SSDF PS.3).
        cmd = ["cargo", "metadata", "--format-version", "1", "--locked", "--offline",
               "--manifest-path", str(manifest), "--filter-platform", target]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=600, check=False)
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            raise NoticeError(f"cargo metadata did not run: {exc.__class__.__name__}") from None
        if proc.returncode != 0:
            tail = proc.stderr.decode("utf-8", "replace").strip().splitlines()[-3:]
            raise NoticeError("cargo metadata failed (run `cargo fetch --locked` first):\n" + "\n".join(tail))
        meta = json.loads(proc.stdout)
        resolved = crates_of(meta, programs) if programs else {node["id"] for node in meta["resolve"]["nodes"]}
        for p in meta["packages"]:
            # Path and workspace crates have no source: they are our own code (Apache-2.0).
            if p["id"] not in resolved or not p.get("source"):
                continue
            found[(p["name"], p["version"])] = {
                "eco": "crate", "name": p["name"], "version": p["version"],
                "license": p.get("license") or "", "dir": Path(p["manifest_path"]).parent,
                "source": f"https://crates.io/crates/{p['name']}/{p['version']}",
            }
    return list(found.values())


def go_packages(module_dir: Path, package: str, goos: str) -> list[dict]:
    """Return the Go modules compiled into `package` (for example `./cmd/p2pbench`) for `goos`, and Go itself.

    Go modules declare no licence, so it is recognised by the text of the licence file; an unknown text fails the policy.
    Raises:
        NoticeError: `go` failed.
    """
    def go(*args: str) -> str:
        # SECURITY: -mod=readonly keeps go.mod and go.sum authoritative (SSDF PS.3); argument list, no shell (CWE-78).
        try:
            proc = subprocess.run(["go", *args], cwd=module_dir, capture_output=True, timeout=600, check=False,
                                  env={**os.environ, "GOOS": goos, "CGO_ENABLED": "0", "GOFLAGS": "-mod=readonly"})
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            raise NoticeError(f"go did not run: {exc.__class__.__name__}") from None
        if proc.returncode != 0:
            raise NoticeError("go failed:\n" + proc.stderr.decode("utf-8", "replace").strip()[-600:])
        return proc.stdout.decode("utf-8", "replace")

    root, version = go("env", "GOROOT", "GOVERSION").split()
    found = {("Go standard library", version.removeprefix("go"), root)}
    # A replaced module of this repository (a plain folder) has no version: that is our own code.
    form = "{{with .Module}}{{if .Version}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}"
    found |= {tuple(line.split(" ", 2)) for line in go("list", "-deps", "-f", form, package).splitlines() if line}
    out = []
    for name, version, folder in sorted(found):
        texts = [read_text(f) for f in licence_files(Path(folder))]
        kinds = sorted({k for k in map(licence_review.fingerprint, texts) if k})
        out.append({"eco": "go", "name": name, "version": version, "license": " AND ".join(kinds), "dir": Path(folder),
                    "source": f"https://pkg.go.dev/{name}@{version}"})
    return out


def npm_packages(app_dir: Path) -> list[dict]:
    """Return npm packages from package-lock.json that are not dev-only (the shipped web UI).

    Raises:
        NoticeError: no lockfile, an unsafe package name, or node_modules missing (run `npm ci`).
    """
    lock = app_dir / "package-lock.json"
    if not lock.is_file():
        raise NoticeError(f"{lock} not found")
    data = json.loads(lock.read_text(encoding="utf-8"))
    if not (app_dir / "node_modules").is_dir():
        raise NoticeError(f"{app_dir / 'node_modules'} not found: run `npm ci` first")
    out = []
    for key, v in sorted(data.get("packages", {}).items()):
        if not key or v.get("dev") or v.get("link"):
            continue  # the root project, build-only tooling, or a local link
        # A `file:` folder of the app itself (for example a stand-in package in `app/stubs/`) is the project's own
        # code under the project's licence, not a third-party package.
        # SECURITY: only plain relative folders that stay inside the app folder and outside node_modules are
        # skipped; anything else (`..`, absolute paths) still fails the name check below (CWE-22).
        if not key.startswith("node_modules/") and "node_modules" not in key.split("/") \
                and not key.startswith(("/", "..")) and ".." not in key.split("/") \
                and (app_dir / key).resolve().is_relative_to(app_dir.resolve()):
            continue
        name = key.split("node_modules/")[-1]
        if not NPM_NAME_RE.fullmatch(name):
            raise NoticeError(f"package-lock.json names an unexpected package path: {key[:80]!r}")
        out.append({
            "eco": "npm", "name": name, "version": v.get("version", ""), "license": v.get("license") or "",
            "dir": app_dir / key, "source": f"https://www.npmjs.com/package/{name}/v/{v.get('version', '')}",
        })
    return out


def count_text(packages: list[dict]) -> str:
    """How many packages of each kind there are; Go modules are named only where there are any."""
    count = {eco: sum(p["eco"] == eco for p in packages) for eco in ("crate", "npm", "go")}
    text = f"{count['crate']} Rust crates, {count['npm']} npm packages"
    return text + (f", {count['go']} Go modules" if count["go"] else "")


def build_notices(app_name: str, packages: list[dict]) -> tuple[str, list[str]]:
    """Build the notices text and the list of policy failures.

    Returns:
        (text, failures). `failures` names each package whose licence is not on POLICY.
    """
    failures = [f"{p['eco']} {p['name']} {p['version']}: {p['license'] or '(no licence declared)'}"
                for p in packages if not licence_ok(p["license"])]
    groups: dict[str, dict] = {}   # sha256 of one licence file's text -> {"text", "pkgs"}
    missing: list[dict] = []
    for p in sorted(packages, key=lambda x: (x["eco"], x["name"], x["version"])):
        files = licence_files(p["dir"])
        if not files:
            missing.append(p)
            continue
        # Each distinct licence file text is printed once, followed by every package that ships
        # it, so the 300+ copies of the same Apache-2.0 text collapse into one.
        for f in files:
            text = read_text(f)
            h = hashlib.sha256(text.encode()).hexdigest()
            groups.setdefault(h, {"text": text, "pkgs": []})["pkgs"].append(p)
    lines = [
        f"Third-party notices for {app_name}",
        "",
        f"{app_name} is licensed under the Apache License 2.0 (see LICENSE). It includes the",
        "third-party software listed below, each under its own licence. Generated by",
        "scripts/third_party_notices.py from Cargo.lock and package-lock.json; do not edit by hand.",
        "",
        f"Packages: {len(packages)} ({count_text(packages)})",
        "",
    ]
    mpl = [p for p in packages if any(x in p["license"] for x in SOURCE_NOTE_LICENCES)]
    if mpl:
        lines += ["Source code of the MPL-2.0 components below is available, unmodified, at:"]
        lines += [f"  {p['name']} {p['version']}: {p['source']}" for p in sorted(mpl, key=lambda x: x["name"])]
        lines += [""]
    for g in sorted(groups.values(), key=lambda g: (g["pkgs"][0]["eco"], g["pkgs"][0]["name"])):
        lines.append("=" * 78)
        for p in g["pkgs"]:
            lines.append(f"{p['eco']}: {p['name']} {p['version']} ({p['license']})")
        lines += ["", g["text"].rstrip(), ""]
    if missing:
        lines.append("=" * 78)
        lines.append("Packages that ship no licence file; their declared licence applies:")
        for p in missing:
            lines.append(f"{p['eco']}: {p['name']} {p['version']} ({p['license']}) {p['source']}")
        lines.append("")
    return "\n".join(lines) + "\n", failures


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, check licences and write or check the notices file.

    Exit codes: 0 ok, 1 licence policy failure or stale file (--check), 2 usage or tool error.
    """
    ap = argparse.ArgumentParser(description="Licence gate and THIRD-PARTY-NOTICES.txt for a Tauri app.")
    ap.add_argument("--app-dir", required=True, help="the app folder (package.json, src-tauri/)")
    ap.add_argument("--name", help="product name in the header (default: productName from tauri.conf.json)")
    ap.add_argument("--target", action="append", help="Rust target triple (repeatable; default: Windows, Linux, macOS x64+arm64)")
    ap.add_argument("--out", help=f"output file (default: <app-dir>/src-tauri/{OUTPUT_NAME})")
    ap.add_argument("--check", action="store_true", help="fail if the output file is missing or differs; write nothing")
    a = ap.parse_args(argv)
    app_dir = Path(a.app_dir).resolve()
    conf = app_dir / "src-tauri" / "tauri.conf.json"
    try:
        name = a.name or json.loads(conf.read_text(encoding="utf-8"))["productName"]
        pkgs = cargo_packages(app_dir / "src-tauri" / "Cargo.toml", a.target or DEFAULT_TARGETS) + npm_packages(app_dir)
    except (NoticeError, OSError, KeyError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text, failures = build_notices(name, pkgs)
    if failures:
        print("licence policy failures (see docs/files/licence-review.md):", file=sys.stderr)
        for f in failures:
            print(f"  {f}", file=sys.stderr)
        return 1
    out = Path(a.out).resolve() if a.out else app_dir / "src-tauri" / OUTPUT_NAME
    if a.check:
        current = out.read_text(encoding="utf-8") if out.is_file() else ""
        if current != text:
            print(f"{out.name} is stale: run scripts/third_party_notices.py --app-dir {a.app_dir}", file=sys.stderr)
            return 1
        print(f"OK {len(pkgs)} packages, all licences allowed, {out.name} up to date")
        return 0
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {out} ({len(pkgs)} packages, all licences allowed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
