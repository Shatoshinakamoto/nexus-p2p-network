#!/usr/bin/env python3
"""setup_bundle.py -- keep the desktop app's embedded setup file list current.

Purpose
    The desktop app (P2P-AI-Desktop) carries the volunteer setup inside its binary, so a volunteer no longer needs a
    copy of this repository: on first run the app writes the files to its data folder (docs/features/bundled-setup.md).
    Which files go in is fixed by one committed list, ``P2P-AI-Desktop/core/setup-bundle.list``. The core crate's
    build script embeds exactly the files on that list. This script writes the list from ``git ls-files`` and checks
    that it is current.

Inputs and trust boundaries
    Only the git index of this checkout (``git ls-files -s``), read with a fixed argument list (no shell, CWE-78).
    The output is a plain text file, one ``<mode> <path>`` line per file.

Security controls
    * Only files git tracks are listed, so a volunteer's or developer's generated files in deploy/volunteer (``.env``,
      ``secrets/``, ``tls/``, ``gateway-settings.env``) can never be embedded and shipped (CWE-200, CWE-538,
      NIST SC-28). A second, name-based deny list refuses key- and secret-shaped files even if someone tracks one.
    * Paths are checked against a strict pattern: relative, no ``..``, no backslash, no control characters (CWE-22).
    * ``check`` fails CI when the list is stale, so a new file the setup needs cannot be forgotten silently.

Dependencies
    Python 3 standard library and the ``git`` command only.

Usage
    python3 -I scripts/setup_bundle.py update   # rewrite the list
    python3 -I scripts/setup_bundle.py check    # exit 1 when the list is not current
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIST = ROOT / "P2P-AI-Desktop" / "core" / "setup-bundle.list"

# What the volunteer setup needs to build and run: its own folder, the Dockerfiles its compose files and setup.sh
# name, the files those Dockerfiles copy, and the Go node and Go gateway sources (ADR-031: Go gateway only; Go nodes
# only in the default setup, 2026-11-23). A path ending in "/" means every tracked file under it.
INCLUDE = [
    ".dockerignore",
    "deploy/volunteer/",
    "deploy/Dockerfile.node.go",
    "deploy/Dockerfile.gateway.go",
    "deploy/Dockerfile.egress",
    "deploy/Dockerfile.web",
    "deploy/Dockerfile.ollama-guard",
    "deploy/Dockerfile.compose-broker",
    "deploy/Dockerfile.ingress",
    "deploy/Dockerfile.windows-vm",
    "deploy/Dockerfile.sandbox",
    "deploy/Dockerfile.sandbox.",  # prefix: every sandbox image variant
    "deploy/apt-install-pinned.sh",
    "deploy/ollama_guard.py",
    "deploy/probe-platform.sh",
    "deploy/node-native-entrypoint.sh",
    "deploy/ingress/",
    "deploy/requirements/",
    "deploy/lab/",  # the offline lab toolbox's rule pack, Go tools module and notice (added 2026-12-12)
    "deploy/desktop-commander/",
    "deploy/universal-tools/",  # the universal image's pinned language servers (ADR-035 U2b)
    "deploy/toolkits/",
    "deploy/vm/",  # the workspace image for virtual machines (setup.sh --spaces-vm)
    "P2P-AI-Nodes/Go/",
    "P2P-AI-Gateways/Go/",
    "P2P-AI-Web/TypeScript/",
]

# Test-only overlays whose images need code that is not in the bundle (the deprecated Python node). They stay in the
# repository for our own tests; the app never offers them.
EXCLUDE = {
    "deploy/volunteer/compose.mock-ollama.yml",
}

# SECURITY: names that look like keys or secrets are refused even when tracked (CWE-312, CWE-538). A tracked
# `.env.example` holds placeholders only and is allowed.
DENY = re.compile(r"(^|/)(\.env(\.(?!example$).*)?|secrets/.*|tls/.*|.*\.key|.*\.pem|.*\.p12|.*\.pfx|gateway-settings\.env)$")
# SECURITY: a plain relative path of ordinary characters; nothing that could climb out of the target (CWE-22).
SAFE = re.compile(r"^(?!/)(?!.*(^|/)\.\.(/|$))[A-Za-z0-9._@+ /()\[\]-]+$")


def wanted(path: str) -> bool:
    """Whether a tracked path belongs in the bundle.

    Args:
        path: a path from ``git ls-files`` (forward slashes, relative to the repository root).
    Returns:
        True when an INCLUDE entry covers it and EXCLUDE does not.
    """
    if path in EXCLUDE:
        return False
    for inc in INCLUDE:
        if inc.endswith("/") or inc.endswith("."):
            if path.startswith(inc):
                return True
        elif path == inc:
            return True
    return False


def build_list() -> str:
    """Builds the list text from the git index.

    Returns:
        One ``<mode> <path>`` line per file (mode 755 or 644), sorted, with a header comment.
    Raises:
        SystemExit: git failed, or a listed path is unsafe or secret-shaped.
    """
    # SECURITY: fixed argument list, no shell (CWE-78); -z so odd names cannot break the parse.
    out = subprocess.run(["git", "ls-files", "-s", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    lines = []
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, path_b = rec.split(b"\t", 1)
        mode = meta.split()[0].decode()
        path = path_b.decode("utf-8")
        if not wanted(path):
            continue
        if mode == "120000":
            # SECURITY: a symbolic link could point anywhere on the build machine (CWE-59); none belong here.
            sys.exit(f"setup_bundle: {path} is a symbolic link; the bundle takes regular files only")
        if not SAFE.match(path):
            sys.exit(f"setup_bundle: unsafe path {path!r}")
        if DENY.search(path):
            sys.exit(f"setup_bundle: {path} looks like a key or secret and must not ship in the app")
        lines.append(f"{'755' if mode == '100755' else '644'} {path}")
    lines.sort(key=lambda l: l.split(" ", 1)[1])
    head = (
        "# setup-bundle.list -- files the desktop app embeds and writes to its data folder (docs/files/setup-bundle-list.md).\n"
        "# Generated by: python3 -I scripts/setup_bundle.py update. Do not edit by hand; CI runs `check`.\n"
    )
    return head + "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    """Entry point: ``update`` writes the list, ``check`` compares it.

    Returns:
        0 on success, 1 when ``check`` finds the list stale, 2 on a usage error.
    """
    if len(argv) != 2 or argv[1] not in ("update", "check"):
        print("usage: setup_bundle.py update|check", file=sys.stderr)
        return 2
    text = build_list()
    if argv[1] == "update":
        LIST.write_text(text, encoding="utf-8", newline="\n")
        print(f"setup_bundle: wrote {text.count(chr(10)) - 2} files to {LIST.relative_to(ROOT)}")
        return 0
    current = LIST.read_text(encoding="utf-8") if LIST.is_file() else ""
    if current.replace("\r\n", "\n") != text:
        print("setup_bundle: the list is not current; run python3 -I scripts/setup_bundle.py update", file=sys.stderr)
        return 1
    print("setup_bundle: list is current")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
