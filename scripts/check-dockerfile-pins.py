#!/usr/bin/env python3
"""check-dockerfile-pins.py: fail when a Dockerfile installs something that is not pinned.

Purpose
    Every image this repository builds must be reproducible from its Dockerfile: the same
    Dockerfile builds the same bases and the same package versions. This script reads every
    Dockerfile in the repository and fails on:
      D1  an image reference without an @sha256: digest: FROM, COPY --from and RUN
          --mount=...,from= (build stages and `scratch` are fine)
      D2  apt-get / apt install or update outside deploy/apt-install-pinned.sh (the snapshot installer)
      D3  apk add of a package without an exact version (name=version)
      D4  pip install without --require-hashes
      D5  npm install / npm i (use npm ci, which installs the lockfile with its hashes)
      D6  curl or wget piped into a shell
      D7  a Dockerfile that runs apt-install-pinned.sh without `ARG APT_SNAPSHOT=<YYYYmmddTHHMMSSZ>`
          (a fixed snapshot date; "live" or no default would make the versions float again)
      D8  dnf / microdnf / yum install of a package without an exact name-version-release, or a
          dnf update / upgrade / distro-sync (RPM bases such as Red Hat UBI have no public dated
          archive, so packages are pinned one by one and fixes arrive with a new base digest)
      D9  a digest-pinned image without a registry host (golang@sha256:... instead of
          docker.io/library/golang@sha256:...): Podman resolves short names through a search list
          and refuses or asks when that is ambiguous (docs/features/container-engines.md)
    `--bump-snapshot DATE` rewrites every `ARG APT_SNAPSHOT=` default to DATE (the release step that
    pulls in OS security fixes). Docs: docs/files/os-package-pinning.md, docs/commands/check-dockerfile-pins.md.

Inputs and trust boundaries
    Repository files only (reviewed content). Nothing is executed; files are read as text.
    --bump-snapshot writes only `ARG APT_SNAPSHOT=` lines of Dockerfiles inside the repository, and
    only with a value that matches the date format (CWE-88: it ends up in a URL in the build).

Outputs
    One line per violation (`path:line: Dn message`), then a summary with the snapshot dates in use.
    Exit 0 when clean, 1 on any violation, 2 on a usage error.

Security controls
    SLSA / NIST SP 800-218 PS.3, NIST CM-2 (baseline configuration), CM-14 (signed components),
    CWE-494 (download of code without integrity check), CWE-1357 (reliance on insufficiently
    trustworthy component). CIS Docker 4.2 (trusted base images), 4.7 (no unpinned updates).

Dependencies
    Python 3.9+ standard library only.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Dockerfiles that may break the rules, and why. Each entry is listed in
# docs/files/os-package-pinning.md with its date. Empty: every Dockerfile in the repository passes.
EXCEPTIONS: dict[str, str] = {
    "deploy/Dockerfile.debug.node-python": "local-only opt-in debugpy overlay built atop local p2p-ai/node:python (PRC-H-11, never published)",
}

# Directories never built from. HistoryTest/ (added 2026-11-21) holds archived copies of test inputs, some of them
# throw-away stand-in Dockerfiles; it is an append-only development record (CLAUDE.md section 9), so its files can't
# be changed to pass and are never built into a shipped image.
SKIP_DIRS = {"node_modules", ".git", "target", "build", "dist", ".venv", "HistoryTest"}
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
SNAPSHOT_RE = re.compile(r"20[0-9]{6}T[0-9]{6}Z")
ARG_SNAPSHOT_RE = re.compile(r"^(\s*ARG\s+APT_SNAPSHOT)(?:=(\S*))?\s*$", re.IGNORECASE)
PINNED_SCRIPT = "apt-install-pinned.sh"
RPM_TOOLS = {"dnf", "dnf5", "microdnf", "yum"}
RPM_FLOAT = {"update", "upgrade", "upgrade-minimal", "distro-sync"}
# name-[epoch:]version-release[.arch]: the last two hyphen-separated parts start with a digit, so
# `curl-7.76.1-29.el9` passes, while `curl` and a name such as `gcc-toolset-13` (one part) do not.
RPM_NVR_RE = re.compile(r"-[0-9][^-/]*-[0-9][^-/]*$")


def logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash-continued lines; return (first line number, joined line) without comments."""
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if buf and line.lstrip().startswith("#"):
            continue  # comment lines inside a continued RUN
        if not buf:
            start = n
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append((start, buf + line))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def split_flags(rest: str) -> tuple[list[str], str]:
    """Split leading `--flag` words (RUN --mount=..., COPY --from=...) from the rest of a line."""
    words = rest.split()
    flags = []
    while words and words[0].startswith("--"):
        flags.append(words.pop(0))
    return flags, " ".join(words)


def shell_commands(run: str) -> list[list[str]]:
    """Split a RUN line into simple commands (on && || ; |) and words. Good enough for checks."""
    cmds = []
    for part in re.split(r"&&|\|\||;|\|", run):
        words = part.split()
        while words and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", words[0]):
            words = words[1:]  # leading VAR=value assignments
        if words:
            cmds.append(words)
    return cmds


def image_problem(rel: str, n: int, what: str, image: str, stages: set[str]) -> str | None:
    """D1/D9 for one image reference, or None when it is a stage, `scratch` or a qualified, digest-pinned image."""
    if not image or image.lower() in stages or image == "scratch":
        return None
    if what != "FROM" and image.isdigit():
        return None  # COPY --from=0: a stage by index
    if not DIGEST_RE.search(image):
        return f"{rel}:{n}: D1 {what} {image} has no @sha256: digest"
    first = image.split("/", 1)[0]
    if "/" not in image or not ("." in first or ":" in first or first == "localhost"):
        # SECURITY: a short name (golang@sha256:...) is resolved through the engine's search list. Podman asks or
        # fails, or may try another registry first; naming the registry removes that ambiguity (CWE-1357).
        return f"{rel}:{n}: D9 {what} {image} has no registry host (write docker.io/library/<name> for official images)"
    return None


def check_file(path: Path) -> list[str]:
    """Return the violations in one Dockerfile as `path:line: Dn message` strings."""
    rel = path.relative_to(ROOT).as_posix()
    problems: list[str] = []
    stages: set[str] = set()
    snapshot_args: list[tuple[int, str | None]] = []
    uses_pinned_script = 0
    for n, line in logical_lines(path.read_text(encoding="utf-8", errors="replace")):
        instr, _, rest = line.strip().partition(" ")
        instr = instr.upper()
        flags, body = split_flags(rest)
        if instr == "FROM":
            words = body.split()
            image = words[0] if words else ""
            # Checked before this stage's own name is known, so `FROM x AS x` cannot hide an image.
            p = image_problem(rel, n, "FROM", image, stages)
            if p:
                problems.append(p)
            if len(words) >= 3 and words[1].upper() == "AS":
                stages.add(words[2].lower())
        elif instr == "ARG":
            m = ARG_SNAPSHOT_RE.match(line)
            if m:
                snapshot_args.append((n, m.group(2)))
        elif instr == "COPY":
            for f in flags:
                if f.startswith("--from="):
                    p = image_problem(rel, n, "COPY --from", f[len("--from="):], stages)
                    if p:
                        problems.append(p)
        elif instr == "RUN":
            for f in flags:
                if f.startswith("--mount="):
                    opts = dict(o.partition("=")[::2] for o in f[len("--mount="):].split(","))
                    p = image_problem(rel, n, "RUN --mount from", opts.get("from", ""), stages)
                    if p:
                        problems.append(p)
            if PINNED_SCRIPT in body:
                uses_pinned_script = uses_pinned_script or n
            if re.search(r"\b(curl|wget)\b[^|]*\|\s*(ba|z|da)?sh\b", body):
                problems.append(f"{rel}:{n}: D6 download piped into a shell")
            for words in shell_commands(body):
                prog = words[0].rsplit("/", 1)[-1]
                if prog in ("apt-get", "apt") and any(w in ("install", "update", "upgrade", "dist-upgrade") for w in words[1:]):
                    msg = f"{rel}:{n}: D2 {prog} outside deploy/{PINNED_SCRIPT} (unpinned package versions)"
                    if msg not in problems:   # one finding per RUN, not per apt command
                        problems.append(msg)
                if prog == "apk" and len(words) > 1 and words[1] == "add":
                    pkgs = [w for w in words[2:] if not w.startswith("-")]
                    loose = [p for p in pkgs if "=" not in p]
                    if loose:
                        problems.append(f"{rel}:{n}: D3 apk add without exact versions: {' '.join(loose)}")
                if prog in ("pip", "pip3") or (prog.startswith("python") and words[1:3] == ["-m", "pip"]):
                    if "install" in words and "--require-hashes" not in words:
                        problems.append(f"{rel}:{n}: D4 pip install without --require-hashes")
                if prog == "npm" and len(words) > 1 and words[1] in ("install", "i", "add"):
                    problems.append(f"{rel}:{n}: D5 npm {words[1]}: use npm ci")
                if prog in RPM_TOOLS:
                    # SECURITY: the subcommand is the first known verb, so options before it
                    # (`dnf -y --setopt x=y install ...`) cannot hide it (CWE-494, NIST CM-2).
                    verb = next((w for w in words[1:] if w in RPM_FLOAT or w in ("install", "reinstall")), "")
                    if verb in RPM_FLOAT:
                        problems.append(f"{rel}:{n}: D8 {prog} {verb} (unpinned package versions; "
                                        "take fixes by moving the base image digest)")
                    elif verb:
                        pkgs = [w for w in words[words.index(verb) + 1:] if not w.startswith("-")]
                        loose = [p for p in pkgs if not RPM_NVR_RE.search(p)]
                        if loose:
                            problems.append(f"{rel}:{n}: D8 {prog} {verb} without name-version-release: {' '.join(loose)}")
    if uses_pinned_script:
        dated = [v for _, v in snapshot_args if v and SNAPSHOT_RE.fullmatch(v)]
        if not dated:
            problems.append(f"{rel}:{uses_pinned_script}: D7 {PINNED_SCRIPT} needs ARG APT_SNAPSHOT=<YYYYmmddTHHMMSSZ>")
        for ln, v in snapshot_args:
            if v is not None and not SNAPSHOT_RE.fullmatch(v):
                problems.append(f"{rel}:{ln}: D7 ARG APT_SNAPSHOT={v} is not a fixed snapshot date")
    return problems


def snapshot_dates(path: Path) -> set[str]:
    """The APT_SNAPSHOT defaults a Dockerfile declares (for the summary)."""
    out = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = ARG_SNAPSHOT_RE.match(line)
        if m and m.group(2):
            out.add(m.group(2))
    return out


def bump(files: list[Path], date: str) -> int:
    """Rewrite every `ARG APT_SNAPSHOT=<value>` default in the files to date; return files changed."""
    changed = 0
    for f in files:
        # newline="": keep the file's own line endings (CRLF in a Windows checkout) byte for byte.
        with open(f, encoding="utf-8", newline="") as fh:
            lines = fh.read().splitlines(keepends=True)
        new = []
        for line in lines:
            body = line.rstrip("\r\n")
            m = ARG_SNAPSHOT_RE.match(body)
            if m and m.group(2) is not None:
                # SECURITY: only the default value changes; the date was format-checked by the caller.
                line = f"{m.group(1)}={date}" + line[len(body):]
            new.append(line)
        if new != lines:
            with open(f, "w", encoding="utf-8", newline="") as fh:
                fh.write("".join(new))
            changed += 1
            print(f"bumped {f.relative_to(ROOT).as_posix()}")
    return changed


def dockerfiles() -> list[Path]:
    """Every Dockerfile in the repository (Dockerfile, Dockerfile.*, *.Dockerfile)."""
    found = []
    for p in ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts):
            continue
        if p.is_file() and (p.name == "Dockerfile" or p.name.startswith("Dockerfile.") or p.name.endswith(".Dockerfile")):
            found.append(p)
    return sorted(found)


def main(argv: list[str] | None = None) -> int:
    """Check all Dockerfiles (or the given ones); 0 clean, 1 violations, 2 usage error."""
    ap = argparse.ArgumentParser(description="Fail on unpinned bases and packages in Dockerfiles.")
    ap.add_argument("files", nargs="*", help="Dockerfiles to check (default: all in the repository)")
    ap.add_argument("--bump-snapshot", metavar="YYYYmmddTHHMMSSZ",
                    help="rewrite every ARG APT_SNAPSHOT default to this date, then check")
    a = ap.parse_args(argv)
    try:
        files = [Path(f).resolve() for f in a.files] if a.files else dockerfiles()
        for f in files:
            # SECURITY: never read or write outside the repository (CWE-22).
            f.relative_to(ROOT)
    except ValueError:
        print("error: files must be inside the repository", file=sys.stderr)
        return 2
    if a.bump_snapshot is not None:
        # SECURITY: allow-list the date; it becomes part of a URL inside the build (CWE-88).
        if not SNAPSHOT_RE.fullmatch(a.bump_snapshot):
            print("error: --bump-snapshot needs a date like 20261107T000000Z (UTC)", file=sys.stderr)
            return 2
        print(f"check-dockerfile-pins: {bump(files, a.bump_snapshot)} Dockerfile(s) bumped to {a.bump_snapshot}")
    total = 0
    dates: set[str] = set()
    for f in files:
        rel = f.relative_to(ROOT).as_posix()
        problems = check_file(f)
        dates |= snapshot_dates(f)
        if rel in EXCEPTIONS:
            if problems:
                print(f"SKIP {rel}: {len(problems)} finding(s) (exception: {EXCEPTIONS[rel]})")
            continue
        for p in problems:
            print(p)
        total += len(problems)
        if not problems:
            print(f"PASS {rel}")
    print(f"check-dockerfile-pins: {len(files)} Dockerfile(s), {total} violation(s); "
          f"APT snapshot(s): {', '.join(sorted(dates)) or 'none'}")
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
