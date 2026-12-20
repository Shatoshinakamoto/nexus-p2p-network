#!/usr/bin/env python3
"""DCO sign-off check: every new non-merge commit must carry `Signed-off-by:` from its author.

Purpose
    The owner chose the Developer Certificate of Origin (DCO 1.1, https://developercertificate.org/) for
    contributions on 2026-12-12 (roadmap PRC-G-09, requirement R-017). This script is the CI gate for it
    (PRC-G-10): it reads commits from git and fails when a commit lacks a sign-off line matching its author.
    It runs in the local CI (`scripts/local-ci.json`, "scripts" check) and can be run by hand before a push.

Inputs / trust boundary
    Commit metadata from the local git repository (author name/email and message). Commit text is untrusted:
    it is parsed as data only, never executed, and only sanitized short fields are printed.
    Arguments: `--range A..B` (explicit revision range) or `--since ISO-DATE` (commits on HEAD newer than the date;
    the default is the DCO start date, so history before the decision is not judged retroactively).

Security controls
    - CWE-78: git runs with an argument list, no shell; revision arguments are allow-listed.
    - CWE-117: printed commit fields are stripped of control/bidi characters and truncated.
    - CWE-400: at most --max commits (default 2000) and bounded message size are examined.

Exit codes: 0 all signed, 1 unsigned commits found, 2 usage or git error.
Dependencies: Python 3.9+ standard library and the `git` binary.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path
import subprocess
import sys
import unicodedata

# The day after the owner's choice; commits before it predate the DCO rule.
DCO_START = "2026-12-13T00:00:00Z"
MAX_MSG = 64 * 1024
REV_RE = re.compile(r"^[A-Za-z0-9._/@^~{}:-]{1,200}(\.\.\.?[A-Za-z0-9._/@^~{}:-]{1,200})?$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?(Z|[+-]\d{2}:?\d{2})?$")
SOB_RE = re.compile(r"^Signed-off-by:\s*(.+?)\s*<([^<>\s]+@[^<>\s]+)>\s*$", re.M)


def clean(s: str, n: int = 80) -> str:
    """Printable, single-line, truncated text for output (CWE-117)."""
    out = "".join(c for c in s if c.isprintable() and unicodedata.category(c) not in ("Cf",))
    return out[:n]


def commits(rev_args: list[str], max_n: int) -> list[tuple[str, str, str, str, int]]:
    """Return (sha, author name, author email, message, parent count) for the selected commits."""
    fmt = "%H%x00%an%x00%ae%x00%P%x00%B%x1e"
    argv = ["git", "log", f"--max-count={max_n}", f"--format={fmt}", *rev_args, "--"]
    out = subprocess.run(argv, capture_output=True, text=True, check=True).stdout  # SECURITY: no shell (CWE-78)
    rows = []
    for rec in out.split("\x1e"):
        rec = rec.strip("\n")
        if not rec:
            continue
        parts = rec.split("\x00", 4)
        if len(parts) != 5:
            continue
        sha, name, email, parents, msg = parts
        rows.append((sha, name, email, msg[:MAX_MSG], len(parents.split())))
    return rows


EXEMPTIONS_FILE = Path(__file__).resolve().parent / "dco-exemptions.txt"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def load_exemptions(path: Path = EXEMPTIONS_FILE) -> set[str]:
    """Full commit SHAs exempted from the sign-off rule (docs/files/dco-exemptions.md).

    Format: one `<40-hex sha>  <reason>` per line; `#` starts a comment. Only exact full SHAs count, so a
    short or malformed entry can never exempt a commit by prefix (SECURITY: allow-list, CWE-20). A missing
    file means no exemptions (fail closed). Malformed lines are reported and ignored.
    """
    out: set[str] = set()
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return out
    for n, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        sha = line.split()[0].lower()
        if SHA_RE.match(sha) and len(line.split()) >= 2:  # a reason is required with every entry
            out.add(sha)
        else:
            print(f"check_dco: ignoring malformed exemption line {n}", file=sys.stderr)
    return out


def unsigned(rows, exempt: set[str] | frozenset[str] = frozenset()) -> list[tuple[str, str]]:
    """Commits (sha, why) without a sign-off by their author; merge commits and exempted SHAs are skipped."""
    bad = []
    for sha, _name, email, msg, nparents in rows:
        if nparents > 1 or sha.lower() in exempt:
            continue
        sobs = [m.group(2).lower() for m in SOB_RE.finditer(msg)]
        if not sobs:
            bad.append((sha, "no Signed-off-by line"))
        elif email.lower() not in sobs:
            bad.append((sha, "Signed-off-by does not match the commit author's email"))
    return bad


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--range", help="revision range, e.g. origin/main..HEAD")
    g.add_argument("--since", default=None, help=f"ISO date; default {DCO_START}")
    ap.add_argument("--max", type=int, default=2000, help="most commits to examine (1-100000)")
    a = ap.parse_args(argv)
    if not 1 <= a.max <= 100000:
        print("check_dco: --max out of range", file=sys.stderr)
        return 2
    if a.range:
        if not REV_RE.match(a.range) or a.range.startswith("-"):
            print("check_dco: bad --range", file=sys.stderr)  # SECURITY: allow-list, no option injection
            return 2
        rev = [a.range]
    else:
        since = a.since or DCO_START
        if not DATE_RE.match(since):
            print("check_dco: bad --since", file=sys.stderr)
            return 2
        rev = [f"--since={since}", "HEAD"]
    try:
        rows = commits(rev, a.max)
    except (subprocess.CalledProcessError, OSError) as e:
        print(f"check_dco: git failed: {clean(str(e), 200)}", file=sys.stderr)
        return 2
    bad = unsigned(rows, load_exemptions())
    for sha, why in bad:
        print(f"UNSIGNED {sha[:12]}: {why}")
    print(f"check_dco: {len(rows)} commit(s) checked, {len(bad)} unsigned")
    if bad:
        print("Fix: `git commit --amend -s` (last commit) or `git rebase --signoff <base>`; see CONTRIBUTING.md (DCO).")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
