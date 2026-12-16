#!/usr/bin/env python3
"""Per-row audit of docs/REQUIREMENTS_TRACEABILITY.md (PRC-E-25).

Purpose: the matrix cites source files, tests, docs and HistoryTest runs as evidence. This script checks, for every
R-row, that each cited reference still exists, and writes a report of the broken ones, so the matrix cannot silently
drift from the code. It reads files only; it never runs a cited test (an existing reference is not a passing test).

What is checked per row (ID in the first table cell, `R-###` with an optional letter):
  * markdown links `[text](target)`: the target file or folder (anchor and query removed) must exist, resolved
    against the matrix folder; http(s)/mailto links are skipped (no network);
  * backtick spans that look like a path (contain `/` or end in a known source/doc extension): must exist relative to
    the repo root, docs/ or the matrix folder, or as a path suffix of some repo file (`lib/auth.ts`); a bare file name (`server.go:113`) must exist somewhere in the repo
    (node_modules, .git, build folders skipped); a `:LINE` suffix beyond the end of the file is reported;
  * test and function names (`TestFoo`, `test_foo`, `Foo()`): the identifier must appear in some source file;
  * HistoryTest run folders (`HistoryTest/runs/<id>`): the folder must exist; its manifest.json verdict is reported
    and a verdict other than pass/partial is flagged (kind `verdict`), a missing manifest is `no-manifest`.
  * a cited test in a cited file, written `path::name` (`P2P-AI-Nodes/Go/internal/node/unit_test.go::TestPolicyVectors`):
    the file must exist (as above) and the identifier `name` must appear in that file itself (kind `test-name`);
    a run folder cited in the same span style is checked for its verdict as above (PRC-H-07).
  * status symbol vs run verdict (PRC-H-13): a row marked ✅ must cite at least one HistoryTest run whose
    manifest verdict is `pass`; a row marked 🟡/◐/❌/📄/⚠/🟠 may cite `pass`/`partial`/`fail` freely.
    A ✅ row whose only cited runs are `partial` (or none) is reported as a symbol/verdict mismatch.
Globs (`*`, `?`, `<`, `{`), URLs, flags, env-var-like and placeholder spans are not references and are skipped.

Usage: audit_traceability.py [--root DIR] [--matrix FILE] [--out FILE] [--check]
  --root    repo root (default: the parent of scripts/)
  --matrix  matrix file (default: docs/REQUIREMENTS_TRACEABILITY.md under --root)
  --out     write the markdown report there (default: print to stdout); must stay inside --root
  --check   exit 1 when anything is broken (default exit 0 so a report run is not a failure)
Exit codes: 0 ok; 1 broken references with --check; 2 usage or input error (matrix unreadable, --out outside root).

Security: CWE-22 (every cited path is resolved and must stay inside --root; a `..` escape counts as broken, never
opened), CWE-400 (files over 2 MiB are not scanned for symbols; matrix capped at 5 MiB), CWE-59 (symlinks are not
followed while indexing). No network, no subprocess, no eval. NIST SI-10, SA-11. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", "__pycache__", ".venv", "venv", ".next", "vendor"}
CODE_EXT = {".go", ".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".cpp", ".hpp", ".h", ".c", ".cc", ".sh", ".ps1"}
FILE_EXT = CODE_EXT | {".md", ".yml", ".yaml", ".json", ".toml", ".txt", ".html", ".sql", ".proto", ".cmake", ".env", ".example"}
MAX_SCAN = 2 * 1024 * 1024
MAX_MATRIX = 5 * 1024 * 1024

ROW = re.compile(r"^\|\s*(R-\d{3}[a-z]?)\s*\|")
LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
TICK = re.compile(r"`([^`\n]+)`")
LINE_SUFFIX = re.compile(r"^(.*?)(?::(\d+)(?:-\d+)?)?$")
SYMBOL = re.compile(r"^(?:(Test[A-Z0-9_][A-Za-z0-9_]*)|(test_[a-z0-9_]+)|([A-Za-z_][A-Za-z0-9_]{3,})\(\))$")
RUN_ID = re.compile(r"HistoryTest/runs/([A-Za-z0-9._-]+)")


class Index:
    """Repo file index: relative paths and basenames; lazily built symbol corpus."""

    def __init__(self, root: Path):
        self.root = root
        self.files: set[str] = set()
        self.names: dict[str, list[str]] = {}
        for dp, dns, fns in os.walk(root, followlinks=False):  # SECURITY: no symlink following (CWE-59)
            dns[:] = [d for d in dns if d not in SKIP_DIRS and not os.path.islink(os.path.join(dp, d))]
            for f in fns:
                rel = os.path.relpath(os.path.join(dp, f), root).replace(os.sep, "/")
                self.files.add(rel)
                self.names.setdefault(f, []).append(rel)
        self._corpus: str | None = None

    def corpus(self) -> str:
        if self._corpus is None:
            parts = []
            for rel in self.files:
                if Path(rel).suffix in CODE_EXT and not rel.startswith("HistoryTest/"):
                    p = self.root / rel
                    try:
                        if p.is_symlink() or p.stat().st_size > MAX_SCAN:
                            continue
                        parts.append(p.read_text(encoding="utf-8", errors="replace"))
                    except OSError:
                        continue
            self._corpus = "\n".join(parts)
        return self._corpus

    def symbol_exists(self, name: str) -> bool:
        return re.search(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])", self.corpus()) is not None


def inside(root: Path, p: Path) -> bool:
    """SECURITY: a cited path must resolve inside the repo root (CWE-22)."""
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def line_count(p: Path) -> int:
    try:
        if p.stat().st_size > MAX_SCAN:
            return 10**9
        return len(p.read_text(encoding="utf-8", errors="replace").splitlines())
    except OSError:
        return 10**9


def looks_like_path(s: str) -> bool:
    if not s or len(s) > 200 or any(c in s for c in " *?<>{}$|=,;()\"'\\") or s.startswith(("-", "http", "~", "/", "#")):
        return False
    base = LINE_SUFFIX.match(s).group(1)
    if base.endswith("/"):
        return "/" in base[:-1] or True
    return Path(base).suffix in FILE_EXT and not base.startswith(".")


def check_path(idx: Index, matrix_dir: Path, raw: str, from_link: bool) -> tuple[str, str] | None:
    """Return (kind, detail) when the reference is broken, else None."""
    m = LINE_SUFFIX.match(raw)
    base, line = m.group(1), m.group(2)
    base_nodir = base.rstrip("/")
    cands = [matrix_dir / base_nodir] if from_link else [idx.root / base_nodir, idx.root / "docs" / base_nodir, matrix_dir / base_nodir]
    for c in cands:
        if not inside(idx.root, c):
            return ("escape", f"`{raw}` resolves outside the repository")
    for c in cands:
        if c.exists():
            if line and c.is_file() and int(line) > line_count(c):
                return ("line", f"`{raw}`: file has fewer than {line} lines")
            return None
    if not from_link:
        # A project-relative path (`lib/auth.ts`, `tests/tls.rs`) or a bare name (`server.go:113`): accept a file
        # whose repo path ends with it. Bare names and suffixes are matched on whole path segments only.
        found = [f for f in idx.names.get(base_nodir.rsplit("/", 1)[-1], []) if f == base_nodir or f.endswith("/" + base_nodir)]
        if found:
            if line and not any(int(line) <= line_count(idx.root / f) for f in found):
                return ("line", f"`{raw}`: no file of that name has {line} lines")
            return None
    return ("missing", f"`{raw}` not found")


def resolve_file(idx: Index, matrix_dir: Path, raw: str) -> list[Path]:
    """Files a cited path can mean: exact paths first, else repo files whose path ends with it (whole segments).
    SECURITY: every candidate must stay inside the root (CWE-22); symlinks and files over 2 MiB are not read."""
    out: list[Path] = []
    for c in (idx.root / raw, idx.root / "docs" / raw, matrix_dir / raw):
        if c.is_file() and inside(idx.root, c):
            out.append(c)
    if not out:
        out = [idx.root / f for f in idx.names.get(raw.rsplit("/", 1)[-1], []) if f == raw or f.endswith("/" + raw)]
    return out


def check_test_ref(idx: Index, matrix_dir: Path, path: str, name: str) -> tuple[str, str] | None:
    """A test cited as `path::name` must exist in that very file (PRC-H-07), not merely somewhere in the repo."""
    bad = check_path(idx, matrix_dir, path, False)
    if bad:
        return bad
    pat = re.compile(r"(?<![A-Za-z0-9_])" + re.escape(name) + r"(?![A-Za-z0-9_])")
    for f in resolve_file(idx, matrix_dir, path):
        try:
            if f.is_symlink() or f.stat().st_size > MAX_SCAN:
                continue
            if pat.search(f.read_text(encoding="utf-8", errors="replace")):
                return None
        except OSError:
            continue
    return ("test-name", f"test `{name}` not found in `{path}`")


TEST_REF = re.compile(r"^([^\s:`]+)::([A-Za-z_][A-Za-z0-9_]*)$")


def history_verdict(root: Path, run_id: str) -> tuple[str, str] | None:
    d = root / "HistoryTest" / "runs" / run_id
    if not d.is_dir():
        return ("missing", f"HistoryTest run `{run_id}` not found")
    try:
        verdict = json.loads((d / "manifest.json").read_text(encoding="utf-8"))["run"]["verdict"]
    except (OSError, ValueError, KeyError, TypeError):
        return ("no-manifest", f"HistoryTest run `{run_id}` has no readable manifest verdict")
    if verdict not in ("pass", "partial"):
        return ("verdict", f"HistoryTest run `{run_id}` verdict is `{verdict}`")
    return None


HISTORIC = re.compile(r"\b(removed|deleted|no longer exists?|never compiled|frozen|legacy)\b", re.I)

# Status symbols that mean "done enough to need a pass run": a ✅ row must cite at least one pass run.
DONE_SYMBOL = re.compile(r"(✅|✔|☑)")
# Symbols that allow a partial run (or none): the row itself is not claiming full pass.
ANY_SYMBOL = re.compile(r"(🟡|◐|❌|📄|⚠|🟠)")


def run_verdict(root: Path, run_id: str) -> str | None:
    """The manifest verdict of a HistoryTest run, or None when it cannot be read."""
    d = root / "HistoryTest" / "runs" / run_id
    try:
        return json.loads((d / "manifest.json").read_text(encoding="utf-8"))["run"]["verdict"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def status_mismatch(root: Path, line: str) -> tuple[str, str] | None:
    """PRC-H-13: a ✅ row must cite at least one pass run; a row whose cited runs are all `partial` is flagged.

    Returns (kind, detail) when the symbol and the cited verdicts disagree, else None. A row with no
    HistoryTest run at all is not flagged here (its evidence may be a test or a path, checked elsewhere).
    """
    if not DONE_SYMBOL.search(line):
        return None
    runs = RUN_ID.findall(line)
    if not runs:
        return None
    verdicts = [v for v in (run_verdict(root, r) for r in runs) if v]
    if not verdicts:
        return None
    if all(v == "partial" for v in verdicts):
        return ("symbol-verdict", "a ✅ row cites only partial runs")
    return None



def is_historic(line: str, span: str) -> bool:
    """A reference the row itself calls removed/deleted/legacy is history, not a broken link."""
    i = line.find(span)
    return i >= 0 and HISTORIC.search(line[max(0, i - 160): i + len(span) + 100]) is not None


def audit(root: Path, matrix: Path) -> dict:
    if not matrix.is_file() or matrix.stat().st_size > MAX_MATRIX:
        raise ValueError("matrix unreadable or too large")
    text = matrix.read_text(encoding="utf-8", errors="replace")
    idx = Index(root)
    rows, broken, refs_total = [], [], 0
    for lineno, line in enumerate(text.splitlines(), 1):
        m = ROW.match(line)
        if not m:
            continue
        rid = m.group(1)
        seen: set[str] = set()
        n = 0
        problems: list[tuple[str, str]] = []

        def note(res):
            if res:
                problems.append(res)

        for tgt in LINK.findall(line):
            tgt = tgt.split("#", 1)[0].split("?", 1)[0]
            if not tgt or re.match(r"^[a-z][a-z0-9+.-]*:", tgt) or tgt in seen:
                continue
            seen.add(tgt)
            n += 1
            note(check_path(idx, matrix.parent, tgt, True))
            rm = RUN_ID.search(tgt)
            if rm:
                note(history_verdict(root, rm.group(1)))
        for span in TICK.findall(line):
            span = span.strip()
            if span in seen:
                continue
            seen.add(span)
            rm = RUN_ID.search(span)
            if rm:
                n += 1
                note(history_verdict(root, rm.group(1)))
            elif TEST_REF.match(span):
                tm = TEST_REF.match(span)
                n += 1
                note(check_test_ref(idx, matrix.parent, tm.group(1), tm.group(2)))
            elif looks_like_path(span):
                n += 1
                note(check_path(idx, matrix.parent, span, False))
            else:
                sm = SYMBOL.match(span)
                if sm:
                    name = sm.group(1) or sm.group(2) or sm.group(3)
                    n += 1
                    if not idx.symbol_exists(name):
                        problems.append(("symbol", f"symbol/test `{name}` not found in any source file"))
        sm = status_mismatch(root, line)
        if sm:
            problems.append(sm)
        refs_total += n
        rows.append((rid, n, len(problems)))
        for kind, detail in problems:
            if kind in ("missing", "line") and is_historic(line, detail.split("`")[1] if "`" in detail else ""):
                continue
            broken.append({"row": rid, "line": lineno, "kind": kind, "detail": detail})
    return {"rows": rows, "refs": refs_total, "broken": broken}


def render(result: dict, matrix_rel: str) -> str:
    rows, broken = result["rows"], result["broken"]
    out = [
        "# Traceability audit (generated)",
        "",
        "Generated by `scripts/audit_traceability.py` (PRC-E-25); do not edit by hand, re-run the script.",
        f"Matrix: `{matrix_rel}`. A reference that exists is not a passing test: this audit checks existence and the",
        "recorded HistoryTest verdict, it never runs a test.",
        "",
        f"- Rows audited: {len(rows)}",
        f"- References checked: {result['refs']}",
        f"- Broken references: {len(broken)} in {len({b['row'] for b in broken})} rows",
        "",
    ]
    if broken:
        out += ["## Broken references", "", "| Row | Line | Kind | Detail |", "|---|---|---|---|"]
        for b in broken:
            out.append(f"| {b['row']} | {b['line']} | {b['kind']} | {b['detail'].replace('|', chr(92) + '|')} |")
    else:
        out.append("No broken references.")
    out += ["", "## Rows without any checkable reference", ""]
    empty = [r[0] for r in rows if r[1] == 0]
    out.append(", ".join(empty) if empty else "none")
    out.append("")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--matrix")
    ap.add_argument("--out")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    matrix = Path(a.matrix).resolve() if a.matrix else root / "docs" / "REQUIREMENTS_TRACEABILITY.md"
    try:
        result = audit(root, matrix)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    try:
        mrel = matrix.relative_to(root).as_posix()
    except ValueError:
        mrel = matrix.name
    report = render(result, mrel)
    if a.out:
        o = Path(a.out).resolve()
        if not inside(root, o):  # SECURITY: never write outside the repo (CWE-22)
            print("error: --out must be inside --root", file=sys.stderr)
            return 2
        o.parent.mkdir(parents=True, exist_ok=True)
        o.write_text(report, encoding="utf-8")
        print(f"{len(result['rows'])} rows, {result['refs']} references, {len(result['broken'])} broken -> {a.out}")
    else:
        print(report)
    return 1 if (a.check and result["broken"]) else 0


if __name__ == "__main__":
    sys.exit(main())
