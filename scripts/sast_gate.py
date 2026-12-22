#!/usr/bin/env python3
"""SAST gate: compare high-severity findings of Bandit, gosec and Semgrep with a reviewed baseline.

Purpose: the enterprise-release outline lists "SAST in the pipeline" as missing (CI ran only trivy, gitleaks and
dependency audits). The CI job ``sast`` (.github/workflows/ci-cd.yml) runs the three scanners and then this script.
A finding that is high severity and not in the baseline fails the job; every baseline entry was reviewed and carries
the reason it is accepted. Lower-severity findings are only reported (the scanners' JSON reports are
uploaded as a CI artifact). Full reference: docs/commands/sast-gate.md; the baseline file: docs/files/sast-baseline.md.

Usage:
    python3 scripts/sast_gate.py check [--bandit FILE] [--gosec FILE]... [--semgrep FILE] [--baseline FILE]
                                       [--root DIR] [--out FILE]
    python3 scripts/sast_gate.py baseline [same report options] --reason TEXT --by TEXT   # print new entries

What counts as high severity (the gate):
    Bandit   issue_severity HIGH and issue_confidence MEDIUM or HIGH
    gosec    severity HIGH and confidence MEDIUM or HIGH
    Semgrep  severity ERROR, and every file or rule that Semgrep could not check ("not-checked:...")

A scan must be complete (since 2026-12-22): the gate also stops when a report says that the scanner could not read some
of the code, read none at all, or names a file that is not in this repository. Until then such a scan passed as "nothing
found": gosec loaded the gateway's largest package only in part, said so in its report, and skipped the rules that need
type information. A report without the parts that say this is refused too, so an update that renames them is noticed.

gosec reads the files of one target system per run, so CI runs it for Linux, Windows and macOS and names all reports
here. Most files are part of every run; a finding at the same place counts once.

Fingerprint: tool, rule id, file (relative to the repository, forward slashes) and the SHA-256 of the flagged source
line with surrounding whitespace removed. Line numbers are left out, so an edit elsewhere in the file does not change
the fingerprint, while an edit of the flagged line itself makes it a new finding that needs a fresh review.

Inputs and trust boundaries: the scanners' JSON reports and the baseline are repository or CI files, but they are
parsed as untrusted data: size-capped (CWE-400), type-checked field by field (CWE-20), paths outside the repository
are refused rather than read (CWE-22), and only rule ids, paths, line numbers and hashes are printed, never the
source text or a scanner's error text (keeps secrets a scanner flags out of CI logs, CWE-532). When something is
missing or unclear the gate stops with exit code 2, it never passes (fail closed, CWE-754, NIST SI-17, SA-11(1)).

Exit codes: 0 no new high finding; 1 new high findings (listed); 2 bad usage, an unreadable or incomplete report, or a
bad baseline.
Dependencies: Python standard library only (no new package, CLAUDE.md section 2).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

MAX_REPORT_BYTES = 64 << 20  # SECURITY: cap on one report or the baseline (CWE-400)
MAX_LINE_BYTES = 4096
MAX_PLACES = 5  # places named in one "could not read" message; the report has them all


class GateError(Exception):
    """A report or the baseline could not be used; exit 2."""


def load_json(path: str) -> object:
    """Read a JSON file with a size cap. Raises GateError."""
    try:
        size = os.path.getsize(path)
        if size > MAX_REPORT_BYTES:
            raise GateError(f"{path}: larger than {MAX_REPORT_BYTES} bytes")
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise GateError(f"{path}: {e.__class__.__name__}") from None


def part(data: object, name: str, kind: type, report: str) -> object:
    """The named part of a report, which must be there and be a ``kind`` (dict or list). Raises GateError.

    Security: a part that is missing or has another type is an error and not "empty". Otherwise the wrong file, or a
    scanner update that renames a part, would read as a clean scan (CWE-754).
    """
    value = data.get(name) if isinstance(data, dict) else None
    if not isinstance(value, kind):
        raise GateError(f"{report}: no '{name}' part as this gate expects it; is it the report of this scanner?")
    return value


def positive(value: object) -> bool:
    """True for a whole number above zero (JSON true and false do not count)."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def rel_path(root: Path, raw: object) -> str | None:
    """Repository-relative POSIX path of a scanner's file field, or None when it lies outside the repository.

    Security: resolves the path and refuses anything outside ``root`` (CWE-22), so a crafted report cannot make the
    gate read another file.
    """
    if not isinstance(raw, str) or not raw or len(raw) > 1024:
        return None
    p = Path(raw.replace("\\", "/"))
    full = (p if p.is_absolute() else root / p).resolve()
    try:
        return full.relative_to(root).as_posix()
    except ValueError:
        return None


def own_file(root: Path, raw: object, report: str) -> str:
    """Repository-relative path of a finding's file. Raises GateError unless it is a file of this repository.

    Security: a finding elsewhere means that another checkout was scanned (or that a ``//line`` comment, which gosec
    follows, names another file). Leaving such a finding out, as the gate did before, would hide it.
    """
    rel = rel_path(root, raw)
    if rel is None or not (root / rel).is_file():
        raise GateError(f"{report}: a finding names a file that is not in this repository; scan this checkout "
                        "(or name the scanned one with --root)")
    return rel


def unread(root: Path, report: str, tool: str, places: list[tuple[object, object]]) -> None:
    """Raises GateError when ``places`` (pairs of file and line) says that ``tool`` could not read something.

    Security: names at most MAX_PLACES files of this repository with their line. The scanner's own text is left out,
    because it can quote source code or a path outside the repository (CWE-532, CWE-209).
    """
    if not places:
        return
    names = []
    for raw, line in places[:MAX_PLACES]:
        rel = rel_path(root, raw)
        name = "a place without a file of this repository" if rel in (None, ".") else rel
        names.append(f"{name}:{line}" if positive(line) and rel not in (None, ".") else name)
    more = f" and {len(places) - MAX_PLACES} more" if len(places) > MAX_PLACES else ""
    raise GateError(f"{report}: {tool} could not read all of the code, so its result is incomplete: "
                    f"{', '.join(names)}{more}. The report has the details")


def line_hash(root: Path, rel: str, line: object) -> str:
    """SHA-256 (first 16 hex) of the stripped source line, or of "" when it cannot be read."""
    text = ""
    if isinstance(line, int) and line > 0:
        try:
            with open(root / rel, encoding="utf-8", errors="replace") as f:
                for i, l in enumerate(f, 1):
                    if i == line:
                        text = l[:MAX_LINE_BYTES].strip()
                        break
        except OSError:
            pass
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def finding(tool: str, rule: object, rel: str, line: object, root: Path) -> dict:
    """One gating finding with its fingerprint. ``rule`` is the scanner's rule id, ``line`` 0 when it names none."""
    # SECURITY: rule ids come from outside (Semgrep's registry) and are printed: without control characters one cannot
    # start a new log line, which GitHub Actions could take for a command (CWE-117).
    name = "".join(c if c.isprintable() else "?" for c in str(rule)[:200])
    return {"tool": tool, "rule": name, "file": rel, "line": line if isinstance(line, int) else 0,
            "line_sha256": line_hash(root, rel, line)}


def from_bandit(data: object, root: Path, report: str) -> list[dict]:
    """High findings of a Bandit JSON report. Raises GateError when Bandit skipped a file or read no code."""
    results = part(data, "results", list, report)
    unread(root, report, "Bandit", [(e.get("filename"), 0) if isinstance(e, dict) else (None, 0)
                                    for e in part(data, "errors", list, report)])
    totals = part(part(data, "metrics", dict, report), "_totals", dict, report)
    if not positive(totals.get("loc")):
        raise GateError(f"{report}: Bandit read no line of code")
    out = []
    for r in results:
        if not isinstance(r, dict):
            raise GateError(f"{report}: a finding is not an object")
        rel = own_file(root, r.get("filename"), report)
        if r.get("issue_severity") == "HIGH" and r.get("issue_confidence") in ("MEDIUM", "HIGH"):
            out.append(finding("bandit", r.get("test_id"), rel, r.get("line_number"), root))
    return out


def from_gosec(data: object, root: Path, report: str) -> list[dict]:
    """High findings of a gosec JSON report. Raises GateError when gosec could not load a package or read no file.

    gosec lists what it could not load under "Golang errors" ({file, or "" for a package: [{line, column, error}]})
    and goes on without type information, so rules such as G703 (path) and G704 (request address) find nothing there.
    """
    errors = part(data, "Golang errors", dict, report)
    unread(root, report, "gosec", [(name, e.get("line") if isinstance(e, dict) else 0) for name, items in errors.items()
                                   for e in (items if isinstance(items, list) and items else [None])])
    if not positive(part(data, "Stats", dict, report).get("files")):
        raise GateError(f"{report}: gosec read no file")
    out = []
    for r in part(data, "Issues", list, report):
        if not isinstance(r, dict):
            raise GateError(f"{report}: a finding is not an object")
        rel = own_file(root, r.get("file"), report)
        if r.get("severity") == "HIGH" and r.get("confidence") in ("MEDIUM", "HIGH"):
            try:
                line = int(str(r.get("line", "0")).split("-")[0])
            except ValueError:
                line = 0
            out.append(finding("gosec", r.get("rule_id"), rel, line, root))
    return out


def semgrep_kind(raw: object) -> str:
    """The name of a Semgrep error type, which is a text or a list that starts with it (["PartialParsing", [...]]).

    Security: the name is printed and compared with the baseline, so anything but a short plain name is "unknown".
    """
    if isinstance(raw, list) and raw:
        raw = raw[0]
    if isinstance(raw, str) and 0 < len(raw) <= 60 and all(c.isascii() and (c.isalnum() or c in " _-") for c in raw):
        return raw
    return "unknown"


def from_semgrep(data: object, root: Path, report: str, notes: list[str]) -> list[dict]:
    """High findings of a Semgrep JSON report, plus one "not-checked" finding for each place it could not check.

    Semgrep goes on after a file it cannot parse, a rule that fails on a file or a timeout, and lists them under
    "errors" with level "warn". Each becomes a finding with the rule ``not-checked:<kind>[:<rule id>]``: it fails the
    gate until somebody has looked at the place and a baseline entry says why it is accepted. A few characters skipped
    in a file that was read otherwise ("PartialParsing") are only counted in ``notes``.
    Raises GateError when the scan itself failed (any other level) or read no file.
    """
    results, errors = part(data, "results", list, report), part(data, "errors", list, report)
    out, skipped = [], []
    for e in errors:
        if not isinstance(e, dict) or e.get("level") != "warn":
            raise GateError(f"{report}: the Semgrep scan failed (see 'errors' in the report)")
        kind = semgrep_kind(e.get("type"))
        rel = own_file(root, e.get("path"), report)
        if kind == "PartialParsing":
            skipped.append(rel)
            continue
        rule = e.get("rule_id")
        out.append(finding("semgrep", f"not-checked:{kind}" + (f":{rule}" if isinstance(rule, str) else ""), rel, 0, root))
    if not part(part(data, "paths", dict, report), "scanned", list, report):
        raise GateError(f"{report}: Semgrep read no file")
    if skipped:
        notes.append(f"Semgrep could not parse a part of {len(skipped)} file(s) and read the rest: "
                     + ", ".join(sorted(set(skipped))))
    for r in results:
        if not isinstance(r, dict) or not isinstance(r.get("extra"), dict):
            raise GateError(f"{report}: a finding is not an object")
        rel = own_file(root, r.get("path"), report)
        if r["extra"].get("severity") == "ERROR":
            start = r.get("start") if isinstance(r.get("start"), dict) else {}
            out.append(finding("semgrep", r.get("check_id"), rel, start.get("line"), root))
    return out


def key(f: dict) -> tuple:
    return (f["tool"], f["rule"], f["file"], f["line_sha256"])


def collect(a, root: Path, notes: list[str]) -> list[dict]:
    """High findings of all reports named on the command line; remarks for the reader go to ``notes``."""
    found = []
    if a.bandit:
        found += from_bandit(load_json(a.bandit), root, a.bandit)
    for g in a.gosec or []:
        found += from_gosec(load_json(g), root, g)
    if a.semgrep:
        found += from_semgrep(load_json(a.semgrep), root, a.semgrep, notes)
    if not (a.bandit or a.gosec or a.semgrep):
        raise GateError("give at least one report (--bandit, --gosec, --semgrep)")
    return found


def distinct(found: list[dict]) -> list[dict]:
    """``found`` without repeats, in the same order.

    Why: the reports of one module for several systems share most files. The same rule on the same line of a file is one
    place to look at, however many reports (or findings of one report) name it. The line's text is part of the
    comparison, as it is in the fingerprint.
    """
    return list({(key(f), f["line"]): f for f in reversed(found)}.values())[::-1]


def load_baseline(path: str) -> list[dict]:
    if not os.path.exists(path):
        return []
    data = load_json(path)
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise GateError(f"{path}: no 'entries' list")
    for e in entries:
        # SECURITY: every accepted finding must say why and who reviewed it (docs/files/sast-baseline.md).
        if not (isinstance(e, dict) and all(isinstance(e.get(k), str) and e.get(k) for k in
                                            ("tool", "rule", "file", "line_sha256", "reason", "reviewed_by", "date"))):
            raise GateError(f"{path}: an entry lacks tool, rule, file, line_sha256, reason, reviewed_by or date")
    return entries


def main() -> int:
    ap = argparse.ArgumentParser(description="Compare high-severity SAST findings with the reviewed baseline.")
    ap.add_argument("command", choices=("check", "baseline"))
    ap.add_argument("--bandit")
    ap.add_argument("--gosec", action="append")
    ap.add_argument("--semgrep")
    ap.add_argument("--baseline", default=".sast-baseline.json")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--out", help="write the comparison as JSON")
    ap.add_argument("--reason", default="", help="baseline: the reviewed reason for the printed entries")
    ap.add_argument("--by", default="", help="baseline: who reviewed them (a task or thread, not a person's name)")
    ap.add_argument("--date", default="", help="baseline: review date YYYY-MM-DD")
    a = ap.parse_args()
    root = Path(a.root).resolve()
    notes: list[str] = []
    try:
        found = distinct(collect(a, root, notes))
        base = load_baseline(a.baseline)
    except GateError as e:
        print("error: " + str(e), file=sys.stderr)
        return 2
    known = {key(e) for e in base}
    new = [f for f in found if key(f) not in known]
    seen = {key(f) for f in found}
    gone = [e for e in base if key(e) not in seen and e["tool"] in
            ({"bandit"} if a.bandit else set()) | ({"gosec"} if a.gosec else set()) | ({"semgrep"} if a.semgrep else set())]

    if a.command == "baseline":
        if not (a.reason and a.by and a.date):
            print("baseline needs --reason, --by and --date", file=sys.stderr)
            return 2
        print(json.dumps([dict(f, reason=a.reason, reviewed_by=a.by, date=a.date) for f in new], indent=2))
        return 0

    print(f"high-severity findings: {len(found)}  in baseline: {len(found) - len(new)}  new: {len(new)}  "
          f"baseline entries no longer found: {len(gone)}")
    for n in notes:
        print("note: " + n)
    for f in sorted(new, key=lambda x: (x["file"], x["line"])):
        print(f"NEW {f['tool']} {f['rule']} {f['file']}:{f['line']} (line sha256 {f['line_sha256']})")
    for e in gone:
        print(f"FIXED or moved (remove from the baseline): {e['tool']} {e['rule']} {e['file']}")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump({"found": found, "new": new, "gone": gone}, f, indent=2)
    if new:
        print("SAST gate: FAIL. Fix each new finding, or review it and add it to the baseline with its reason "
              "(docs/files/sast-baseline.md).")
        return 1
    print("SAST gate: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
