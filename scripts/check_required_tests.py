#!/usr/bin/env python3
"""Skip gate: fail a run when a required test was skipped, not found, or did not pass (PRC-E-09).

Purpose: a CI job that "passes" because a required test was skipped or never ran is a false green. This script
reads machine-readable test reports and a list of required tests, and exits 1 unless every required test is present
with status pass. It can also check HistoryTest runs: verdict must be pass and (unless allowed) skipped must be 0.
Wiring it into CI is a separate item (PRC-A-25); this file only provides the gate and its tests.

Usage:
  check_required_tests.py --required REQUIRED.txt --report R1 [--report R2 ...] [--history-run RUN_DIR ...]
                          [--allow-history-skips] [--platform linux|windows|macos] [--elevated auto|yes|no]
Exit codes: 0 gate passed; 1 gate failed (a required test skipped, missing or failed; a bad verdict);
            2 usage or input error (unreadable, oversized or malformed input). Unreadable input fails CLOSED.

Required list format: one test id per line; `#` starts a comment; `*` and `?` match as in fnmatch. A pattern that
matches no test in any report counts as "not found" (a renamed or deleted test cannot silently drop out).
A line may start with a platform tag, `[windows] <pattern>` (also `[linux]`, `[macos]`): that test only exists on
that OS (a `//go:build windows` file, a `skipif(os.name != "nt")` test), so it is required there and ignored on
the other platforms. `--platform` picks the platform (default: the one this script runs on). An unknown tag is an
input error (fails closed), so a typo cannot quietly drop a requirement.
`[windows-unelevated] <pattern>` marks a Windows test that can only prove its point from a standard (non-elevated)
account, such as the sandbox runner's terminate protection, which an elevated token bypasses by design. It is
required on Windows when the gate runs unelevated (the owner's PC batch) and not on an elevated run (GitHub's
hosted Windows runners are elevated administrators). `--elevated auto|yes|no` overrides the detection; detection
that fails counts as unelevated, so the requirement is kept (fails closed).

Report formats, detected from the content (no reliance on the file name):
  * p2p.py `--report` JSON (docs/commands/p2p-test-report.md): `checks[]` of {name, ok}.
  * `go test -json` output (one JSON event per line): Action pass | fail | skip with Package and Test.
  * JUnit XML (pytest --junitxml, ctest --output-junit, vitest, cargo-nextest): testcase with skipped/failure/error.
  * Generic JSON: {"tests":[{"name": "...", "status": "pass|fail|skip"}]}.
  * HistoryTest manifest.json is handled with --history-run (reads `run.verdict`, `run.skipped`, `run.failed`).

Security: CWE-754 (improper check for unusual conditions: missing/skipped counts as failure), CWE-20 (input size cap,
shape checks), CWE-611 (XML with DOCTYPE or ENTITY is refused, so no entity expansion), CWE-400 (20 MiB cap per
file). Reads files only: no network, no subprocess, no eval. NIST SI-10, SA-11. Standard library only.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

MAX_BYTES = 20 * 1024 * 1024  # SECURITY: cap input size (CWE-400)
PASS, FAIL, SKIP = "pass", "fail", "skip"
PLATFORMS = ("linux", "windows", "macos")
# Tag for Windows tests that only prove their point from a standard account (see the module docstring).
UNELEVATED_TAG = "windows-unelevated"


def current_platform() -> str:
    """Map sys.platform to one of PLATFORMS (the tag names used in the required list)."""
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def is_elevated() -> bool:
    """Return True when this process runs with an elevated (administrator) Windows token.

    Returns:
        False on other platforms and whenever the check itself fails.
    Security: a failed check returns False, which KEEPS `[windows-unelevated]` requirements (fails closed,
    CWE-754): the gate can only drop them when Windows positively reports an elevated token.
    """
    if not sys.platform.startswith("win"):
        return False
    try:
        import ctypes  # standard library; windll exists only on Windows

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


class InputError(Exception):
    """Unreadable, oversized or malformed input (exit code 2)."""


def read_bytes(path: Path) -> bytes:
    """Read a regular file of at most MAX_BYTES. Raises InputError otherwise."""
    try:
        if not path.is_file():
            raise InputError(f"not a file: {path}")
        if path.stat().st_size > MAX_BYTES:
            raise InputError(f"file too large (> {MAX_BYTES} bytes): {path}")
        return path.read_bytes()
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror}") from exc


def _status_word(word: str) -> str:
    w = str(word).lower()
    if w in ("pass", "passed", "ok", "success", "true"):
        return PASS
    if w in ("skip", "skipped", "pending", "todo", "notrun", "not_run"):
        return SKIP
    return FAIL  # SECURITY: anything unrecognised is a failure, never a pass (fail closed)


def parse_xml(data: bytes) -> dict[str, str]:
    """JUnit XML to {name: status}. Refuses DOCTYPE/ENTITY (CWE-611)."""
    head = data.upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in head:
        raise InputError("XML with DOCTYPE or ENTITY is refused")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise InputError(f"malformed XML: {exc}") from exc
    out: dict[str, str] = {}
    for tc in root.iter("testcase"):
        name = tc.get("name") or ""
        cls = tc.get("classname") or ""
        full = f"{cls}.{name}" if cls else name
        if tc.find("skipped") is not None:
            st = SKIP
        elif tc.find("failure") is not None or tc.find("error") is not None:
            st = FAIL
        else:
            st = PASS
        _merge(out, full, st)
    return out


def _merge(out: dict[str, str], name: str, st: str) -> None:
    """Keep the worst status when a name appears twice (fail > skip > pass): a retry cannot hide a failure."""
    rank = {PASS: 0, SKIP: 1, FAIL: 2}
    if name not in out or rank[st] > rank[out[name]]:
        out[name] = st


def parse_report(path: Path) -> dict[str, str]:
    """Detect the format of one report and return {test id: status}."""
    data = read_bytes(path)
    text = data.decode("utf-8", errors="replace").lstrip("﻿").strip()
    if not text:
        raise InputError(f"empty report: {path}")
    if text.startswith("<"):
        return parse_xml(data)
    out: dict[str, str] = {}
    try:  # one JSON document?
        doc = json.loads(text)
    except json.JSONDecodeError:
        doc = None
    if isinstance(doc, dict):
        if isinstance(doc.get("tests"), list):
            for t in doc["tests"]:
                if not isinstance(t, dict) or not isinstance(t.get("name"), str):
                    raise InputError(f"bad test entry in {path}")
                _merge(out, t["name"], _status_word(t.get("status", "fail")))
            return out
        if isinstance(doc.get("checks"), list):
            for c in doc["checks"]:
                if not isinstance(c, dict) or not isinstance(c.get("name"), str):
                    raise InputError(f"bad check entry in {path}")
                _merge(out, c["name"], PASS if c.get("ok") is True else FAIL)
            return out
        raise InputError(f"unknown JSON report shape: {path}")
    # go test -json: one event per line
    saw_event = False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as exc:
            raise InputError(f"unrecognised report format in {path}") from exc
        if not isinstance(ev, dict):
            raise InputError(f"unrecognised report format in {path}")
        act, test = ev.get("Action"), ev.get("Test")
        if test and act in ("pass", "fail", "skip"):
            saw_event = True
            _merge(out, f"{ev.get('Package', '')}.{test}".lstrip("."), {"pass": PASS, "fail": FAIL, "skip": SKIP}[act])
    if not saw_event:
        raise InputError(f"no test results found in {path}")
    return out


def load_required(path: Path, platform: str | None = None, elevated: bool | None = None) -> list[str]:
    """Read the required list and return the patterns that apply on `platform`.

    Args:
        path: the required-tests file (format in the module docstring).
        platform: one of PLATFORMS; None means current_platform().
        elevated: whether the tests ran from an elevated Windows account; None means is_elevated(). Only
            `[windows-unelevated]` lines depend on it.
    Returns:
        fnmatch patterns required on this platform (untagged lines plus lines tagged for it).
    Raises:
        InputError: unreadable/oversized file, an unknown platform tag, or no pattern at all for this platform.
    Security: an unknown tag or an empty result fails closed (CWE-754), so a typo cannot drop requirements.
    """
    platform = platform or current_platform()
    if elevated is None:
        elevated = is_elevated()
    pats = []
    for raw in read_bytes(path).decode("utf-8", errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            tag, sep, rest = line[1:].partition("]")
            if not sep or tag not in PLATFORMS + (UNELEVATED_TAG,) or not rest.strip():
                raise InputError(f"bad platform tag in required list: {line[:80]!r}")  # SECURITY: fail closed
            if tag == UNELEVATED_TAG:
                if platform != "windows" or elevated:
                    continue  # needs a standard Windows account; an elevated run cannot prove it
            elif tag != platform:
                continue  # this test only exists on another OS
            line = rest.strip()
        pats.append(line)
    if not pats:
        raise InputError(f"required list is empty: {path}")  # SECURITY: an empty list must not pass vacuously
    return pats


def check_history(run_dir: Path, allow_skips: bool) -> list[str]:
    """Return problems for one HistoryTest run folder (verdict and skipped count from manifest.json)."""
    try:
        run = json.loads(read_bytes(run_dir / "manifest.json").decode("utf-8")).get("run")
    except json.JSONDecodeError as exc:
        raise InputError(f"malformed manifest.json in {run_dir}") from exc
    if not isinstance(run, dict):
        raise InputError(f"manifest.json has no run object: {run_dir}")
    problems = []
    if run.get("verdict") != "pass":
        problems.append(f"{run_dir.name}: verdict is {run.get('verdict')!r}, not 'pass'")
    if run.get("failed") not in (0, None):
        problems.append(f"{run_dir.name}: failed count is {run.get('failed')}")
    if not allow_skips and run.get("skipped") not in (0, None):
        problems.append(f"{run_dir.name}: {run.get('skipped')} skipped")
    return problems


def evaluate(required: list[str], results: dict[str, str]) -> list[str]:
    """Return one message per violated requirement (empty list = gate passed)."""
    problems = []
    for pat in required:
        hits = [n for n in results if fnmatch.fnmatchcase(n, pat)]
        if not hits:
            problems.append(f"NOT FOUND: {pat}")
            continue
        for n in sorted(hits):
            if results[n] == SKIP:
                problems.append(f"SKIPPED: {n}")
            elif results[n] != PASS:
                problems.append(f"FAILED: {n}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fail when a required test was skipped, not found or failed.")
    ap.add_argument("--required", type=Path, required=True, help="file with one required test id (fnmatch pattern) per line")
    ap.add_argument("--report", type=Path, action="append", default=[], help="test report file (repeatable)")
    ap.add_argument("--history-run", type=Path, action="append", default=[], help="HistoryTest run folder (repeatable)")
    ap.add_argument("--allow-history-skips", action="store_true", help="do not fail a HistoryTest run for skipped tests")
    ap.add_argument("--platform", choices=PLATFORMS, default=None,
                    help="platform whose [tag]ged lines apply (default: the platform this runs on)")
    ap.add_argument("--elevated", choices=("auto", "yes", "no"), default="auto",
                    help="whether the tests ran elevated, for [windows-unelevated] lines (default: detect)")
    args = ap.parse_args(argv)
    try:
        elevated = None if args.elevated == "auto" else args.elevated == "yes"
        required = load_required(args.required, args.platform, elevated)
        if not args.report and not args.history_run:
            raise InputError("give at least one --report or --history-run")
        results: dict[str, str] = {}
        for rp in args.report:
            for k, v in parse_report(rp).items():
                _merge(results, k, v)
        problems = evaluate(required, results) if args.report else []
        for hd in args.history_run:
            problems += check_history(hd, args.allow_history_skips)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print(p)
    if problems:
        print(f"GATE FAILED: {len(problems)} problem(s)")
        return 1
    print(f"GATE PASSED: {len(required)} required pattern(s) present and passing")
    return 0


if __name__ == "__main__":
    sys.exit(main())
