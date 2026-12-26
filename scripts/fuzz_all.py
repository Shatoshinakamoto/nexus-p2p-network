#!/usr/bin/env python3
"""fuzz_all.py: run every Go fuzz test of this repository for a short, fixed time.

Purpose: `go test ./...` runs a fuzz test only with its saved examples. Looking for new inputs needs `-fuzz`, which takes
one test of one package per call. This script finds all fuzz tests and calls `go test` once for each. The weekly workflow
.github/workflows/fuzz.yml uses it (roadmap row PRC-B-06); a developer can run it by hand.

Inputs / trust boundaries: the command line and the repository's own code. No network of its own and no secrets. The
inputs that a fuzz test makes up are hostile on purpose; they stay inside the test process.

Honest results: a test counts as passed only when Go ended it without a fault after its time. A test that found nothing
to run, hung or could not be built is a failure (NIST SSDF PW.8). When no fuzz test is found at all, that is a failure
too, so a renamed folder cannot turn the job into a silent pass.

Security controls: argument lists, never a shell (CWE-78); modules have to be inside this repository (CWE-22); a time
limit for every test that also ends its worker processes (CWE-400); with --private-findings neither the input nor the
stack trace is printed, because the log of a public repository would publish a weakness before its fix (CWE-200, CWE-532).

Dependencies: Python standard library and the Go toolchain on PATH. Page: docs/commands/fuzz-all.md.
"""
from __future__ import annotations

import argparse
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parent.parent
MODULES = ("P2P-AI-Gateways/Go", "P2P-AI-Nodes/Go")
#: Extra time for the build and for making a found input smaller (Go's own limit for that is 60 s).
EXTRA_SECONDS = 300
FUZZ = re.compile(r"^func (Fuzz\w*)\(\w+ \*testing\.F\)", re.MULTILINE)
SAVED = re.compile(r"Failing input written to (testdata/fuzz/\w+/[0-9a-f]+)")
EXECS = re.compile(r"^fuzz: elapsed: .*?, execs: (\d+)", re.MULTILINE)


class Target(NamedTuple):
    """One fuzz test: the folder of its module, its package as `./path`, and its name."""

    module: str
    package: str
    name: str


def find_targets(root: Path, modules: list[str], pattern: str = "") -> list[Target]:
    """List the fuzz tests of the given modules in a stable order; `pattern` keeps only names it is found in.

    Raises ValueError for a module that leaves `root` or has no go.mod.
    """
    keep = re.compile(pattern)
    found = []
    for module in modules:
        folder = (root / module).resolve()
        # SECURITY: `go test` runs code from this folder, so it must be a module of this repository (CWE-22).
        if not folder.is_relative_to(root.resolve()) or not (folder / "go.mod").is_file():
            raise ValueError(f"not a Go module of this repository: {module}")
        for path in sorted(folder.rglob("*_test.go")):
            # Go itself ignores testdata folders, so a file there never holds a test.
            if "testdata" in path.relative_to(folder).parts:
                continue
            package = "./" + path.parent.relative_to(folder).as_posix()
            for name in FUZZ.findall(path.read_text(encoding="utf-8")):
                if keep.search(name):
                    found.append(Target(module, package, name))
    return found


def judge(code: int | None, output: str) -> tuple[str, str]:
    """Turn the exit code (None = stopped by the time limit) and output of `go test` into a result and a reason.

    Results: "ok"; "fault", the test failed on some input; "retry", Go ended the test at its time limit in the middle of
    an input and reports only that; "broken", there is no result (build error, hang, nothing to fuzz).
    """
    if code is None:
        return "broken", "stopped: it ran past its time limit"
    if code == 0:
        # Go also exits with 0 when no test has the name or when it never got as far as trying inputs.
        if EXECS.search(output):
            return "ok", ""
        return "broken", "Go tried no input"
    if SAVED.search(output) or "panic: " in output or "fuzzing process hung or terminated" in output:
        return "fault", "an input makes this test fail"
    if re.search(r"^\s*context deadline exceeded\s*$", output, re.MULTILINE):
        return "retry", "Go stopped in the middle of an input"
    if re.search(r"^--- FAIL: Fuzz", output, re.MULTILINE):
        return "fault", "this test fails"
    return "broken", "it did not build or start"


def stop_all(pid: int) -> None:
    """End a process that run_target started, together with its workers."""
    if os.name == "nt":  # Windows has no process groups to signal; taskkill /T ends the tree. Full path (CWE-426).
        taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        subprocess.run([str(taskkill), "/T", "/F", "/PID", str(pid)], capture_output=True, check=False)
    else:
        os.killpg(pid, signal.SIGKILL)


def run_target(root: Path, target: Target, seconds: int) -> tuple[int | None, str]:
    """Run one fuzz test for `seconds` and return its exit code (None when stopped) and its output."""
    # `-run ^$` leaves the ordinary tests out; CI runs them on every change.
    command = ["go", "test", "-run", "^$", "-fuzz", f"^{target.name}$", "-fuzztime", f"{seconds}s", target.package]
    # SECURITY: an argument list and no shell (CWE-78). A new process group, because fuzzing starts worker processes
    # that would go on running if only `go` was ended (CWE-400).
    process = subprocess.Popen(command, cwd=root / target.module, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, start_new_session=True)
    try:
        output, _ = process.communicate(timeout=seconds + EXTRA_SECONDS)
        code: int | None = process.returncode
    except BaseException as stop:
        stop_all(process.pid)
        output, _ = process.communicate()
        if not isinstance(stop, subprocess.TimeoutExpired):
            raise  # for example Ctrl+C: the workers are gone, now end this program as well
        code = None
    return code, output.decode("utf-8", "replace")


def main(argv: list[str] | None = None) -> int:
    """Find, run and report. Exit code: 0 all passed, 1 at least one did not, 2 wrong options or nothing found."""
    parser = argparse.ArgumentParser(description="Run every Go fuzz test of this repository for a fixed time.")
    parser.add_argument("--module", action="append", choices=MODULES, help="only this module (default: all)")
    parser.add_argument("--run", default="", help="only fuzz tests whose name matches this regular expression")
    parser.add_argument("--seconds", type=int, default=60, help="time for each test, 1 to 3600 (default: 60)")
    parser.add_argument("--list", action="store_true", help="print the fuzz tests and stop")
    parser.add_argument("--private-findings", action="store_true",
                        help="name a failing test, but print neither its input nor its output (for public logs)")
    args = parser.parse_args(argv)
    if not 1 <= args.seconds <= 3600:
        parser.error("--seconds must be 1 to 3600")
    try:
        targets = find_targets(ROOT, args.module or list(MODULES), args.run)
    except re.error:
        parser.error("--run is not a valid regular expression")
    if not targets:
        print("no fuzz test found", file=sys.stderr)
        return 2
    if args.list:
        for target in targets:
            print(f"{target.module} {target.package} {target.name}")
        return 0

    bad = 0
    for number, target in enumerate(targets, 1):
        started = time.monotonic()
        code, output = run_target(ROOT, target, args.seconds)
        result, reason = judge(code, output)
        if result == "retry":
            # A known habit of Go: the end of -fuzztime can be reported as a failure. A real fault saves an input, and
            # that is a "fault" above. One more run decides; the same end again is not accepted as a pass.
            code, output = run_target(ROOT, target, args.seconds)
            result, reason = judge(code, output)
        tried = EXECS.findall(output)
        line = f"[{number}/{len(targets)}] {target.module} {target.package} {target.name}: "
        if result == "ok":
            print(f"{line}ok, {tried[-1]} inputs in {time.monotonic() - started:.0f} s", flush=True)
            continue
        bad += 1
        print(f"{line}FAILED, {reason}", flush=True)
        if args.private_findings:
            # SECURITY: no input, no stack trace (CWE-200, CWE-532). The next line says how to see them in private.
            print(f"  look at it on your own computer: python3 scripts/fuzz_all.py --run '^{target.name}$' "
                  "--seconds 600", flush=True)
        else:
            print(output[-6000:], flush=True)
    print(f"{len(targets) - bad} of {len(targets)} fuzz tests passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
