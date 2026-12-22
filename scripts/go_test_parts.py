#!/usr/bin/env python3
"""go_test_parts.py: run the tests of one slow Go package in several processes side by side.

Purpose: `go test` runs the tests of a package one after another. The gateway package has about 1,700 tests that mostly
wait for timers, so one process needs about three minutes while the CPU idles. This script builds the test program once,
gives every process every n-th test and adds the results up. It is a faster way to run the same tests, not another set of
tests: CI keeps `go test -race ./...` (.github/workflows/ci-cd.yml).

Inputs / trust boundaries: the command line of a developer and the repository's own code; no network, no secrets. The test
output can hold anything a test logs, so only test names, counts and `_test.go` lines are printed (CWE-532).

Honest results: a part counts only when every test it was given reported an end. A crash, a timeout or a test that called
os.Exit leaves tests without a result, and that is a failure here, never a silent pass (NIST SSDF PW.8).

Security controls: argument lists, never a shell (CWE-78); the module folder has to be inside this repository (CWE-22);
logs go to a private temporary folder that is removed unless --keep-logs is given (CWE-377, CWE-459).

Dependencies: Python standard library and the Go toolchain on PATH. Page: docs/commands/go-test-parts.md.
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
#: Windows refuses a command line over 32,767 characters; the list of test names is most of it.
MAX_PATTERN = 30_000
NAME = re.compile(r"^(?:Test|Example|Fuzz)\w*$")
RESULT = re.compile(r"^--- (PASS|FAIL|SKIP): (\S+)")
SOURCE_LINE = re.compile(r"^\s+\S+_test\.go:\d+: ")


def split(names: list[str], parts: int) -> list[list[str]]:
    """Give every part every n-th test, so that slow tests that stand together in a file are spread out."""
    return [chunk for chunk in (names[i::parts] for i in range(parts)) if chunk]


def read_results(text: str) -> tuple[dict[str, str], list[str]]:
    """Read the output of a test program run with -test.v.

    Returns the result (PASS, FAIL or SKIP) of every top-level test and the lines worth showing: failed tests with the
    `_test.go` lines that follow or precede them, panics and data races.
    """
    results: dict[str, str] = {}
    notes: list[str] = []
    block: list[str] = []  # `_test.go` lines since the last test started; shown only when that test fails
    for line in text.splitlines():
        if line.startswith("=== RUN"):
            if "/" not in line:
                block = []
        elif SOURCE_LINE.match(line):
            block.append(line.strip()[:300])
        elif line.startswith(("panic: ", "WARNING: DATA RACE", "fatal error: ")):
            notes.append(line[:300])
        elif m := RESULT.match(line):
            results[m.group(2)] = m.group(1)
            if m.group(1) == "FAIL":
                notes.append(line)
                notes.extend("    " + x for x in block[-8:])
    return results, notes


def inside_repository(value: str) -> Path:
    """argparse type: a folder with a go.mod inside this repository."""
    p = (ROOT / value).resolve()
    if not p.is_relative_to(ROOT) or not (p / "go.mod").is_file():
        raise argparse.ArgumentTypeError("needs a folder with a go.mod inside this repository")
    return p


def package(value: str) -> str:
    """argparse type: one package as a relative path such as ./internal/gateway, never an option or a pattern."""
    if not re.fullmatch(r"\.(?:/[A-Za-z0-9_-]+)*", value):
        raise argparse.ArgumentTypeError("needs one package such as ./internal/gateway")
    return value


def main(argv: list[str] | None = None) -> int:
    """Build, list, run the parts, add up. Exit code 0 only when every listed test passed or was skipped."""
    ap = argparse.ArgumentParser(description="Run the tests of one Go package in several processes side by side.")
    ap.add_argument("--module", type=inside_repository, default="P2P-AI-Gateways/Go", help="folder with the go.mod")
    ap.add_argument("--package", type=package, default="./internal/gateway", help="one package of the module")
    ap.add_argument("--parts", type=int, choices=range(1, 17), default=4, metavar="1..16")
    ap.add_argument("--run", default=".", help="only tests whose name matches this Go pattern")
    ap.add_argument("--race", action="store_true", help="build with the race detector")
    ap.add_argument("--timeout", type=int, default=600, help="seconds until a part is given up")
    ap.add_argument("--keep-logs", action="store_true", help="keep the full output and print where it is")
    a = ap.parse_args(argv)
    if a.timeout < 1:
        ap.error("--timeout needs a positive number of seconds")
    folder = (a.module / a.package).resolve()
    tmp = Path(tempfile.mkdtemp(prefix="go-test-parts-"))
    procs: list[subprocess.Popen] = []
    try:
        binary = tmp / ("package.test.exe" if sys.platform == "win32" else "package.test")
        build = ["go", "test", "-c", *(["-race"] if a.race else []), "-o", str(binary), a.package]
        if subprocess.run(build, cwd=a.module).returncode or not binary.is_file():
            print("FAIL: the tests did not build", file=sys.stderr)
            return 1
        listed = subprocess.run([str(binary), f"-test.list={a.run}"], cwd=folder, capture_output=True, text=True)
        names = [n for n in listed.stdout.split() if NAME.match(n)]
        if listed.returncode or not names:
            print("FAIL: no test matches --run", file=sys.stderr)
            return 1
        parts = split(names, a.parts)
        patterns = ["^(?:" + "|".join(p) + ")$" for p in parts]
        if max(map(len, patterns)) > MAX_PATTERN:
            print("FAIL: too many tests for one command line; use more --parts", file=sys.stderr)
            return 1
        start = time.monotonic()
        for i, pattern in enumerate(patterns):
            with open(tmp / f"part{i + 1}.log", "wb") as log:
                procs.append(subprocess.Popen(
                    [str(binary), "-test.v", "-test.count=1", f"-test.timeout={a.timeout}s", f"-test.run={pattern}"],
                    cwd=folder, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT))
        total = {"PASS": 0, "FAIL": 0, "SKIP": 0}
        bad = False
        for i, (p, given) in enumerate(zip(procs, parts)):
            code = p.wait()
            took = time.monotonic() - start
            results, notes = read_results((tmp / f"part{i + 1}.log").read_text(encoding="utf-8", errors="replace"))
            missing = [n for n in given if n not in results]
            for r in results.values():
                total[r] += 1
            ok = code == 0 and not missing and "FAIL" not in results.values()
            bad |= not ok
            print(f"part {i + 1}: {'ok  ' if ok else 'FAIL'} {len(given)} tests, done after {took:.0f} s")
            for n in notes:
                print("  " + n)
            if missing:
                print(f"  {len(missing)} without a result (exit code {code}), first: {', '.join(missing[:5])}")
        print(f"{'FAIL' if bad else 'ok'}: {a.package}: {len(names)} tests, passed {total['PASS']}, failed {total['FAIL']}, "
              f"skipped {total['SKIP']}, {len(parts)} parts{', race detector' if a.race else ''}")
        return 1 if bad else 0
    finally:
        for p in procs:  # after Ctrl-C or an error: end only the processes started here
            if p.poll() is None:
                p.kill()
                p.wait()
        if a.keep_logs:
            print(f"logs: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
