#!/usr/bin/env python3
"""Capture the tool-output reducer corpus and count its tokens with a real tokenizer (B3, gateway agent runs).

Purpose
    The gateway's opt-in tool-output reducers (P2P-AI-Gateways/Go/internal/gateway/tool_output_reducers.go,
    GATEWAY_TOOL_OUTPUT_REDUCERS) shorten what exec tools (run_tests, run_command, run_python, git_status) hand
    back to the model in agent runs. They are only worth keeping if, on real tool output, they cut at least 20%
    of the tokens AND keep every failure line. This script supplies the two halves of that evidence:

      capture   Writes small throw-away projects (Go module, pytest suite, unittest suite, cargo crate,
                node:test suite, C files with a Makefile, a git repository, a log-writing program) into a temp
                directory, runs the REAL tools on them (go test, pytest, python -m unittest, cargo test,
                npm test, make, git status) with the same argv the sandbox uses, and writes each output as a
                fixture plus manifest.json. Each fixture names, by hand, the failure lines that must survive
                (must_keep); the capture fails if one of them is not in the raw output.
      tokens    Reads the report directory that the Go corpus test writes (P2P_REDUCER_REPORT=<dir> go test
                -run TestToolReducerCorpus) and counts the tokens of every model-visible tool message before and
                after reduction with tiktoken's o200k_base BPE, next to the gateway's own bytes/4 estimate. It
                applies the gate (>= 20% fewer tokens over the corpus) and writes tokens.json.

    The Go test (tool_output_reducers_corpus_test.go) is the authority for "100% of failure lines kept": it fails
    when a must_keep line is missing from the reduced output. This script re-checks it on the report.

Inputs and trust boundaries
    capture runs only the toolchains on PATH against fixture files this script writes itself; no network
    (GOPROXY=off, cargo --offline, npm offline, no package installs). tokens reads only the report directory the
    Go test wrote and treats its contents as data (json.load, no eval).

Security
    Standard library only for capture; tokens imports tiktoken (pinned in the docs page) and fails with exit 2
    when it is missing, never with a guessed count. Fixture paths are rewritten to /workspace before writing so
    no machine path or user name lands in the repository (CWE-200, CWE-532). Subprocesses get argv lists (no
    shell, CWE-78), a minimal environment and a timeout (CWE-400). Run with python3 -I.

Usage
    python3 -I scripts/tool_reducer_bench.py capture --out P2P-AI-Gateways/Go/internal/gateway/testdata/reducers
    python3 -I scripts/tool_reducer_bench.py tokens --report /tmp/reducer-report [--min-saving 0.20]
Exit codes: 0 ok / gate met, 1 a check failed / gate missed, 2 setup or usage error (tool or tiktoken missing).
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

WORKSPACE = "/workspace"  # every fixture path is rewritten to this, the sandbox's view of a project
TIMEOUT_S = 300  # per captured command (a cold cargo build is the slowest)

# ---------------------------------------------------------------------------------------------------------
# Fixture projects. Every source file is written by this script; the bugs are planted on purpose so the tools
# report failures. must_keep lists, by hand, the lines a person needs to fix each failure: they must survive
# reduction. They are substrings of one output line each (timings are left out so a re-capture still matches).
# ---------------------------------------------------------------------------------------------------------


def _go_shop() -> dict[str, str]:
    """A Go module with three tested packages, one untested package, two planted bugs and chatty passing tests."""
    files = {
        "go.mod": "module example.com/shop\n\ngo 1.22\n",
        "calc/calc.go": (
            "package calc\n\nimport \"errors\"\n\n"
            "func Add(a, b int) int { return a + b }\n"
            "func Sub(a, b int) int { return a - b }\n"
            "func Mul(a, b int) int { return a * b }\n\n"
            "func Div(a, b int) (int, error) {\n\tif b == 0 {\n\t\treturn 0, errors.New(\"division by zero\")\n\t}\n"
            "\treturn a / b, nil\n}\n\n"
            "// Percent has a planted bug: it divides before it multiplies.\n"
            "func Percent(part, whole int) int { return part / whole * 100 }\n"
        ),
        "util/util.go": "package util\n\nfunc Clamp(v, lo, hi int) int {\n\tif v < lo {\n\t\treturn lo\n\t}\n"
                        "\tif v > hi {\n\t\treturn hi\n\t}\n\treturn v\n}\n",
        "inventory/inventory.go": (
            "package inventory\n\n// Stock is a map of item to count.\ntype Stock map[string]int\n\n"
            "// Take removes n items; planted bug: it allows the count to go below zero.\n"
            "func (s Stock) Take(item string, n int) bool {\n\ts[item] -= n\n\treturn true\n}\n"
        ),
        "strutil/strutil.go": (
            "package strutil\n\nimport \"strings\"\n\n"
            "func Title(s string) string {\n\tif s == \"\" {\n\t\treturn s\n\t}\n"
            "\treturn strings.ToUpper(s[:1]) + s[1:]\n}\n\n"
            "func Reverse(s string) string {\n\tr := []rune(s)\n\tfor i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {\n"
            "\t\tr[i], r[j] = r[j], r[i]\n\t}\n\treturn string(r)\n}\n"
        ),
    }
    calc_tests = ["package calc\n\nimport \"testing\"\n"]
    for i in range(1, 13):
        calc_tests.append(
            f"\nfunc TestAdd{i:02d}(t *testing.T) {{\n\tt.Logf(\"adding %d and %d\", {i}, {i * 2})\n"
            f"\tif got := Add({i}, {i * 2}); got != {i * 3} {{\n\t\tt.Fatalf(\"Add = %d\", got)\n\t}}\n}}\n")
    calc_tests.append(
        "\nfunc TestDivByZero(t *testing.T) {\n\t_, err := Div(1, 0)\n\tif err == nil {\n\t\tt.Fatal(\"no error\")\n\t}\n"
        "\tt.Logf(\"expected error: %v\", err)\n}\n")
    calc_tests.append(
        "\nfunc TestPercent(t *testing.T) {\n\tcases := []struct{ part, whole, want int }{\n"
        "\t\t{50, 100, 50}, {1, 4, 25}, {100, 100, 100}, {3, 10, 30}, {0, 5, 0},\n\t}\n"
        "\tfor _, c := range cases {\n\t\tt.Run(fmt.Sprintf(\"%d_of_%d\", c.part, c.whole), func(t *testing.T) {\n"
        "\t\t\tt.Logf(\"checking %d/%d\", c.part, c.whole)\n"
        "\t\t\tif got := Percent(c.part, c.whole); got != c.want {\n"
        "\t\t\t\tt.Errorf(\"Percent(%d, %d) = %d, want %d\", c.part, c.whole, got, c.want)\n\t\t\t}\n\t\t})\n\t}\n}\n")
    files["calc/calc_test.go"] = "".join(calc_tests).replace("import \"testing\"", "import (\n\t\"fmt\"\n\t\"testing\"\n)")
    s_tests = ["package strutil\n\nimport (\n\t\"fmt\"\n\t\"testing\"\n)\n",
               "\nfunc TestTitle(t *testing.T) {\n\tfor i := 0; i < 30; i++ {\n"
               "\t\tin := fmt.Sprintf(\"word%02d\", i)\n\t\tt.Run(in, func(t *testing.T) {\n"
               "\t\t\tt.Logf(\"title of %q is %q\", in, Title(in))\n"
               "\t\t\tif Title(in)[0] != 'W' {\n\t\t\t\tt.Fatal(\"not upper\")\n\t\t\t}\n\t\t})\n\t}\n}\n"]
    for i in range(1, 16):
        s_tests.append(
            f"\nfunc TestReverse{i:02d}(t *testing.T) {{\n\tin := \"abc{i}\"\n"
            "\tif Reverse(Reverse(in)) != in {\n\t\tt.Fatal(\"not symmetric\")\n\t}\n}\n")
    files["strutil/strutil_test.go"] = "".join(s_tests)
    files["inventory/inventory_test.go"] = (
        "package inventory\n\nimport \"testing\"\n\n"
        "func TestTakeSome(t *testing.T) {\n\ts := Stock{\"apple\": 5}\n\ts.Take(\"apple\", 2)\n"
        "\tif s[\"apple\"] != 3 {\n\t\tt.Fatalf(\"left %d\", s[\"apple\"])\n\t}\n}\n\n"
        "func TestTakeTooMany(t *testing.T) {\n\ts := Stock{\"pear\": 1}\n"
        "\tif ok := s.Take(\"pear\", 3); ok {\n"
        "\t\tt.Errorf(\"Take(pear, 3) on a stock of 1 = true, want false (stock now %d)\", s[\"pear\"])\n\t}\n}\n")
    return files


def _go_panic() -> dict[str, str]:
    """A Go module whose test panics on a nil map write, next to passing packages."""
    files = _go_shop()
    files["inventory/inventory_test.go"] = (
        "package inventory\n\nimport \"testing\"\n\n"
        "func TestNilStock(t *testing.T) {\n\tvar s Stock\n\ts.Take(\"apple\", 1)\n}\n")
    files["calc/calc.go"] = files["calc/calc.go"].replace("part / whole * 100", "part * 100 / whole")
    return files


def _go_broken() -> dict[str, str]:
    """A Go module where one package does not compile, next to chatty passing packages."""
    files = _go_shop()
    files["calc/calc.go"] = files["calc/calc.go"].replace("part / whole * 100", "part * 100 / whole")
    files["inventory/inventory.go"] = (
        "package inventory\n\ntype Stock map[string]int\n\n"
        "func (s Stock) Take(item string, n int) bool {\n\tleft := s[item] - n\n\treturn checkLeft(s, item)\n}\n")
    files["inventory/inventory_test.go"] = (
        "package inventory\n\nimport \"testing\"\n\nfunc TestTake(t *testing.T) {\n\tif !(Stock{}).Take(\"a\", 0) {\n"
        "\t\tt.Fatal(\"take\")\n\t}\n}\n")
    return files


def _py_cart(n_cases: int, verbose_prints: bool) -> dict[str, str]:
    """A pytest suite with parametrized cases, two planted wrong expectations, a skip and a deprecation warning."""
    # Cases 17 and 31 expect one cent too much: the planted failures (assert 95 == 96, assert 109 == 110).
    rows = [(100 + i, (i * 7) % 50) for i in range(n_cases)]
    cases = ", ".join(f"({p}, {d}, {p - p * d // 100 + (1 if i in (17, 31) else 0)})" for i, (p, d) in enumerate(rows))
    files = {
        "shop/__init__.py": "",
        "shop/cart.py": (
            "import warnings\n\n\ndef discount(price, pct):\n    return price - price * pct // 100\n\n\n"
            "def legacy_total(items):\n    warnings.warn(\"legacy_total is deprecated, use total\", DeprecationWarning)\n"
            "    return sum(items)\n\n\ndef total(items):\n    return sum(items)\n"),
        "tests/__init__.py": "",
        "tests/test_cart.py": (
            "import pytest\n\nfrom shop.cart import discount, legacy_total, total\n\n\n"
            f"@pytest.mark.parametrize(\"price,pct,want\", [{cases}])\n"
            "def test_discount(price, pct, want):\n" + (
                "    for step in range(25):\n        print(f\"debug: checking step {step} of discount\")\n"
                if verbose_prints else "") +
            "    assert discount(price, pct) == want\n\n\n"
            "@pytest.mark.skip(reason=\"currency rounding not decided yet\")\ndef test_rounding():\n    pass\n\n\n"
            "def test_legacy():\n    assert legacy_total([1, 2]) == 3\n\n\n"
            "def test_total():\n    assert total([]) == 0\n"),
    }
    return files


FIXTURES: list[dict] = [
    {
        "name": "go_test_verbose_fail", "tool": "run_command",
        "args": {"argv": ["go", "test", "-v", "-count=1", "./..."]},
        "files": _go_shop(),
        "must_keep": [
            "--- FAIL: TestPercent ", "--- FAIL: TestPercent/1_of_4 ", "Percent(1, 4) = 0, want 25",
            "Percent(50, 100) = 0, want 50",
            "--- FAIL: TestPercent/3_of_10 ", "Percent(3, 10) = 0, want 30",
            "--- FAIL: TestTakeTooMany ", "Take(pear, 3) on a stock of 1 = true, want false (stock now -2)",
            "FAIL\texample.com/shop/calc", "FAIL\texample.com/shop/inventory",
        ],
    },
    {
        "name": "go_test_fail", "tool": "run_tests", "args": {"framework": "go"},
        "files": _go_shop(),
        "must_keep": [
            "--- FAIL: TestPercent ", "Percent(50, 100) = 0, want 50", "Percent(1, 4) = 0, want 25",
            "Percent(3, 10) = 0, want 30",
            "--- FAIL: TestTakeTooMany ", "Take(pear, 3) on a stock of 1 = true, want false (stock now -2)",
            "FAIL\texample.com/shop/calc", "FAIL\texample.com/shop/inventory",
        ],
    },
    {
        "name": "go_test_panic", "tool": "run_command", "args": {"argv": ["go", "test", "-v", "-count=1", "./..."]},
        "files": _go_panic(),
        "must_keep": [
            "--- FAIL: TestNilStock ", "panic: assignment to entry in nil map",
            "inventory/inventory.go:8", "inventory/inventory_test.go:7", "FAIL\texample.com/shop/inventory",
        ],
    },
    {
        "name": "go_test_build_error", "tool": "run_command",
        "args": {"argv": ["go", "test", "-v", "-count=1", "./..."]},
        "files": _go_broken(),
        "must_keep": [
            "inventory/inventory.go:6:2: declared and not used: left",
            "inventory/inventory.go:7:9: undefined: checkLeft", "FAIL\texample.com/shop/inventory [build failed]",
        ],
    },
    {
        "name": "pytest_q_fail", "tool": "run_tests", "args": {"framework": "pytest"},
        "files": _py_cart(60, False),
        "must_keep": [
            "def test_discount(price, pct, want):", "assert 95 == 96", "assert 109 == 110",
            "tests/test_cart.py:8: AssertionError",
            "FAILED tests/test_cart.py::test_discount[117-19-96] - assert 95 == 96",
            "FAILED tests/test_cart.py::test_discount[131-17-110] - assert 109 == 110",
            "2 failed, 60 passed, 1 skipped, 1 warning",
        ],
    },
    {
        "name": "pytest_v_fail", "tool": "run_command",
        "args": {"argv": ["python3", "-m", "pytest", "-v", "-p", "no:cacheprovider"]},
        "files": _py_cart(120, True),
        "must_keep": [
            "tests/test_cart.py::test_discount[117-19-96] FAILED", "tests/test_cart.py::test_discount[131-17-110] FAILED",
            "assert 95 == 96", "assert 109 == 110", "tests/test_cart.py:10: AssertionError",
            "FAILED tests/test_cart.py::test_discount[117-19-96] - assert 95 == 96",
            "2 failed, 120 passed, 1 skipped, 1 warning",
        ],
    },
    {
        "name": "pytest_collect_error", "tool": "run_tests", "args": {"framework": "pytest"},
        "files": {**_py_cart(30, False), "tests/test_broken.py": "from shop.missing import thing\n\n\ndef test_x():\n    assert thing\n"},
        "must_keep": [
            "ERROR collecting tests/test_broken.py", "ModuleNotFoundError: No module named 'shop.missing'",
            "ERROR tests/test_broken.py", "Interrupted: 1 error during collection",
        ],
    },
    {
        "name": "pytest_pass_small", "tool": "run_tests", "args": {"framework": "pytest"},
        "files": {"tests/__init__.py": "", "tests/test_ok.py": "".join(
            f"def test_ok_{i}():\n    assert {i} + 1 == {i + 1}\n\n\n" for i in range(10))},
        "must_keep": ["10 passed"],
    },
    {
        "name": "unittest_fail", "tool": "run_tests", "args": {"framework": "unittest"},
        "files": {"test_money.py": "import unittest\n\n\nclass Money(unittest.TestCase):\n" + "".join(
            f"    def test_case_{i:02d}(self):\n        self.assertEqual({i} * 2, {i * 2 if i not in (7, 19) else i * 2 + 1})\n\n"
            for i in range(40))},
        "must_keep": [
            "FAIL: test_case_07 (test_money.Money.test_case_07)", "AssertionError: 14 != 15",
            "FAIL: test_case_19 (test_money.Money.test_case_19)", "AssertionError: 38 != 39",
            "FAILED (failures=2)",
        ],
    },
    {
        "name": "cargo_test_fail", "tool": "run_tests", "args": {"framework": "cargo"},
        "files": {
            "Cargo.toml": "[package]\nname = \"shop\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
            "src/lib.rs": "pub fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n" + "".join(
                f"    #[test]\n    fn t{i:02d}() {{\n        assert_eq!(add({i}, 1), {i + 1 if i not in (11, 27) else i + 2});\n    }}\n"
                for i in range(40)) + "}\n"},
        "must_keep": [
            "tests::t11 --- FAILED", "panicked at src/lib.rs:54:9:", "panicked at src/lib.rs:118:9:",
            "assertion `left == right` failed", "left: 12", "right: 13", "left: 28", "right: 29",
            "test result: FAILED. 38 passed; 2 failed",
        ],
    },
    {
        "name": "cargo_test_verbose_fail", "tool": "run_command", "args": {"argv": ["cargo", "test", "--offline"]},
        "files": {
            "Cargo.toml": "[package]\nname = \"shop\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n",
            "src/lib.rs": "pub fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n" + "".join(
                f"    #[test]\n    fn t{i:02d}() {{\n        assert_eq!(add({i}, 1), {i + 1 if i not in (11, 27) else i + 2});\n    }}\n"
                for i in range(80)) + "}\n"},
        "must_keep": [
            "test tests::t11 ... FAILED", "test tests::t27 ... FAILED",
            "panicked at src/lib.rs:54:9:", "assertion `left == right` failed",
            "test result: FAILED. 78 passed; 2 failed", "error: test failed, to rerun pass `--lib`",
        ],
    },
    {
        "name": "npm_node_test_fail", "tool": "run_tests", "args": {"framework": "npm"},
        "files": {
            "package.json": "{\n  \"name\": \"shop\",\n  \"version\": \"1.0.0\",\n  \"private\": true,\n"
                            "  \"scripts\": { \"test\": \"node --test --test-reporter=tap\" }\n}\n",
            "test/cart.test.js": "const test = require('node:test');\nconst assert = require('node:assert');\n\n" + "".join(
                f"test('adds item {i}', () => {{\n  assert.strictEqual({i} + 1, {i + 1 if i not in (9, 33) else i + 2});\n}});\n\n"
                for i in range(45))},
        "must_keep": [
            "not ok 10 - adds item 9", "not ok 34 - adds item 33", "Expected values to be strictly equal:",
            "10 !== 11", "34 !== 35", "# fail 2",
        ],
    },
    {
        "name": "make_gcc_error", "tool": "run_command", "args": {"argv": ["make", "-k"]},
        "files": {
            "Makefile": "CFLAGS := -Wall -Wextra -O2\nSRC := $(sort $(wildcard src/*.c))\nOBJ := $(SRC:src/%.c=obj/%.o)\n\n"
                        "all: $(OBJ)\n\nobj/%.o: src/%.c\n\t@mkdir -p obj\n\t$(CC) $(CFLAGS) -c -o $@ $<\n",
            **{f"src/unit{i:02d}.c": (f"int unit{i:02d}(int x) {{\n    return x + {i};\n}}\n" if i not in (17, 23) else
                                     ("int unit17(int x) {\n    return x + y;\n}\n" if i == 17 else
                                      "int unit23(int x) {\n    int unused = 3;\n    return x;\n}\n"))
               for i in range(1, 41)}},
        "must_keep": [
            "src/unit17.c:2:16: error: ", "undeclared (first use in this function)",
            "src/unit23.c:2:9: warning: unused variable", "make: *** [Makefile:9: obj/unit17.o] Error 1",
            "make: Target 'all' not remade because of errors.",
        ],
    },
    {
        "name": "git_status_untracked", "tool": "git_status", "args": {},
        "files": {}, "git": True,
        "must_keep": ["## main", "UU src/conflict.txt", " M src/app.py", "A  src/new_module.py",
                      "R  docs/old.md -> docs/renamed.md", "?? notes.txt"],
    },
    {
        "name": "git_status_small", "tool": "git_status", "args": {},
        "files": {}, "git": "small",
        "must_keep": ["## main", " M src/app.py", "?? notes.txt"],
    },
    {
        # Not a build or test program: its output is data the model asked for and must come back whole (only exact
        # repeats may be folded). Lines that differ only in numbers must NOT be folded here.
        "name": "grep_listing", "tool": "run_command", "args": {"argv": ["grep", "-rn", "--include=*.py", "def ", "."]},
        "files": {f"pkg/mod{i:02d}.py": "".join(f"def handler_{i:02d}_{j}(request):\n    return {j}\n\n\n" for j in range(6))
                  for i in range(30)},
        "must_keep": ["./pkg/mod07.py:5:def handler_07_1(request):", "./pkg/mod29.py:21:def handler_29_5(request):"],
    },
    {
        "name": "retry_log", "tool": "run_command", "args": {"argv": ["python3", "fetch.py"]},
        "files": {"fetch.py": (
            "# Synthetic log writer for the reducer corpus: progress lines, a repeated warning, then a crash.\n"
            "import sys\n\n\ndef main():\n    for i in range(1, 241):\n"
            "        print(f\"2026-12-12T13:{i // 60:02d}:{i % 60:02d}Z INFO downloading shard {i}/240 ({(i * 37) % 90 + 10}.0 MB/s)\")\n"
            "    for _ in range(60):\n        print(\"WARNING: cache miss for key 'models/index'; using the slow path\", file=sys.stderr)\n"
            "    print(\"INFO verifying shards\")\n    data = {\"shards\": 240}\n    return data[\"checksum\"]\n\n\nmain()\n")},
        "must_keep": ["Traceback (most recent call last):", "KeyError: 'checksum'",
                      "WARNING: cache miss for key 'models/index'; using the slow path"],
    },
]

# Sandbox argv for run_tests, mirroring testFrameworks in node_workspace_sandbox.go.
RUN_TESTS_ARGV = {
    "pytest": ["python3", "-m", "pytest", "-q", "-p", "no:cacheprovider"],
    "unittest": ["python3", "-m", "unittest", "discover", "-q"],
    "go": ["go", "test", "./..."],
    "npm": ["npm", "test", "--silent"],
    "cargo": ["cargo", "test", "--offline", "--quiet"],
    "make": ["make", "test"],
}


def _git(cwd: pathlib.Path, *args: str) -> None:
    """Run one git command in the fixture repository (fixed identity, no hooks, no global config)."""
    subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                    "-c", "core.hooksPath=/dev/null", "-c", "init.defaultBranch=main", *args],
                   cwd=cwd, check=True, capture_output=True, timeout=60)


def _git_repo(root: pathlib.Path, kind) -> None:
    """Build a repository whose status has tracked changes, a staged rename, a conflict and (big) many untracked files."""
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init", "-q")
    (root / "src").mkdir()
    (root / "docs").mkdir()
    (root / "src/app.py").write_text("print('v1')\n")
    (root / "src/conflict.txt").write_text("base\n")
    (root / "docs/old.md").write_text("# old\n")
    for i in range(6):
        (root / f"src/mod{i}.py").write_text(f"X = {i}\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "base")
    if kind == "small":
        (root / "src/app.py").write_text("print('v2')\n")
        (root / "notes.txt").write_text("todo\n")
        return
    _git(root, "checkout", "-q", "-b", "other")
    (root / "src/conflict.txt").write_text("theirs\n")
    _git(root, "commit", "-q", "-am", "theirs")
    _git(root, "checkout", "-q", "main")
    (root / "src/conflict.txt").write_text("ours\n")
    _git(root, "commit", "-q", "-am", "ours")
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "merge", "-q", "other"], cwd=root, capture_output=True, timeout=60)
    (root / "src/app.py").write_text("print('v2')\n")
    (root / "src/new_module.py").write_text("Y = 1\n")
    _git(root, "add", "src/new_module.py")
    _git(root, "mv", "docs/old.md", "docs/renamed.md")
    (root / "notes.txt").write_text("todo\n")
    (root / "scratch.py").write_text("pass\n")
    for i in range(4):
        (root / f"docs/draft{i}.md").write_text("draft\n")
    for d in range(6):
        for f in range(25):
            p = root / f"build/lib/shop/part{d}/gen_{f:02d}.py"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# generated\n")
    for pkg in ("requests", "urllib3", "idna", "certifi", "charset_normalizer"):
        for f in range(40):
            p = root / f".venv/lib/python3.13/site-packages/{pkg}/m{f:02d}.py"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# vendored\n")


def _run(argv: list[str], cwd: pathlib.Path, home: pathlib.Path) -> tuple[str, str, int]:
    """Run argv (no shell) with a minimal environment; returns stdout, stderr and the exit code."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1", "GOPROXY": "off", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off",
        "GOFLAGS": "-mod=mod", "GOCACHE": str(home / "gocache"), "GOPATH": str(home / "gopath"),
        "CARGO_NET_OFFLINE": "true", "CARGO_TERM_COLOR": "never", "CARGO_TARGET_DIR": str(cwd / "target"),
        "NPM_CONFIG_OFFLINE": "true", "NPM_CONFIG_UPDATE_NOTIFIER": "false", "NPM_CONFIG_FUND": "false",
        "NPM_CONFIG_AUDIT": "false", "NO_COLOR": "1",
    }
    # rustup's cargo proxy finds its toolchains through these; they hold no secrets.
    real_home = pathlib.Path(os.environ.get("HOME", "/root"))
    env["RUSTUP_HOME"] = os.environ.get("RUSTUP_HOME", str(real_home / ".rustup"))
    env["CARGO_HOME"] = os.environ.get("CARGO_HOME", str(real_home / ".cargo"))
    p = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=TIMEOUT_S)
    return p.stdout, p.stderr, p.returncode


def _scrub(text: str, paths: list[str]) -> str:
    """Rewrite machine paths to the sandbox view (/workspace) so no local path or user name is kept (CWE-200)."""
    for p in sorted(paths, key=len, reverse=True):
        text = text.replace(p, WORKSPACE)
    return text


def capture(out: pathlib.Path) -> int:
    """Write every fixture project, run its tool, and write <name>.stdout/.stderr + manifest.json into out."""
    for tool in ("go", "python3", "cargo", "npm", "make", "gcc", "git"):
        if shutil.which(tool) is None:
            print(f"setup: {tool} is not on PATH", file=sys.stderr)
            return 2
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    failed = False
    with tempfile.TemporaryDirectory(prefix="reducer-corpus-") as tmp:
        tmpdir = pathlib.Path(tmp).resolve()
        home = tmpdir / "home"
        home.mkdir()
        for fx in FIXTURES:
            proj = tmpdir / fx["name"]
            if fx.get("git"):
                _git_repo(proj, fx["git"])
                argv = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.pager=cat", "status",
                        "--porcelain=v1", "--branch", "--untracked-files=all"]
            else:
                for rel, body in fx["files"].items():
                    p = proj / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(body)
                argv = RUN_TESTS_ARGV[fx["args"]["framework"]] if fx["tool"] == "run_tests" else fx["args"]["argv"]
            stdout, stderr, code = _run(argv, proj, home)
            scrub = [str(proj), str(tmpdir), str(home)]
            stdout, stderr = _scrub(stdout, scrub), _scrub(stderr, scrub)
            raw = stdout + "\n" + stderr
            missing = [m for m in fx["must_keep"] if m not in raw]
            if missing:
                failed = True
                print(f"FAIL {fx['name']}: must_keep not in the raw output: {missing}", file=sys.stderr)
            (out / f"{fx['name']}.stdout").write_text(stdout)
            (out / f"{fx['name']}.stderr").write_text(stderr)
            manifest.append({"name": fx["name"], "tool": fx["tool"], "args": fx["args"], "argv": argv,
                             "exit_code": code, "must_keep": fx["must_keep"]})
            print(f"{fx['name']}: exit {code}, stdout {len(stdout.splitlines())} lines, "
                  f"stderr {len(stderr.splitlines())} lines")
    versions = {}
    for name, argv in (("go", ["go", "version"]), ("python3", ["python3", "--version"]),
                       ("pytest", ["python3", "-m", "pytest", "--version"]), ("cargo", ["cargo", "--version"]),
                       ("node", ["node", "--version"]), ("npm", ["npm", "--version"]), ("gcc", ["gcc", "--version"]),
                       ("make", ["make", "--version"]), ("git", ["git", "--version"])):
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        versions[name] = (p.stdout or p.stderr).splitlines()[0].strip() if (p.stdout or p.stderr) else "unknown"
    (out / "manifest.json").write_text(json.dumps({"schema": "p2p-reducer-corpus/v1", "workspace": WORKSPACE,
                                                    "tools": versions, "fixtures": manifest}, indent=2) + "\n")
    return 1 if failed else 0


def tokens(report: pathlib.Path, min_saving: float) -> int:
    """Count o200k_base tokens of every before/after tool message in report and apply the >= min_saving gate."""
    try:
        import tiktoken  # noqa: PLC0415 - optional, only this subcommand needs it
    except ImportError:
        print("setup: tiktoken is not installed (pip install tiktoken==0.14.0)", file=sys.stderr)
        return 2
    enc = tiktoken.get_encoding("o200k_base")
    summary = json.loads((report / "summary.json").read_text())
    rows, tb, ta, eb, ea = [], 0, 0, 0, 0
    ok = True
    for fx in summary["fixtures"]:
        before = (report / f"{fx['name']}.before.json").read_text()
        after = (report / f"{fx['name']}.after.json").read_text()
        nb, na = len(enc.encode(before)), len(enc.encode(after))
        tb, ta, eb, ea = tb + nb, ta + na, eb + fx["est_tokens_before"], ea + fx["est_tokens_after"]
        if na > nb:
            ok = False
        if fx.get("missing"):
            ok = False
        rows.append({"name": fx["name"], "o200k_before": nb, "o200k_after": na,
                     "saving": round(1 - na / nb, 4) if nb else 0.0, "missing": fx.get("missing", [])})
    saving = 1 - ta / tb if tb else 0.0
    result = {"tokenizer": f"tiktoken {tiktoken.__version__} o200k_base", "fixtures": rows,
              "total_o200k_before": tb, "total_o200k_after": ta, "saving_o200k": round(saving, 4),
              "total_est_before": eb, "total_est_after": ea, "saving_est": round(1 - ea / eb, 4) if eb else 0.0,
              "min_saving": min_saving, "gate_met": ok and saving >= min_saving}
    (report / "tokens.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{'fixture':28} {'before':>8} {'after':>8} {'saving':>7}")
    for r in rows:
        print(f"{r['name']:28} {r['o200k_before']:>8} {r['o200k_after']:>8} {r['saving'] * 100:>6.1f}%")
    print(f"{'TOTAL (o200k_base)':28} {tb:>8} {ta:>8} {saving * 100:>6.1f}%")
    print(f"{'TOTAL (gateway bytes/4)':28} {eb:>8} {ea:>8} {result['saving_est'] * 100:>6.1f}%")
    print("gate:", "met" if result["gate_met"] else "MISSED", f"(>= {min_saving * 100:.0f}% fewer tokens, no fixture "
          "grows, every must_keep line kept)")
    return 0 if result["gate_met"] else 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("capture", help="run the real tools on fixture projects and write the corpus")
    c.add_argument("--out", required=True, type=pathlib.Path, help="corpus directory to write")
    t = sub.add_parser("tokens", help="count o200k_base tokens of a Go corpus-test report and apply the gate")
    t.add_argument("--report", required=True, type=pathlib.Path, help="directory P2P_REDUCER_REPORT pointed at")
    t.add_argument("--min-saving", type=float, default=0.20, help="required fraction of tokens saved (default 0.20)")
    a = ap.parse_args()
    if a.cmd == "capture":
        return capture(a.out)
    if not 0.0 <= a.min_saving < 1.0:
        print("usage: --min-saving must be in [0, 1)", file=sys.stderr)
        return 2
    return tokens(a.report, a.min_saving)


if __name__ == "__main__":
    sys.exit(main())
