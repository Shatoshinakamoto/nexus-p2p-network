#!/usr/bin/env python3
"""run.py -- run the gateway API conformance suite against the Go gateway (and, opt-in, the decentralized gateway).

Purpose: the gateway contract (P2P-AI-Gateways/SPEC.md) checked from outside the code, request by request. Since
ADR-031 (2026-11-17) the Go gateway is the only gateway; the Python, TypeScript and Rust gateways were removed. The
decentralized gateway (decentralized/gateway, built on decentralized/gateway-core) can be checked against the same
cases with --gateway dts. This runner starts each selected gateway on loopback with a
deterministic mock node (mock_node.py), sends the requests in cases.json, and checks status codes, error codes,
JSON fields, streaming formats, headers and what reached the node. A gateway passes when every case passes.
It is the "API fixtures" part of the shared conformance suite in docs/language-roadmap.md; the node golden frames
are P2P-AI-Nodes/spec/vectors.json and the signed-plan vectors are in the plan-signing tests.

Usage:
    python3 P2P-AI-Gateways/conformance/run.py                       # the Go gateway, build first
    python3 P2P-AI-Gateways/conformance/run.py --gateway go,dts      # plus the decentralized gateway
    python3 P2P-AI-Gateways/conformance/run.py --only trust --report out.json
    python3 P2P-AI-Gateways/conformance/run.py --list
Full reference: docs/commands/gateway-conformance.md.

Inputs and trust boundaries:
    - cases.json (repository file, reviewed like code). It is validated before anything starts: unknown keys,
      a duplicate id or an unknown profile stop the run (exit 2).
    - The gateways under test and the mock node, all on 127.0.0.1 with ephemeral ports.
Outputs: one PASS/FAIL/SKIP line per case and gateway, a summary, optional JSON report; exit 0 only if nothing failed.

Security controls:
    - CWE-798 / CWE-532: every secret (admin key, enrollment token, signing key, metrics token, and keys and node
      tokens the gateway hands out) is generated per run with the secrets module, passed only through the child's
      environment, and replaced by "<redacted>" in every line, log excerpt and report this runner writes.
    - NIST SC-7: gateways and mocks bind to 127.0.0.1 only; nothing is published.
    - CWE-78: child processes are started from fixed argument lists (no shell); case data never reaches a command.
    - CWE-400: every request has a timeout, and every gateway is stopped (terminate, then kill) when its profile ends.
    - Determinism: the runner removes every inherited GATEWAY_* variable, so a developer's own settings cannot
      change the result.

Dependencies: Python 3.9+ standard library only (http.client, json, subprocess, secrets). The gateways' own
toolchains (Go; Node.js + npm for dts) are needed only for the gateways selected.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent  # P2P-AI-Gateways
sys.path.insert(0, str(HERE))
import mock_node  # local module next to this file, found through sys.path above

ALL_GATEWAYS = ("go",)
# "dts" = decentralized/gateway (the gateway-core TypeScript library plus the decentralized layer). Opt-in: it is not
# in the default set. A case limited with "gateways" names "ts" for it, the name the TypeScript gateway had before
# ADR-031 moved it into decentralized/gateway-core.
OPT_IN_GATEWAYS = ("dts",)
KNOWN_GATEWAYS = ALL_GATEWAYS + OPT_IN_GATEWAYS
EXE = ".exe" if os.name == "nt" else ""
# npm is npm.cmd on Windows. Resolving it here lets every call run without a shell; before, the calls passed
# shell=os.name == "nt" and went through cmd.exe (Bandit B602). SECURITY: no shell, fixed argv only (CWE-78).
NPM = shutil.which("npm") or "npm"

# Allowed keys in cases.json (SECURITY: allow-list the fixture format, so a typo is an error and not a skipped check).
CASE_KEYS = {"id", "profile", "spec", "why", "gateways", "skip_reason", "request", "expect", "save", "save_headers",
             "retry", "mock_expect", "needs"}
REQUEST_KEYS = {"method", "path", "key", "headers", "body", "body_size"}
EXPECT_KEYS = {"status", "json", "present", "absent", "types", "len", "ge", "headers", "headers_absent",
               "body_contains", "body_not_contains", "format", "content", "find"}
PROFILE_KEYS = {"why", "env", "mocks"}
MOCK_KEYS = {"fail_all"}
MOCK_EXPECT_KEYS = {"mock", "path", "headers_present", "headers_absent", "json", "absent"}
RETRY_KEYS = {"attempts", "interval_s"}
FORMATS = {"sse", "sse-completion", "ndjson", "ndjson-generate"}


class SuiteError(Exception):
    """The suite file or the environment is wrong (exit 2), as opposed to a gateway failing a case (exit 1)."""


# ----------------------------------------------------------------------------------------------- fixture loading
def load_suite(path: Path) -> dict:
    """Read and validate cases.json; return it. Raises SuiteError on any format problem."""
    try:
        suite = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SuiteError(f"cannot read {path}: {e}") from None
    if not isinstance(suite, dict) or suite.get("version") != 1:
        raise SuiteError("cases.json: version must be 1")
    profiles, cases = suite.get("profiles"), suite.get("cases")
    if not isinstance(profiles, dict) or not profiles or not isinstance(cases, list) or not cases:
        raise SuiteError("cases.json: needs non-empty 'profiles' and 'cases'")
    for name, prof in profiles.items():
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) or not isinstance(prof, dict):
            raise SuiteError(f"profile {name!r}: bad name or not an object")
        if set(prof) - PROFILE_KEYS:
            raise SuiteError(f"profile {name}: unknown keys {sorted(set(prof) - PROFILE_KEYS)}")
        for k, v in prof.get("env", {}).items():
            if not re.fullmatch(r"GATEWAY_[A-Z0-9_]{1,64}", k) or not isinstance(v, str):
                raise SuiteError(f"profile {name}: env {k!r} must be a GATEWAY_* string")
        mocks = prof.get("mocks", {"node": {}})
        # SECURITY: mocks are allow-listed like everything else, so a typo cannot quietly start a
        # healthy mock where a broken one was meant (CWE-20).
        if not isinstance(mocks, dict) or not mocks:
            raise SuiteError(f"profile {name}: mocks must be a non-empty object")
        for mname, mopt in mocks.items():
            if not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", mname) or not isinstance(mopt, dict) or set(mopt) - MOCK_KEYS:
                raise SuiteError(f"profile {name}: mock {mname!r} has a bad name or unknown keys")
    seen = set()
    for c in cases:
        cid = c.get("id") if isinstance(c, dict) else None
        if not isinstance(cid, str) or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,79}", cid):
            raise SuiteError(f"case id {cid!r} is missing or not [a-z0-9.-]")
        if (c.get("profile"), cid) in seen:  # ids are unique within a profile
            raise SuiteError(f"duplicate case id {cid} in profile {c.get('profile')}")
        # A case may name the cases whose effect on the gateway it checks. Only earlier cases of the same profile can be
        # named, so --only can never be left waiting for a case that runs later or on another gateway instance.
        needs = c.get("needs", [])
        if not isinstance(needs, list) or not all(isinstance(n, str) and (c.get("profile"), n) in seen for n in needs):
            raise SuiteError(f"{cid}: needs must list earlier cases of the same profile")
        seen.add((c.get("profile"), cid))
        for keys, obj, what in ((CASE_KEYS, c, "case"), (REQUEST_KEYS, c.get("request", {}), "request"),
                                (EXPECT_KEYS, c.get("expect", {}), "expect")):
            if not isinstance(obj, dict) or set(obj) - keys:
                raise SuiteError(f"{cid}: unknown {what} keys {sorted(set(obj) - keys) if isinstance(obj, dict) else obj}")
        if c.get("profile") not in profiles:
            raise SuiteError(f"{cid}: unknown profile {c.get('profile')!r}")
        # SECURITY: the optional blocks are allow-lists too; a misspelt check would otherwise never
        # run and the case would pass without checking anything (CWE-20).
        if "mock_expect" in c:
            me = c["mock_expect"]
            if not isinstance(me, dict) or set(me) - MOCK_EXPECT_KEYS:
                raise SuiteError(f"{cid}: unknown mock_expect keys {sorted(set(me) - MOCK_EXPECT_KEYS) if isinstance(me, dict) else me}")
            if me.get("mock") not in profiles[c["profile"]].get("mocks", {"node": {}}):
                raise SuiteError(f"{cid}: mock_expect names no mock of profile {c['profile']}")
            ab = me.get("absent", [])
            if not isinstance(ab, list) or not all(isinstance(x, str) and x for x in ab):
                raise SuiteError(f"{cid}: mock_expect absent must be a list of paths")
        if "retry" in c and (not isinstance(c["retry"], dict) or set(c["retry"]) - RETRY_KEYS):
            raise SuiteError(f"{cid}: retry takes only {sorted(RETRY_KEYS)}")
        for blk in ("save", "save_headers"):
            if blk in c and (not isinstance(c[blk], dict) or not all(isinstance(v, str) for v in c[blk].values())):
                raise SuiteError(f"{cid}: {blk} must map names to strings")
        if "status" not in c.get("expect", {}):
            raise SuiteError(f"{cid}: expect.status is required")
        if "format" in c["expect"] and c["expect"]["format"] not in FORMATS:
            raise SuiteError(f"{cid}: format must be one of {sorted(FORMATS)}")
        for g in c.get("gateways", []):
            if g not in ALL_GATEWAYS:  # cases name the four base gateways; dts follows "ts"
                raise SuiteError(f"{cid}: unknown gateway {g!r}")
        if c.get("gateways") and not c.get("skip_reason"):
            raise SuiteError(f"{cid}: a case limited to some gateways needs skip_reason")
    return suite


def select_cases(cases: list, only: str | None) -> list:
    """Return the cases of one profile that a run sends, in file order.

    cases: the profile's cases as load_suite accepted them. only: the --only text, or None for all of them.
    With `only`, the cases whose id contains it run, plus setup cases, cases that save a value for later cases, and
    every case that one of these names in "needs" (and what that one needs), so a case picked alone still passes.
    """
    if not only:
        return list(cases)
    wanted: set = set()
    # Backwards, because "needs" only ever names earlier cases: one pass follows the whole chain.
    for c in reversed(cases):
        if c["id"] in wanted or only in c["id"] or c["id"].startswith("setup.") or c.get("save") or c.get("save_headers"):
            wanted.add(c["id"])
            wanted.update(c.get("needs", []))
    return [c for c in cases if c["id"] in wanted]


# ---------------------------------------------------------------------------------------------- small utilities
def free_port() -> int:
    """Return a free TCP port on 127.0.0.1 (the gateway binds it a moment later)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


_MISSING = object()


def dig(obj, path: str):
    """Follow a dotted path ("choices.0.message.content") through dicts and lists; _MISSING when absent."""
    cur = obj
    for part in path.split(".") if path else []:
        if isinstance(cur, list) and re.fullmatch(r"-?\d+", part):
            i = int(part)
            if -len(cur) <= i < len(cur):
                cur = cur[i]
                continue
            return _MISSING
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
            continue
        return _MISSING
    return cur


TYPE_NAMES = {"string": str, "number": (int, float), "integer": int, "boolean": bool, "object": dict,
              "array": list, "null": type(None)}


def same(got, want) -> bool:
    """JSON equality: 2 == 2.0, but true is not 1 (Python would say it is)."""
    if isinstance(got, bool) or isinstance(want, bool):
        return type(got) is type(want) and got == want
    return got == want


def type_ok(value, name: str) -> bool:
    """True when value has the JSON type name (bool is not a number, as in JSON)."""
    if name in ("number", "integer") and isinstance(value, bool):
        return False
    return isinstance(value, TYPE_NAMES[name])


class Redactor:
    """Replaces every secret this run knows by "<redacted>" (CWE-532)."""

    def __init__(self) -> None:
        self.secrets: set[str] = set()

    def add(self, value: str) -> None:
        if isinstance(value, str) and len(value) >= 8:
            self.secrets.add(value)

    def __call__(self, text: str) -> str:
        for s in sorted(self.secrets, key=len, reverse=True):
            text = text.replace(s, "<redacted>")
        return text


def substitute(value, variables: dict):
    """Replace ${name} in every string inside value. Raises KeyError for an unknown name."""
    if isinstance(value, str):
        return re.sub(r"\$\{([a-z_][a-z0-9_.]*)\}", lambda m: variables[m.group(1)], value)
    if isinstance(value, list):
        return [substitute(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, variables) for k, v in value.items()}
    return value


# ---------------------------------------------------------------------------------------------------- HTTP client
class Response:
    """One HTTP answer: status, lower-case headers (a name may repeat), raw body and parsed JSON when it is JSON."""

    def __init__(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
        self.status, self.headers, self.body = status, [(k.lower(), v) for k, v in headers], body
        try:
            self.json = json.loads(body) if body else _MISSING
        except ValueError:
            self.json = _MISSING

    def header(self, name: str):
        for k, v in self.headers:
            if k == name.lower():
                return v
        return None


def http_call(base_port: int, method: str, path: str, headers: list[tuple[str, str]], body: bytes | None,
              timeout: float) -> Response:
    """Send one request with http.client, so a header can be sent twice (urllib merges repeated names)."""
    conn = http.client.HTTPConnection("127.0.0.1", base_port, timeout=timeout)
    try:
        conn.putrequest(method, path, skip_accept_encoding=True)
        for k, v in headers:
            conn.putheader(k, v)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        r = conn.getresponse()
        return Response(r.status, r.getheaders(), r.read())
    finally:
        conn.close()


# ------------------------------------------------------------------------------------------------ stream parsing
def parse_sse(body: bytes, kind: str = "chat") -> tuple[str, list[str]]:
    """Parse an OpenAI SSE stream. Returns (joined content, problems).

    kind "chat": chat.completion.chunk objects, content from choices.0.delta.content.
    kind "completion": text_completion objects (legacy /v1/completions), content from choices.0.text.
    """
    obj, field = ("chat.completion.chunk", "choices.0.delta.content") if kind == "chat" else \
        ("text_completion", "choices.0.text")
    problems, content, datas, comments = [], [], [], 0
    for line in body.decode("utf-8", "replace").splitlines():
        if line.startswith(":"):
            comments += 1
        elif line.startswith("data: "):
            datas.append(line[6:])
        elif line.strip():
            problems.append(f"unexpected SSE line {line[:60]!r}")
    if not datas or datas[-1] != "[DONE]":
        problems.append("stream does not end with data: [DONE]")
    for d in datas[:-1]:
        try:
            chunk = json.loads(d)
        except ValueError:
            problems.append(f"data line is not JSON: {d[:60]!r}")
            continue
        if chunk.get("object") != obj:
            problems.append(f"chunk object is not {obj}")
        piece = dig(chunk, field)
        if isinstance(piece, str):
            content.append(piece)
    if comments == 0:
        problems.append("no ': p2p' status comment (SPEC section 8)")
    return "".join(content), problems


def parse_ndjson(body: bytes, field: str) -> tuple[str, list[str]]:
    """Parse an Ollama NDJSON stream; field is "message.content" (chat) or "response" (generate)."""
    problems, content, objs = [], [], []
    for line in body.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        try:
            objs.append(json.loads(line))
        except ValueError:
            problems.append(f"line is not JSON: {line[:60]!r}")
    if not objs or objs[-1].get("done") is not True:
        problems.append("last line does not have done: true")
    for o in objs:
        piece = dig(o, field)
        if isinstance(piece, str):
            content.append(piece)
    return "".join(content), problems


# ------------------------------------------------------------------------------------------------- expectations
def check_expect(exp: dict, r: Response, variables: dict) -> list[str]:
    """Compare a response with a case's expect block; return the list of differences (empty = pass)."""
    out = []
    want = exp["status"]
    if r.status not in (want if isinstance(want, list) else [want]):
        out.append(f"status {r.status}, want {want}")
    doc = r.json
    needs_json = any(k in exp for k in ("json", "present", "absent", "types", "len", "ge", "find"))
    if needs_json and doc is _MISSING:
        return out + [f"body is not JSON: {r.body[:80]!r}"]
    for path, val in substitute(exp.get("json", {}), variables).items():
        got = dig(doc, path)
        if got is _MISSING or not same(got, val):
            out.append(f"{path} = {got if got is not _MISSING else '<missing>'!r}, want {val!r}")
    for path in exp.get("present", []):
        if dig(doc, path) is _MISSING:
            out.append(f"{path} missing")
    for path in exp.get("absent", []):
        if dig(doc, path) is not _MISSING:
            out.append(f"{path} present, must be absent")
    for path, tname in exp.get("types", {}).items():
        got = dig(doc, path)
        if got is _MISSING or not type_ok(got, tname):
            out.append(f"{path} is not a {tname}")
    for path, n in exp.get("len", {}).items():
        got = dig(doc, path)
        if not isinstance(got, (list, dict, str)) or len(got) != n:
            out.append(f"len({path}) = {len(got) if isinstance(got, (list, dict, str)) else '<n/a>'}, want {n}")
    for path, n in exp.get("ge", {}).items():
        got = dig(doc, path)
        if got is _MISSING or not type_ok(got, "number"):
            out.append(f"{path} is not a number")
        elif got < n:
            out.append(f"{path} = {got}, want >= {n}")
    for f in exp.get("find", []):
        items = dig(doc, f["in"])
        where = substitute(f["where"], variables)
        match = [i for i in items if isinstance(i, dict) and all(i.get(k) == v for k, v in where.items())] \
            if isinstance(items, list) else []
        if len(match) != 1:
            out.append(f"{f['in']}: {len(match)} entries match {where}, want 1")
            continue
        for path, val in f.get("json", {}).items():
            if not same(dig(match[0], path), val):
                out.append(f"{f['in']}[{where}].{path} = {dig(match[0], path)!r}, want {val!r}")
    for name, pattern in exp.get("headers", {}).items():
        got = r.header(name)
        if got is None or not re.fullmatch(pattern, got):
            out.append(f"header {name} = {got!r}, want /{pattern}/")
    for name in exp.get("headers_absent", []):
        if r.header(name) is not None:
            out.append(f"header {name} present, must be absent")
    text = r.body.decode("utf-8", "replace")
    for s in substitute(exp.get("body_contains", []), variables):
        if s not in text:
            out.append(f"body lacks {s!r}")
    for s in substitute(exp.get("body_not_contains", []), variables):
        if s in text:
            out.append("body contains a value it must not echo")  # never print the value itself
    fmt = exp.get("format")
    if fmt:
        if fmt in ("sse", "sse-completion"):
            content, problems = parse_sse(r.body, "chat" if fmt == "sse" else "completion")
        else:
            content, problems = parse_ndjson(r.body, "response" if fmt == "ndjson-generate" else "message.content")
        out += problems
        if "content" in exp and content != exp["content"]:
            out.append(f"streamed content {content!r}, want {exp['content']!r}")
    return out


def check_mock(spec: dict, mocks: dict, variables: dict | None = None) -> list[str]:
    """Check the newest POST a mock node received (mock_expect block); return the differences.

    spec: the case's mock_expect (validated by load_suite). mocks: name -> (server, MockState).
    variables: for ${...} in the json values. The json check reads the node request's JSON body,
    for example that the gateway capped options.num_predict before sending it on; absent lists dotted paths
    that must not exist in that body (for example "tools" in a tiered draft request, which gets no tools).
    """
    state = mocks[spec["mock"]][1]
    reqs = [r for r in state.snapshot() if r["method"] == "POST"]
    if not reqs:
        return [f"mock {spec['mock']} received no POST"]
    last, out = reqs[-1], []
    if "path" in spec and last["path"] != spec["path"]:
        out.append(f"mock got {last['path']}, want {spec['path']}")
    for h in spec.get("headers_present", []):
        if h not in last["headers"]:
            out.append(f"node request lacks header {h}")
    for h in spec.get("headers_absent", []):
        if h in last["headers"]:
            out.append(f"node request carries header {h}, must not")
    body = last.get("body")
    for path, val in substitute(spec.get("json", {}), variables or {}).items():
        got = dig(body, path) if isinstance(body, (dict, list)) else _MISSING
        if got is _MISSING or not same(got, val):
            out.append(f"node request {path} = {got if got is not _MISSING else '<missing>'!r}, want {val!r}")
    for path in spec.get("absent", []):
        if isinstance(body, (dict, list)) and dig(body, path) is not _MISSING:
            out.append(f"node request has {path}, must not")
    return out


# --------------------------------------------------------------------------------------------- gateway handling
def build(lang: str, work: Path, do_build: bool) -> tuple[list[str], Path]:
    """Build (when asked) and return (command, working directory) for one gateway."""
    if lang == "go":
        out = work / ("gateway-go" + EXE)
        if do_build or not out.exists():
            subprocess.run(["go", "build", "-o", str(out), "./cmd/gateway"], cwd=ROOT / "Go", check=True)
        return [str(out)], ROOT / "Go"
    if lang == "dts":
        dts = ROOT.parent / "decentralized" / "gateway"
        if do_build:
            # The decentralized gateway links its base library (gateway-core) and the protocol library from this repository.
            for sub in (ROOT.parent / "decentralized" / "protocol", ROOT.parent / "decentralized" / "gateway-core", dts):
                if not (sub / "node_modules").is_dir():
                    subprocess.run([NPM, "ci"], cwd=sub, check=True)
                subprocess.run([NPM, "run", "build"], cwd=sub, check=True)
        if not (dts / "dist" / "src" / "main.js").exists():
            raise SuiteError("decentralized gateway not built (run without --no-build)")
        return ["node", "dist/src/main.js"], dts
    raise SuiteError(f"unknown gateway {lang}")


class Gateway:
    """One gateway process for one profile, with its log file. Use as a context manager."""

    def __init__(self, cmd, cwd, env, log_path: Path, port: int) -> None:
        self.cmd, self.cwd, self.env, self.log_path, self.port = cmd, cwd, env, log_path, port
        self.proc = None

    def __enter__(self):
        self.log = open(self.log_path, "wb")
        # SECURITY: argument list, no shell (CWE-78); secrets only in the child's environment.
        self.proc = subprocess.Popen(self.cmd, cwd=self.cwd, env=self.env, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise SuiteError(f"gateway exited at start (code {self.proc.returncode})")
            try:
                if http_call(self.port, "GET", "/health", [], None, 2).status == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.1)
        raise SuiteError("gateway did not answer /health within 60 s")

    def __exit__(self, *exc):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        self.log.close()



def log_tail(path: Path, n: int = 15) -> str:
    """Last n lines of a gateway log (empty when unreadable)."""
    try:
        return "\n".join(path.read_text("utf-8", "replace").splitlines()[-n:])
    except OSError:
        return ""


def base_env(port: int, variables: dict) -> dict:
    """Environment for a gateway: the parent's minus every GATEWAY_* setting, plus the suite's fixed settings."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GATEWAY_")}
    env.update({
        "GATEWAY_LISTEN": f"127.0.0.1:{port}",
        "GATEWAY_ADMIN_KEY": variables["admin_key"],
        "GATEWAY_ENROLL_TOKEN": variables["enroll_token"],
        "GATEWAY_SIGNING_KEY": variables["signing_key"],
        "GATEWAY_METRICS_TOKEN": variables["metrics_token"],
        "GATEWAY_OLLAMA_URL": "",
        # Generous rate limits so the suite measures behaviour, not its own speed; the lockout has its own profile.
        "GATEWAY_IP_RATE_RPS": "1000", "GATEWAY_IP_RATE_BURST": "2000",
        "GATEWAY_KEY_RATE_RPS": "1000", "GATEWAY_KEY_RATE_BURST": "2000",
        "GATEWAY_HEARTBEAT_TIMEOUT_SEC": "60",
        "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1",
    })
    return env


# ------------------------------------------------------------------------------------------------------ running
def run_case(case: dict, port: int, variables: dict, mocks: dict, redact: Redactor, timeout: float) -> list[str]:
    """Run one case (with its retries); return the differences (empty = pass). Saves variables on success."""
    req = case["request"]
    try:
        r_spec = substitute(req, variables)
    except KeyError as e:
        return [f"variable {e.args[0]} is not set (an earlier setup case failed)"]
    headers = [("Content-Type", "application/json")]
    key = r_spec.get("key")
    if key:
        headers.append(("Authorization", "Bearer " + key))
    headers += [tuple(h) for h in r_spec.get("headers", [])]
    body = None
    if "body" in r_spec:
        body = json.dumps(r_spec["body"]).encode()
    elif "body_size" in r_spec:
        n = int(r_spec["body_size"])
        body = b'{"pad":"' + b"x" * max(0, n - 10) + b'"}'
    retry = case.get("retry", {})
    attempts, interval = int(retry.get("attempts", 1)), float(retry.get("interval_s", 0.2))
    problems: list[str] = []
    for i in range(max(1, attempts)):
        try:
            r = http_call(port, r_spec.get("method", "GET"), r_spec["path"], headers, body, timeout)
        except OSError as e:
            problems = [f"request failed: {e}"]
        else:
            problems = check_expect(case["expect"], r, variables)
            if not problems and "mock_expect" in case:
                problems = check_mock(case["mock_expect"], mocks, variables)
            if not problems:
                for name, path in case.get("save", {}).items():
                    val = dig(r.json, path)
                    if val is _MISSING:
                        return [f"cannot save {name}: {path} missing"]
                    variables[name] = str(val)
                    if name.endswith(("_key", "_token")):
                        redact.add(str(val))
                for name, hname in case.get("save_headers", {}).items():
                    val = r.header(hname)
                    if val is None:
                        return [f"cannot save {name}: header {hname} missing"]
                    variables[name] = val
                return []
        if i + 1 < attempts:
            time.sleep(interval)
    return problems


def run_gateway(lang: str, suite: dict, cmd, cwd, work: Path, only: str | None, redact: Redactor,
                timeout: float, results: list, verbose: bool) -> None:
    """Run every profile of the suite against one gateway and append result dicts to results."""
    for pname, prof in suite["profiles"].items():
        cases = [c for c in suite["cases"] if c["profile"] == pname]
        if not cases:
            continue
        variables = {
            "admin_key": "adm-" + secrets.token_urlsafe(24), "enroll_token": "enr-" + secrets.token_urlsafe(24),
            "signing_key": "sig-" + secrets.token_urlsafe(24), "metrics_token": "met-" + secrets.token_urlsafe(24),
            "model": suite.get("model", mock_node.MODEL),
        }
        for k in ("admin_key", "enroll_token", "signing_key", "metrics_token"):
            redact.add(variables[k])
        mocks = {}
        for mname, mopt in prof.get("mocks", {"node": {}}).items():
            srv, st = mock_node.start(fail_all=bool(mopt.get("fail_all")))
            mocks[mname] = (srv, st)
            variables[f"mock_url.{mname}"] = f"http://127.0.0.1:{srv.server_address[1]}"
        port = free_port()
        env = base_env(port, variables)
        env["GATEWAY_ATTACHMENT_DIR"] = str(work / f"{lang}-{pname}-att")
        env["GATEWAY_WORKSPACE_DIR"] = str(work / f"{lang}-{pname}-ws")
        env.update(substitute(prof.get("env", {}), variables))
        log_path = work / f"{lang}-{pname}.log"
        try:
            with Gateway(cmd, cwd, env, log_path, port) as gw:
                for c in select_cases(cases, only):
                    if c.get("gateways") and ("ts" if lang == "dts" else lang) not in c["gateways"]:
                        results.append({"gateway": lang, "profile": pname, "id": c["id"], "status": "SKIP",
                                        "detail": c["skip_reason"], "ms": 0})
                        continue
                    t0 = time.monotonic()
                    problems = run_case(c, port, variables, mocks, redact, timeout)
                    results.append({"gateway": lang, "profile": pname, "id": c["id"],
                                    "status": "FAIL" if problems else "PASS",
                                    "detail": redact("; ".join(problems)), "spec": c.get("spec", ""),
                                    "ms": int((time.monotonic() - t0) * 1000)})
                    print_result(results[-1], verbose)
                    if problems and verbose:
                        print(redact(log_tail(gw.log_path)), flush=True)
        except SuiteError as e:
            tail = redact(log_tail(log_path))
            for c in cases:
                results.append({"gateway": lang, "profile": pname, "id": c["id"], "status": "FAIL",
                                "detail": redact(str(e)), "ms": 0})
            print(f"FAIL {lang:6} {pname}: {redact(str(e))}\n{tail}", flush=True)
        finally:
            for srv, _ in mocks.values():
                srv.shutdown()
                srv.server_close()


def print_result(r: dict, verbose: bool) -> None:
    line = f"{r['status']} {r['gateway']:6} {r['profile']:10} {r['id']}"
    if r["detail"] and (r["status"] == "FAIL" or verbose):
        line += " :: " + r["detail"][:400]
    print(line, flush=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Gateway API conformance suite (docs/commands/gateway-conformance.md)")
    ap.add_argument("-g", "--gateway", default=",".join(ALL_GATEWAYS),
                    help="comma-separated: go, dts (default: go)")
    ap.add_argument("--cases", type=Path, default=HERE / "cases.json", help="suite file (default: cases.json here)")
    ap.add_argument("--only", metavar="TEXT", help="run only cases whose id contains TEXT (plus setup cases, the cases they need and "
                    "cases that save values for later ones)")
    ap.add_argument("--no-build", action="store_true", help="use existing builds instead of building first")
    ap.add_argument("--report", type=Path, metavar="FILE", help="write a JSON report (secrets redacted)")
    ap.add_argument("--keep-logs", type=Path, metavar="DIR", help="copy the gateway logs to DIR (secrets redacted)")
    ap.add_argument("--timeout", type=float, default=30.0, help="seconds per request (default 30)")
    ap.add_argument("--list", action="store_true", help="list the cases and exit")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every detail and a log tail on failure")
    args = ap.parse_args(argv)
    try:
        suite = load_suite(args.cases)
        langs = [g.strip() for g in args.gateway.split(",") if g.strip()]
        bad = [g for g in langs if g not in KNOWN_GATEWAYS]
        if bad or not langs:
            raise SuiteError(f"unknown gateway(s) {bad}; choose from {', '.join(KNOWN_GATEWAYS)}")
        if args.list:
            for c in suite["cases"]:
                only = f" [only {','.join(c['gateways'])}]" if c.get("gateways") else ""
                print(f"{c['profile']:10} {c['id']:40} {c.get('spec', '')}{only}")
            return 0
        if not 1 <= args.timeout <= 600:
            raise SuiteError("--timeout must be 1 to 600 seconds")
        work = Path(tempfile.mkdtemp(prefix="p2p-conformance-"))
        redact, results = Redactor(), []
        try:
            for lang in langs:
                cmd, cwd = build(lang, work, not args.no_build)
                run_gateway(lang, suite, cmd, cwd, work, args.only, redact, args.timeout, results, args.verbose)
        finally:
            if args.keep_logs:
                args.keep_logs.mkdir(parents=True, exist_ok=True)
                for f in work.glob("*.log"):
                    (args.keep_logs / f.name).write_text(redact(f.read_text("utf-8", "replace")), "utf-8")
            shutil.rmtree(work, ignore_errors=True)
    except SuiteError as e:
        print(f"conformance: {e}", file=sys.stderr)
        return 2
    except subprocess.CalledProcessError as e:
        print(f"conformance: build failed: {' '.join(map(str, e.cmd))} (exit {e.returncode})", file=sys.stderr)
        return 2
    summary = {}
    for r in results:
        s = summary.setdefault(r["gateway"], {"PASS": 0, "FAIL": 0, "SKIP": 0})
        s[r["status"]] += 1
    print("\nSummary")
    for g, s in summary.items():
        print(f"  {g:6} {s['PASS']} passed, {s['FAIL']} failed, {s['SKIP']} skipped")
    if args.report:
        args.report.write_text(json.dumps({"suite_version": 1, "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                           time.gmtime()), "summary": summary, "results": results}, indent=1), "utf-8")
    return 1 if any(s["FAIL"] for s in summary.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
