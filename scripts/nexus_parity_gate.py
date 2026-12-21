#!/usr/bin/env python3
"""nexus_parity_gate.py - the per-model NEXUS Engine parity gate and its pass list (ADR-038 E3, ADR-033 N8).

Purpose:
    The NEXUS Engine native runtime (``nexus-runtime``) may serve a model on the P2P-AI network only after that
    exact model passed a parity check against Ollama on the same source model. This script runs that check and
    keeps the pass list that the Go node and the Go gateway read (``deploy/nexus/parity-pass-list.json``).

    Subcommands:
      run    compare Ollama and a Nexus native runtime on fixed greedy prompts and one tool call; write a result
      check  validate a pass-list file (strict); exit 1 on any problem
      add    append an entry for a passed result to a pass-list file (atomic write)

    The nexus-engine repository runs the same script against its own runtime builds (ADR-038 E3: "a script both
    repos run"); the copy here is the reference.

Inputs and trust boundaries:
    - Answers from Ollama and from the runtime are untrusted: read with a size cap, parsed as JSON, only the fields
      the checks need are used, and nothing from them is executed.
    - The runtime token (optional) comes from a file and is sent only in the Authorization header to --runtime-url.
    - The pass list is operator-reviewed data (added in a pull request with HistoryTest evidence); ``check`` refuses
      unknown keys, bad shapes, duplicates and over-long validity.

Security controls:
    - SSRF (CWE-918): URLs must be http(s) on a loopback address unless --allow-remote, and remote needs https.
    - No redirects are followed, so the token never goes to another host (CWE-522).
    - Bounded reads (16 MiB per answer) and timeouts (CWE-400).
    - The token is never printed or written to the result (CWE-532, CWE-798).
    - Fail closed: any missing baseline (no tool call from Ollama, an HTTP error, an unreadable answer) is a fail,
      never a pass (CWE-636). Passing needs every check, not a score.
    - The pass list allows only fixed keys and allow-listed value shapes (CWE-20), so a list entry cannot carry
      markup or log injection into the node, gateway or admin UI (CWE-117, CWE-79).

Dependencies: Python 3.11+ standard library only (no new packages to vet).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# --- Pass-list format (keep in step with the Go readers: node nexus_parity.go, gateway nexus_parity.go) ----------

LIST_FORMAT = 1
MAX_ENTRIES = 256
MAX_LIST_BYTES = 256 * 1024
MAX_VALID_DAYS = 180
ENTRY_KEYS = {"model", "ollama_digest", "engine_version", "nexus_ref", "policy", "passed", "expires", "evidence"}
# NR-8: optional native pin, both or neither: the converted container the runtime serves (its name and its own 64-hex
# digest from the runtime's /api/tags). The Go node's native lane serves exactly the pinned container (ADR-038 X1).
NATIVE_KEYS = {"runtime_model", "runtime_digest"}
RUNTIME_MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}")
TOP_KEYS = {"format", "comment", "entries"}

MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")  # same as the gateway's modelNameRe
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$")  # same as the node's engine_version allow-list
REF_RE = re.compile(r"^[0-9a-f]{40}$")
POLICY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
EVIDENCE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_\d{6}Z_[a-z0-9][a-z0-9-]{0,63}_[0-9a-f]{7,40}$")
COMMENT_MAX = 2000

# --- The live check ---------------------------------------------------------------------------------------------

MAX_ANSWER_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_TOKENS = 32  # ADR-038 3.1: same next tokens for 32 tokens, greedy
# Fixed greedy settings for both engines. Same seed and top_k 1 so sampling plays no part.
GREEDY = {"temperature": 0, "top_k": 1, "top_p": 1, "seed": 42}

# Prompts with a known answer (the same short set the nexus-engine live validation uses, so rounds stay comparable).
PROMPTS: list[dict[str, str]] = [
    {"name": "exact_marker", "prompt": "Return exactly this text and nothing else: NEXUS_LIVE_OK_7319",
     "expected": "NEXUS_LIVE_OK_7319"},
    {"name": "simple_arithmetic", "prompt": "What is 19 + 23? Reply with the result only.", "expected": "42"},
    {"name": "python_code_reasoning", "prompt": "What does this Python expression evaluate to? Reply with the "
     "integer only: sum(x * x for x in [1, 2, 3])", "expected": "14"},
    {"name": "context_retrieval", "prompt": "The red box contains a key. The blue box contains a coin. What is in "
     "the blue box? Reply with one lowercase word only.", "expected": "coin"},
    {"name": "logical_reasoning", "prompt": "All daxes are fens. All fens are lums. Is every dax a lum? Reply yes "
     "or no only, in lowercase.", "expected": "yes"},
    {"name": "code_string_result", "prompt": "What does this Python expression evaluate to? Reply with the "
     "resulting lowercase string only: 'abc'[::-1]", "expected": "cba"},
]
TOOL_PROMPT = "What is the weather in Paris right now? Use the get_weather tool."
TOOL_SPEC = [{"type": "function", "function": {
    "name": "get_weather", "description": "Get the current weather for a city.",
    "parameters": {"type": "object", "properties": {"city": {"type": "string", "description": "City name"}},
                   "required": ["city"]}}}]


class GateError(Exception):
    """A usage or input problem; the message never contains a secret."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect. SECURITY: the bearer token must reach only --runtime-url (CWE-522, CWE-601)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib API
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


def check_url(url: str, allow_remote: bool) -> str:
    """Return ``url`` without a trailing slash if it passes the address policy, else raise GateError.

    Args:
        url: an http(s) base URL with no path, query, fragment or credentials.
        allow_remote: allow a non-loopback host (then https is required).

    Security: blocks SSRF towards metadata services or other hosts (CWE-918); every resolved address must be
    loopback unless --allow-remote, so a name that resolves to a remote host is refused too.
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise GateError(f"{url!r} must be an http(s) URL")
    if parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("", "/"):
        raise GateError(f"{url!r} must be a bare base URL (no credentials, path, query or fragment)")
    if not allow_remote:
        try:
            infos = socket.getaddrinfo(parts.hostname, parts.port or 80, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise GateError(f"cannot resolve {parts.hostname!r}") from exc
        for info in infos:
            if not ipaddress.ip_address(info[4][0]).is_loopback:
                raise GateError(f"{parts.hostname!r} is not a loopback address; use --allow-remote with https")
    elif parts.scheme != "https":
        raise GateError("a remote URL must use https")
    return url.rstrip("/")


def read_token(path: str | None) -> str | None:
    """Read the runtime bearer token from ``path`` (32-4096 visible ASCII), or None without a path.

    Security: the token is never in argv or the environment (CWE-214); the same shape rule as the Go node's
    nexus_token_file rules out header injection (CWE-113).
    """
    if not path:
        return None
    try:
        tok = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise GateError("cannot read the runtime token file") from exc
    if not 32 <= len(tok) <= 4096 or not re.fullmatch(r"[\x21-\x7e]+", tok):
        raise GateError("the runtime token file must hold 32-4096 visible ASCII characters")
    return tok


def http_json(base: str, path: str, body: dict[str, Any] | None, token: str | None, timeout: float) -> Any:
    """GET (body None) or POST JSON to ``base + path`` and return the parsed answer.

    Raises GateError with the HTTP status or a short reason; never echoes the token or the full answer.
    """
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method="GET" if body is None else "POST")
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)  # SECURITY: only to this base URL
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_ANSWER_BYTES + 1)  # SECURITY: bounded read (CWE-400)
    except urllib.error.HTTPError as exc:
        raise GateError(f"{path}: http {exc.code}") from None
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise GateError(f"{path}: {type(exc).__name__}") from None
    if len(raw) > MAX_ANSWER_BYTES:
        raise GateError(f"{path}: answer larger than {MAX_ANSWER_BYTES} bytes")
    try:
        return json.loads(raw)
    except ValueError:
        raise GateError(f"{path}: answer is not JSON") from None


def ollama_digest(base: str, model: str, timeout: float) -> str:
    """Return the 64-hex digest Ollama lists for ``model`` in /api/tags (the pass list pins this exact build)."""
    tags = http_json(base, "/api/tags", None, None, timeout)
    for m in (tags.get("models") if isinstance(tags, dict) else None) or []:
        if isinstance(m, dict) and model in (m.get("name"), m.get("model")):
            dig = str(m.get("digest", "")).removeprefix("sha256:")
            if DIGEST_RE.fullmatch(dig):
                return dig
    raise GateError(f"Ollama does not list {model!r} with a sha256 digest (the gate never pulls a model)")


def runtime_digest(base: str, model: str, token: str | None, timeout: float) -> str | None:
    """Return the 64-hex container digest the runtime lists for ``model`` in /api/tags, or None (NR-8 native pin).
    A missing or odd digest is not an error: the pass then covers no native container."""
    tags = http_json(base, "/api/tags", None, token, timeout)
    for m in (tags.get("models") if isinstance(tags, dict) else None) or []:
        if isinstance(m, dict) and model in (m.get("name"), m.get("model")):
            dig = str(m.get("digest", "")).lower().removeprefix("sha256:")
            return dig if DIGEST_RE.fullmatch(dig) else None
    return None


def runtime_version(base: str, token: str | None, timeout: float) -> str:
    """Return the runtime's /api/version, checked against the engine_version allow-list."""
    ans = http_json(base, "/api/version", None, token, timeout)
    ver = ans.get("version") if isinstance(ans, dict) else None
    if not isinstance(ver, str) or not VERSION_RE.fullmatch(ver):
        raise GateError("the runtime's /api/version is missing or not a plain version string")
    return ver


def chat(base: str, model: str, prompt: str, max_tokens: int, token: str | None, timeout: float,
         tools: list[dict[str, Any]] | None = None, think: str = "auto") -> dict[str, Any]:
    """One non-streamed /api/chat call with the fixed greedy options; returns {content, tool_calls}.

    ``think`` controls Ollama's reasoning phase for a thinking model (ADR-038 3.1). "auto" leaves it to the
    model default and omits the key (unchanged behaviour). "off"/"on" send the ``think`` boolean so a reasoning
    model is graded on its answer phase, not on its <think> tokens — which within the 32-token greedy window are
    all the runtime emits, so a thinking model otherwise scores 0. The caller sends the SAME value to both the
    Ollama baseline and the runtime candidate, so the comparison stays apples-to-apples (ADR-038 3.1).
    """
    body: dict[str, Any] = {"model": model, "stream": False, "messages": [{"role": "user", "content": prompt}],
                            "options": dict(GREEDY, num_predict=max_tokens)}
    if think != "auto":
        # SECURITY: operator-chosen flag only, sent identically to both engines so parity is preserved; a model
        # that rejects `think` makes /api/chat fail, which the gate records as a failed check (fail closed, CWE-636).
        body["think"] = think == "on"
    if tools:
        body["tools"] = tools
    ans = http_json(base, "/api/chat", body, token, timeout)
    msg = ans.get("message") if isinstance(ans, dict) else None
    if not isinstance(msg, dict):
        raise GateError("/api/chat: answer has no message")
    content = msg.get("content") if isinstance(msg.get("content"), str) else ""
    calls = []
    for c in msg.get("tool_calls") or []:
        fn = c.get("function") if isinstance(c, dict) else None
        if isinstance(fn, dict) and isinstance(fn.get("name"), str):
            args = fn.get("arguments")
            if isinstance(args, str):  # some engines send arguments as a JSON string
                try:
                    args = json.loads(args)
                except ValueError:
                    pass
            calls.append({"name": fn["name"], "arguments": args})
    return {"content": content, "tool_calls": calls}


def normalize(text: str) -> str:
    """Strip surrounding whitespace only. Greedy outputs must otherwise match byte for byte."""
    return text.strip()


# SECURITY: linear find only, no regex — no backtracking, so untrusted model output cannot cause ReDoS (CWE-1333).
_THINK_OPEN = "<think>"
_THINK_CLOSE = "</think>"


def strip_leading_think(text: str) -> str:
    """Remove one leading ``<think>…</think>`` block (and the whitespace around it) from a model answer.

    A reasoning model asked for ``--think off`` should answer plainly, but some runtimes ignore the flag and
    still emit an (often empty) ``<think>\\n\\n</think>`` prefix before the same answer (ADR-038 3.1). Dropping
    that prefix lets the gate compare the actual answers. Applied identically to both engines, so an engine that
    emits no block (Ollama, which honoured the flag) is unchanged. Only a block at the very start is removed, so
    a model that merely mentions the tag mid-answer is untouched. One block, one linear scan.
    """
    s = text.lstrip()
    if s.startswith(_THINK_OPEN):
        end = s.find(_THINK_CLOSE)
        if end != -1:
            return s[end + len(_THINK_CLOSE):].lstrip()
    return text


def correct(text: str, expected: str) -> bool:
    """True when the answer, without surrounding whitespace, quotes and a final full stop, is ``expected``."""
    return normalize(text).strip("`'\"").rstrip(".").strip() == expected


def run_gate(args: argparse.Namespace) -> dict[str, Any]:
    """Run every check and return the result record (also the input of ``add``). Never raises for a model error:
    an engine failure is recorded as a failed check (fail closed)."""
    ollama = check_url(args.ollama_url, args.allow_remote)
    runtime = check_url(args.runtime_url, args.allow_remote)
    token = read_token(args.runtime_token_file)
    if not MODEL_RE.fullmatch(args.model) or not MODEL_RE.fullmatch(args.runtime_model):
        raise GateError("model names must match the gateway's model name rule")
    if not 1 <= args.max_tokens <= 256:
        raise GateError("--max-tokens must be 1-256")
    # ADR-038 3.1: thinking phase, sent identically to both engines (see chat()). Validate here too so a
    # hand-built Namespace (tests) can only ever carry one of the three allowed values (fail closed, CWE-20).
    think = getattr(args, "think", "auto")
    if think not in ("auto", "off", "on"):
        raise GateError("--think must be auto, off or on")
    result: dict[str, Any] = {
        "kind": "nexus-parity-result", "format": 1, "model": args.model, "runtime_model": args.runtime_model,
        "max_tokens": args.max_tokens, "options": GREEDY, "think": think,
        "started": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "checks": [],
    }
    checks: list[dict[str, Any]] = result["checks"]
    try:
        result["ollama_digest"] = ollama_digest(ollama, args.model, args.timeout)
        result["engine_version"] = runtime_version(runtime, token, args.timeout)
        rd = runtime_digest(runtime, args.runtime_model, token, args.timeout)
        if rd and RUNTIME_MODEL_RE.fullmatch(args.runtime_model):
            result["runtime_digest"] = rd  # NR-8: pins the exact container that passed
    except GateError as exc:
        checks.append({"name": "setup", "status": "fail", "reason": str(exc)})
        result["verdict"] = "fail"
        return result
    for p in PROMPTS:
        row: dict[str, Any] = {"name": p["name"], "expected": p["expected"]}
        try:
            base = chat(ollama, args.model, p["prompt"], args.max_tokens, None, args.timeout, think=think)["content"]
            cand = chat(runtime, args.runtime_model, p["prompt"], args.max_tokens, token, args.timeout,
                        think=think)["content"]
        except GateError as exc:
            row.update(status="fail", reason=str(exc))
            checks.append(row)
            continue
        # With --think off, compare the answers after dropping a leading <think>…</think> block that a runtime
        # may emit even though it was told not to reason (ADR-038 3.1). The raw answers are still recorded below.
        b_cmp, c_cmp = (strip_leading_think(base), strip_leading_think(cand)) if think == "off" else (base, cand)
        same = normalize(b_cmp) == normalize(c_cmp)
        ok_base, ok_cand = correct(b_cmp, p["expected"]), correct(c_cmp, p["expected"])
        row.update(ollama=base[:2000], runtime=cand[:2000], same_output=same, ollama_correct=ok_base,
                   runtime_correct=ok_cand)
        if think == "off" and c_cmp != cand:
            row["runtime_think_block_stripped"] = True  # transparency: the runtime ignored think off
        # Tokens: identical greedy output. Answers: the runtime is right wherever Ollama is right.
        row["status"] = "pass" if same and (ok_cand or not ok_base) else "fail"
        checks.append(row)
    tool_row: dict[str, Any] = {"name": "tool_call"}
    try:
        base_calls = chat(ollama, args.model, TOOL_PROMPT, max(args.max_tokens, 64), None, args.timeout,
                          TOOL_SPEC, think=think)["tool_calls"]
        cand_calls = chat(runtime, args.runtime_model, TOOL_PROMPT, max(args.max_tokens, 64), token, args.timeout,
                          TOOL_SPEC, think=think)["tool_calls"]
        tool_row.update(ollama=base_calls, runtime=cand_calls)
        if not base_calls:
            # SECURITY: no baseline means nothing was proven; never a pass (CWE-636).
            tool_row.update(status="fail", reason="Ollama made no tool call, so tool-call parity is unproven")
        else:
            tool_row["status"] = "pass" if base_calls == cand_calls else "fail"
    except GateError as exc:
        tool_row.update(status="fail", reason=str(exc))
    checks.append(tool_row)
    result["passed_checks"] = sum(1 for c in checks if c["status"] == "pass")
    result["total_checks"] = len(checks)
    result["verdict"] = "pass" if all(c["status"] == "pass" for c in checks) else "fail"
    return result


# --- Pass-list validation and editing -----------------------------------------------------------------------------

def _date(value: Any, field: str) -> _dt.date:
    if not isinstance(value, str) or not DATE_RE.fullmatch(value):
        raise GateError(f"{field} must be YYYY-MM-DD")
    try:
        return _dt.date.fromisoformat(value)
    except ValueError:
        raise GateError(f"{field} is not a real date") from None


def validate_entry(e: Any, i: int) -> None:
    """Check one entry strictly; raise GateError naming the entry index and field (never echoing long values)."""
    where = f"entries[{i}]"
    if not isinstance(e, dict):
        raise GateError(f"{where} must be an object")
    keys = ENTRY_KEYS | NATIVE_KEYS if "runtime_model" in e or "runtime_digest" in e else ENTRY_KEYS
    extra, missing = set(e) - keys, keys - set(e)
    if extra:
        raise GateError(f"{where} has unknown keys: {', '.join(sorted(extra))[:200]}")
    if missing:
        raise GateError(f"{where} is missing: {', '.join(sorted(missing))}")
    for key, rx in (("model", MODEL_RE), ("ollama_digest", DIGEST_RE), ("engine_version", VERSION_RE),
                    ("nexus_ref", REF_RE), ("policy", POLICY_RE), ("evidence", EVIDENCE_RE)):
        if not isinstance(e[key], str) or not rx.fullmatch(e[key]):
            raise GateError(f"{where}.{key} has a bad shape")
    if keys is not ENTRY_KEYS and (not isinstance(e["runtime_model"], str) or not RUNTIME_MODEL_RE.fullmatch(e["runtime_model"])
                                   or not isinstance(e["runtime_digest"], str) or not DIGEST_RE.fullmatch(e["runtime_digest"])):
        raise GateError(f"{where}.runtime_model or runtime_digest has a bad shape")
    passed, expires = _date(e["passed"], f"{where}.passed"), _date(e["expires"], f"{where}.expires")
    if expires <= passed or (expires - passed).days > MAX_VALID_DAYS:
        raise GateError(f"{where}.expires must be after passed and at most {MAX_VALID_DAYS} days later")


def load_list(path: Path) -> dict[str, Any]:
    """Read and validate a pass-list file; return it. Raises GateError on any problem (fail closed)."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise GateError(f"cannot read {path.name}") from exc
    if len(raw) > MAX_LIST_BYTES:
        raise GateError(f"the pass list is larger than {MAX_LIST_BYTES} bytes")
    try:
        doc = json.loads(raw)
    except ValueError:
        raise GateError("the pass list is not JSON") from None
    validate_doc(doc)
    return doc


def validate_doc(doc: Any) -> None:
    """Validate a parsed pass list (shape, every entry, no duplicate model+digest+engine_version)."""
    if not isinstance(doc, dict) or set(doc) - TOP_KEYS:
        raise GateError("the pass list must be an object with only format, comment and entries")
    if doc.get("format") != LIST_FORMAT:
        raise GateError(f"format must be {LIST_FORMAT}")
    if "comment" in doc and (not isinstance(doc["comment"], str) or len(doc["comment"]) > COMMENT_MAX):
        raise GateError(f"comment must be a string of at most {COMMENT_MAX} characters")
    entries = doc.get("entries")
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise GateError(f"entries must be a list of at most {MAX_ENTRIES}")
    seen = set()
    for i, e in enumerate(entries):
        validate_entry(e, i)
        key = (e["model"], e["ollama_digest"], e["engine_version"], e.get("runtime_digest", ""))
        if key in seen:
            raise GateError(f"entries[{i}] repeats model, digest, engine_version and runtime_digest of an earlier entry")
        seen.add(key)


def write_atomic(path: Path, doc: dict[str, Any]) -> None:
    """Write ``doc`` as JSON next to ``path`` and rename it into place (no half-written list, CWE-367)."""
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".parity-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(doc, f, indent=2)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def add_entry(args: argparse.Namespace) -> dict[str, Any]:
    """Append the entry for a passed result; refuse a failed, incomplete or tampered-looking result."""
    try:
        res = json.loads(Path(args.result).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GateError("cannot read the result file as JSON") from exc
    if not isinstance(res, dict) or res.get("kind") != "nexus-parity-result" or res.get("format") != 1:
        raise GateError("not a nexus_parity_gate.py result")
    checks = res.get("checks")
    # SECURITY: a pass needs the verdict and every listed check to pass, and the full set of checks present.
    if (res.get("verdict") != "pass" or not isinstance(checks, list) or len(checks) != len(PROMPTS) + 1
            or any(not isinstance(c, dict) or c.get("status") != "pass" for c in checks)):
        raise GateError("the result did not pass every check; nothing added")
    today = _dt.date.today() if args.today is None else _date(args.today, "--today")
    if not 1 <= args.days <= MAX_VALID_DAYS:
        raise GateError(f"--days must be 1-{MAX_VALID_DAYS}")
    entry = {"model": res.get("model"), "ollama_digest": res.get("ollama_digest"),
             "engine_version": res.get("engine_version"), "nexus_ref": args.nexus_ref, "policy": args.policy,
             "passed": today.isoformat(), "expires": (today + _dt.timedelta(days=args.days)).isoformat(),
             "evidence": args.evidence}
    rd, rm = res.get("runtime_digest"), res.get("runtime_model")
    if isinstance(rd, str) and isinstance(rm, str) and DIGEST_RE.fullmatch(rd) and RUNTIME_MODEL_RE.fullmatch(rm):
        entry["runtime_model"], entry["runtime_digest"] = rm, rd  # NR-8 native pin (validated again below)
    path = Path(args.list)
    doc = load_list(path) if path.exists() else {"format": LIST_FORMAT, "entries": []}
    doc["entries"].append(entry)
    validate_doc(doc)  # SECURITY: the whole new list must validate before anything is written (fail closed)
    write_atomic(path, doc)
    return entry


def main(argv: list[str] | None = None) -> int:
    """CLI entry. Exit codes: 0 pass/ok, 1 check failed or bad list, 2 usage or input error."""
    ap = argparse.ArgumentParser(description="NEXUS Engine per-model parity gate and pass list (ADR-038 E3).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="compare Ollama and a Nexus native runtime on one model")
    r.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    r.add_argument("--runtime-url", default="http://127.0.0.1:11436")
    r.add_argument("--model", required=True, help="Ollama tag (never pulled)")
    r.add_argument("--runtime-model", help="the same model's name on the runtime (default: --model)")
    r.add_argument("--runtime-token-file", help="bearer token file for the runtime (optional)")
    r.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    r.add_argument("--think", choices=("auto", "off", "on"), default="auto",
                   help="reasoning phase for both engines (ADR-038 3.1): auto=model default (unchanged); "
                        "off=disable <think> so a thinking model is graded on its answer (use for Qwen3.x etc.); "
                        "on=force it. Sent identically to Ollama and the runtime so the comparison stays fair.")
    r.add_argument("--timeout", type=float, default=300.0, help="seconds per request (CPU models are slow)")
    r.add_argument("--allow-remote", action="store_true", help="allow non-loopback https URLs")
    r.add_argument("--out", required=True, help="result JSON file to write")
    c = sub.add_parser("check", help="validate a pass-list file")
    c.add_argument("list")
    a = sub.add_parser("add", help="append a passed result to a pass list")
    a.add_argument("--list", required=True)
    a.add_argument("--result", required=True)
    a.add_argument("--evidence", required=True, help="HistoryTest run folder name that holds the result")
    a.add_argument("--nexus-ref", required=True, help="full 40-hex nexus-engine commit the runtime was built from")
    a.add_argument("--policy", default="q8_0", help="conversion policy used for the .nexus file")
    a.add_argument("--days", type=int, default=90, help=f"validity in days (1-{MAX_VALID_DAYS}, default 90)")
    a.add_argument("--today", help=argparse.SUPPRESS)  # tests only
    args = ap.parse_args(argv)
    try:
        if args.cmd == "run":
            args.runtime_model = args.runtime_model or args.model
            res = run_gate(args)
            write_atomic(Path(args.out), res)
            print(f"parity gate: {res['verdict']} ({res.get('passed_checks', 0)}/{res.get('total_checks', 0)} checks)"
                  f" model={args.model}")
            return 0 if res["verdict"] == "pass" else 1
        if args.cmd == "check":
            doc = load_list(Path(args.list))
            print(f"pass list ok: {len(doc['entries'])} entries")
            return 0
        entry = add_entry(args)
        print(f"added {entry['model']} (engine {entry['engine_version']}, expires {entry['expires']})")
        return 0
    except GateError as exc:
        print(f"nexus_parity_gate: {exc}", file=sys.stderr)
        return 1 if args.cmd == "check" else 2


if __name__ == "__main__":
    sys.exit(main())
