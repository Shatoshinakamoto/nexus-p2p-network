#!/usr/bin/env python3
"""API docs coverage check: every HTTP route found in the source must appear in the developer API docs.

Purpose: the developer API reference (docs/api/) lists every route each service serves. Routes are added often by
several project threads at once, so a page written by hand drifts. This script reads the source of each service,
collects the routes it can see (path literals, path regular expressions, sub-route literals inside dispatchers and,
for the Next.js web app, the file layout under src/app/api), and fails when a route is missing from that service's
API page. It is a development check (scripts/test-all.sh runs its unit tests); product code never calls it.
Full reference: docs/commands/check-api-docs.md.

Usage:
    python3 scripts/check_api_docs.py [--root DIR] [--service NAME]... [--list] [--json]

    --root DIR       repository root (default: the parent of this script's folder)
    --service NAME   check only this service (repeatable); names are printed by --list
    --list           print every route found, per service, and whether the docs cover it; exit 0 unless missing
    --json           machine-readable output (one JSON object) instead of text

How a route counts as documented:
    * Paths are normalised: query strings and "[...]" option hints are dropped, a trailing "/" is dropped, and any
      path segment that holds a placeholder ("{id}", a regex group, "prj-{...}") becomes "{}".
    * A literal path from the source (for example "/v1/projects/", used as a dispatch prefix) is covered when a doc path
      equals it or starts with it followed by "/".
    * A path built from a regular expression is covered when a doc path matches it, where "{}" matches one or more
      segments.
    * For the Next.js web app the method counts too: a route file exporting GET and POST needs a doc line that names
      the path and GET, and one that names the path and POST.
    Doc paths are read only from inline code spans (text between backticks) in the service's pages.

Limits (stated so nobody reads more into a pass): the scan is lexical. A route assembled at run time from variables,
or a dispatcher whose sub-route form is not listed in SERVICES below, is not seen. A pass means "every route the
scanner recognised is named in the docs", not "the docs are correct". Review still matters.

Inputs and trust boundaries: repository files only, read as text with a size cap (CWE-400) and never executed or
imported. Paths given with --root are resolved and every scanned file must stay inside the root (CWE-22). Regular
expressions found in the source are parsed by a small hand-written expander, never compiled (no ReDoS from repository
content, CWE-1333), and the number of expanded forms per pattern is capped.

Exit codes: 0 every recognised route is documented; 1 at least one route is missing (listed); 2 bad usage or an
unreadable file. Dependencies: Python standard library only (CLAUDE.md section 2).
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 4 << 20  # SECURITY: cap per scanned file (CWE-400)
MAX_FORMS = 64  # SECURITY: cap on the forms one regular expression may expand into (CWE-400)
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

# First path segments that mark an absolute route. Anything else in a quoted string is ignored, which keeps file paths
# such as "/tmp/x" or "/run/p2p-sandbox/sandbox.sock" out of the inventory.
ROOT_SEGMENTS = ("v1", "api", "admin", "health", "healthz", "metrics", "status", "n", "static")
_ROOT = "|".join(ROOT_SEGMENTS)
# A quoted absolute route literal: "..." or '...' or `...` holding /<root>[/...]
LITERAL_RE = re.compile(r"""["'`](/(?:%s)(?:/[A-Za-z0-9_.:{}\-]*)*)["'`]""" % _ROOT)


class CheckError(Exception):
    """A file could not be read or the arguments are wrong; exit 2."""


@dataclass
class SubRule:
    """A dispatcher-specific sub-route form.

    file_glob: repository-relative glob of the file the rule applies to.
    pattern:   regular expression (trusted, written in this script) with one group: the sub-route text.
    prefix:    route prefix the captured text is appended to ("{}" stands for an id segment).
    slash:     True when the captured text has no leading "/" and one must be added.
    """

    file_glob: str
    pattern: str
    prefix: str
    slash: bool = False


@dataclass
class Service:
    """One service whose routes are checked against its API pages."""

    name: str
    title: str
    docs: list[str]
    sources: list[str]
    exclude: list[str] = field(default_factory=list)
    sub_rules: list[SubRule] = field(default_factory=list)
    # Route literals that the source sends as a client (it calls another service), not routes it serves.
    client_only: list[str] = field(default_factory=list)
    # Forms a regular expression's cross product produces that the dispatcher never accepts (it checks the parts
    # together, for example "experimental" never takes an action). Listed so the docs need not invent them.
    not_served: list[str] = field(default_factory=list)
    nextjs_api_dir: str = ""  # set for a Next.js app: routes come from <dir>/**/route.ts


# The services and where their routes live. Each docs list is the page (or pages) that must name the routes.
SERVICES: list[Service] = [
    Service(
        name="gateway-go",
        title="Go gateway (API port and node port)",
        docs=["docs/api/gateway.md", "docs/api/node-port.md"],
        sources=["P2P-AI-Gateways/Go/internal/gateway/*.go", "P2P-AI-Gateways/Go/cmd/*/*.go"],
        exclude=["*_test.go"],
        sub_rules=[
            # projects_api.go: switch on sub, the rest of the path after /v1/projects/{id}
            SubRule("P2P-AI-Gateways/Go/internal/gateway/projects_api.go", r'sub == "(/[a-z/]+)"', "/v1/projects/{}"),
            SubRule("P2P-AI-Gateways/Go/internal/gateway/projects_api.go", r'HasPrefix\(sub, "(/[a-z/]+)"', "/v1/projects/{}"),
            SubRule("P2P-AI-Gateways/Go/internal/gateway/projects_api.go", r"MustCompile\(`\^(/[a-z]+)/", "/v1/projects/{}"),
            # agent_runs_api.go: sub after /v1/agents/runs/{id}
            SubRule("P2P-AI-Gateways/Go/internal/gateway/agent_runs_api.go", r'sub == "(/[a-z/]+)"', "/v1/agents/runs/{}"),
            # context_pool.go: sub after /v1/projects/{id}/context
            SubRule("P2P-AI-Gateways/Go/internal/gateway/context_pool.go", r'sub == "(/[a-z/]+)"', "/v1/projects/{}/context"),
            # missions_api.go: sub after /v1/missions/{id}, and the pause/resume/stop switch
            SubRule("P2P-AI-Gateways/Go/internal/gateway/missions_api.go", r'sub == "(/[a-z/]+)"', "/v1/missions/{}"),
            SubRule("P2P-AI-Gateways/Go/internal/gateway/missions_api.go", r'case "(/[a-z]+)":', "/v1/missions/{}"),
        ],
        # The gateway calls these on other services: Ollama (pull/delete in direct mode), discovery directories, an
        # OTLP collector when tracing is on (tracing.go builds <endpoint>/v1/traces) and the account service when a
        # hub carries accounts (federation_hub_accounts.go PUTs /v1/hub/audiences). It serves none of them.
        client_only=["/api/delete", "/v1/adverts", "/v1/traces", "/v1/hub/audiences"],
        not_served=["/v1/projects/{}/experimental/{}/accept", "/v1/projects/{}/experimental/{}/dismiss",
                    "/v1/projects/{}/experimental/{}/snooze"],
    ),
    # The Python, TypeScript and Rust gateways and NodeBridge were removed (ADR-031). The TypeScript gateway's routes
    # live on in decentralized/gateway-core, which is checked with the decentralized gateway below.
    Service(
        name="web",
        title="P2P-AI-Web (Next.js app)",
        docs=["docs/api/web.md"],
        sources=[],
        nextjs_api_dir="P2P-AI-Web/TypeScript/src/app/api",
    ),
    Service(
        name="decentralized",
        title="Decentralized gateway and discovery directory",
        docs=["docs/api/decentralized.md", "docs/api/node-port.md", "docs/api/gateway.md"],
        sources=["decentralized/gateway/src/*.ts", "decentralized/gateway-core/src/*.ts",
                 "decentralized/directory/src/*.ts"],
        exclude=["*.test.ts"],
        sub_rules=[
            # project_routes.ts splits the path: parts[1] is the sub-route, parts[2] the context action
            SubRule("decentralized/gateway/src/project_routes.ts", r'sub === "([a-z]+)"', "/v1/projects/{}", slash=True),
            SubRule("decentralized/gateway/src/project_routes.ts", r'parts\[2\] === "([a-z]+)"', "/v1/projects/{}/context",
                    slash=True),
        ],
        # gateway-core calls Ollama's /api/delete (direct mode); it does not serve it.
        client_only=["/api/delete"],
        not_served=["/v1/projects/{}/experimental/{}/accept", "/v1/projects/{}/experimental/{}/dismiss",
                    "/v1/projects/{}/experimental/{}/snooze"],
    ),
    Service(
        name="node-local",
        title="Node-side services (status port, Node Manager, sandbox and web runners, egress proxy)",
        docs=["docs/api/node-local.md", "docs/api/node-port.md"],
        sources=[
            "P2P-AI-Nodes/Go/internal/node/*.go",
            "P2P-AI-Nodes/Go/internal/sandbox/*.go",
            "P2P-AI-Nodes/Go/internal/webrunner/*.go",
            "P2P-AI-Nodes/Go/internal/egress/*.go",
            "P2P-AI-Nodes/Go/cmd/*/*.go",
            "P2P-AI-Nodes/Python/p2pnode/*.py",
            "P2P-AI-Nodes/Python/p2pmanager/*.py",
            "P2P-AI-Nodes/TypeScript/src/*.ts",
            "P2P-AI-Nodes/Rust/src/*.rs",
            "P2P-AI-Nodes/CPP/src/*.cpp",
        ],
        exclude=["*_test.go", "test_*", "*.test.ts"],
        # Nodes in discovery mode read adverts from directories, and the Python node's punch dialer asks a rendezvous
        # service for an answer (reach_quic.py POSTs /v1/reach/connect). With master_root_keys the Go node also reads
        # the master-signed /v1/adverts/verified (master_list.go, 2026-12-07). Client calls; nodes serve none of them.
        # p2pwitness sends heads of the training ledger to the receipt log of a master and reads its signed tree head
        # (cmd/p2pwitness/main.go, 2027-01-02); the master serves both paths, a node does not.
        client_only=[
            "/v1/adverts",
            "/v1/adverts/verified",
            "/v1/reach/connect",
            "/v1/receipts",
            "/v1/receipts/sth",
        ],
    ),
    Service(
        name="deploy-services",
        title="Deploy helpers (Ollama guard, ingress proxy, mock Ollama)",
        docs=["docs/api/node-local.md"],
        sources=["deploy/ollama_guard.py", "deploy/mock_ollama.py", "deploy/ingress/main.go"],
        exclude=["*_test.go"],
    ),
]


# ---------------------------------------------------------------- path normalisation and regex expansion


def normalise(path: str) -> str:
    """Return the canonical form of a route path (see the module docstring).

    Security: pure string work on bounded input; no filesystem or network access.
    """
    p = path.split("?", 1)[0].split("[", 1)[0].split("#", 1)[0]
    p = p.strip().rstrip(".,;:")
    segs = p.split("/")
    out = []
    for s in segs:
        if "{" in s or "}" in s:
            out.append("{}")
        else:
            out.append(s)
    p = "/".join(out)
    while len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    return p


def _split_top(s: str, sep: str = "|") -> list[str]:
    """Split s on sep at nesting depth 0 (outside groups and character classes)."""
    parts, depth, cls, esc, cur = [], 0, False, False, []
    for ch in s:
        if esc:
            cur.append(ch)
            esc = False
            continue
        if ch == "\\":
            cur.append(ch)
            esc = True
            continue
        if cls:
            cur.append(ch)
            if ch == "]":
                cls = False
            continue
        if ch == "[":
            cls = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur))
    return parts


def _skip_quant(s: str, i: int) -> tuple[int, bool]:
    """Skip a quantifier at s[i]; return (new index, optional) where optional means it allows zero repeats."""
    if i >= len(s):
        return i, False
    ch = s[i]
    if ch in "?*":
        return i + 1, True
    if ch == "+":
        return i + 1, False
    if ch == "{":
        j = s.find("}", i)
        if j != -1:
            body = s[i + 1 : j]
            return j + 1, body.startswith("0")
    return i, False


def expand_regex(rx: str) -> list[str]:
    """Expand a route regular expression into path templates, "{}" standing for a variable part.

    Supports what route patterns in this repository use: literals, escapes, character classes, ".", groups (capturing
    or "?:"), alternation and the quantifiers ? * + {n,m}. Anything else becomes "{}". The result is capped at MAX_FORMS.

    Security: the pattern comes from repository text and is never compiled or run; this walk is linear in its length
    apart from the capped cross product (CWE-1333, CWE-400).
    """
    rx = rx.strip()
    if rx.startswith("^"):
        rx = rx[1:]
    if rx.endswith("$"):
        rx = rx[:-1]

    def seq(s: str) -> list[str]:
        forms = [""]
        i = 0
        while i < len(s):
            ch = s[i]
            if ch == "\\" and i + 1 < len(s):
                nxt = s[i + 1]
                atom = ["{}"] if nxt in "dwsDWS" else [nxt]
                i += 2
            elif ch == "[":
                j = i + 1
                if j < len(s) and s[j] == "]":
                    j += 1
                while j < len(s) and s[j] != "]":
                    j += 2 if s[j] == "\\" else 1
                i = j + 1
                atom = ["{}"]
            elif ch == ".":
                i += 1
                atom = ["{}"]
            elif ch == "(":
                depth, j, cls, esc = 1, i + 1, False, False
                while j < len(s) and depth:
                    c = s[j]
                    if esc:
                        esc = False
                    elif c == "\\":
                        esc = True
                    elif cls:
                        cls = c != "]"
                    elif c == "[":
                        cls = True
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                    j += 1
                inner = s[i + 1 : j - 1]
                if inner.startswith("?:"):
                    inner = inner[2:]
                elif inner.startswith("?P<"):
                    inner = inner[inner.find(">") + 1 :]
                atom = []
                for alt in _split_top(inner):
                    atom.extend(seq(alt))
                i = j
            else:
                atom = [ch]
                i += 1
            i, optional = _skip_quant(s, i)
            if optional:
                atom = atom + [""]
            forms = [f + a for f in forms for a in atom][:MAX_FORMS]
        return forms

    out = []
    for alt in _split_top(rx):
        out.extend(seq(alt))
    return sorted({normalise(f) for f in out if f.startswith("/")})[:MAX_FORMS]


def template_matches(template: str, path: str, multi: bool = True) -> bool:
    """True when path fits template.

    "{}" in the template matches one or more path segments when multi is True (a source pattern such as "(/.*)?"),
    or exactly one segment when multi is False (a doc placeholder such as "{id}").
    """
    parts = [re.escape(x) for x in template.split("{}")]
    pattern = (r"[^/]+(?:/[^/]+)*" if multi else r"[^/]+").join(parts)
    return re.fullmatch(pattern, path) is not None


# ---------------------------------------------------------------- source scanning


@dataclass
class Route:
    """One route found in the source: a normalised path, how it was found, and where."""

    path: str
    kind: str  # literal | regex | sub | nextjs
    where: str
    method: str = ""


def read_text(root: Path, rel: Path) -> str:
    """Read a repository file as UTF-8 text with a size cap. Raises CheckError.

    Security: the resolved path must stay inside the root (CWE-22); the size cap bounds memory (CWE-400).
    """
    root = root.resolve()
    full = (root / rel).resolve()
    # SECURITY: a symlink or ".." that leads outside the repository is refused, never followed (CWE-22, CWE-59).
    if root != full and root not in full.parents:
        raise CheckError(f"{rel}: outside the repository")
    try:
        if full.stat().st_size > MAX_FILE_BYTES:
            raise CheckError(f"{rel}: larger than {MAX_FILE_BYTES} bytes")
        return full.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise CheckError(f"{rel}: {e.__class__.__name__}") from None


def source_files(root: Path, svc: Service) -> list[Path]:
    """The service's source files, repository-relative, sorted, with exclusions applied."""
    found: set[Path] = set()
    for pattern in svc.sources:
        for p in root.glob(pattern):
            if p.is_file() and not any(fnmatch.fnmatch(p.name, ex) for ex in svc.exclude):
                found.add(p.relative_to(root))
    return sorted(found)


def strip_rust_tests(text: str) -> str:
    """Drop a Rust file's inline test module (from "#[cfg(test)]" on), whose request paths are test inputs."""
    i = text.find("#[cfg(test)]")
    return text if i == -1 else text[:i]


# Absolute route regular expressions in Go (backtick or double-quoted MustCompile), Python (re.compile) and JS/TS
# regex literals. Only patterns that begin with "^/" are taken.
GO_RE = re.compile(r"""MustCompile\(\s*[`"](\^/[^`"]+)[`"]""")
PY_RE = re.compile(r"""re\.compile\(\s*r?["'](\^/[^"']+)["']""")
JS_RE = re.compile(r"""/(\^\\/(?:[^/\\\n]|\\.)+)/[a-z]*""")


def scan_service(root: Path, svc: Service) -> list[Route]:
    """Collect the routes a service serves. Raises CheckError on an unreadable file."""
    routes: list[Route] = []
    if svc.nextjs_api_dir:
        return scan_nextjs(root, svc)
    client = {normalise(c) for c in svc.client_only} | {normalise(c) for c in svc.not_served}
    for rel in source_files(root, svc):
        text = read_text(root, rel)
        if rel.suffix == ".rs":
            text = strip_rust_tests(text)
        where = rel.as_posix()
        for m in LITERAL_RE.finditer(text):
            p = normalise(m.group(1))
            if p not in client:
                routes.append(Route(p, "literal", where))
        for rx_re, unescape in ((GO_RE, False), (PY_RE, False), (JS_RE, True)):
            for m in rx_re.finditer(text):
                rx = m.group(1).replace("\\/", "/") if unescape else m.group(1)
                first = rx[2:].split("/", 1)[0].split("(", 1)[0]
                if first not in ROOT_SEGMENTS:
                    continue  # a relative pattern; only a SubRule may claim it
                for t in expand_regex(rx):
                    if t not in client:
                        routes.append(Route(t, "regex", where))
        for rule in svc.sub_rules:
            if not fnmatch.fnmatch(where, rule.file_glob):
                continue
            for m in re.finditer(rule.pattern, text):
                sub = m.group(1)
                p = normalise(rule.prefix + ("/" if rule.slash else "") + sub)
                if p not in client:
                    routes.append(Route(p, "sub", where))
    # One entry per path (keep the first place it was seen).
    seen: dict[str, Route] = {}
    for r in routes:
        seen.setdefault(r.path, r)
    return sorted(seen.values(), key=lambda r: r.path)


NEXT_METHOD_RE = re.compile(r"export\s+(?:const|async\s+function|function)\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")


def scan_nextjs(root: Path, svc: Service) -> list[Route]:
    """Routes of a Next.js app: one per exported method of each <api dir>/**/route.ts file."""
    base = root / svc.nextjs_api_dir
    routes = []
    for f in sorted(base.rglob("route.ts")):
        rel = f.relative_to(root)
        segs = []
        for s in f.parent.relative_to(base.parent).parts:  # starts with "api"
            segs.append("{}" if s.startswith("[") else s)
        path = "/" + "/".join(segs)
        for m in sorted(set(NEXT_METHOD_RE.findall(read_text(root, rel)))):
            routes.append(Route(normalise(path), "nextjs", rel.as_posix(), method=m))
    return routes


# ---------------------------------------------------------------- docs scanning and coverage

CODE_SPAN_RE = re.compile(r"`([^`\n]+)`")
DOC_PATH_RE = re.compile(r"(/[A-Za-z0-9_.:{}\-\[\]|=?&*/]+)")


@dataclass
class DocLine:
    """The route paths and method names one line of an API page names."""

    paths: set[str]
    methods: set[str]


def scan_docs(root: Path, docs: list[str]) -> list[DocLine]:
    """Read the service's API pages and return, per line, the paths in code spans and the methods named."""
    lines: list[DocLine] = []
    for d in docs:
        rel = Path(d)
        if not (root / rel).is_file():
            raise CheckError(f"{d}: API page missing")
        for line in read_text(root, rel).splitlines():
            paths, methods = set(), set()
            for span in CODE_SPAN_RE.findall(line):
                for m in DOC_PATH_RE.finditer(span):
                    p = m.group(1)
                    if p.split("/")[1:2] and p.split("/")[1].split("{")[0].split("[")[0] in ROOT_SEGMENTS:
                        paths.add(normalise(p))
            for w in re.findall(r"\b[A-Z]{3,7}\b", line):
                if w in METHODS:
                    methods.add(w)
            if paths:
                lines.append(DocLine(paths, methods))
    return lines


def covered(route: Route, lines: list[DocLine]) -> bool:
    """True when the docs name the route (rules in the module docstring)."""
    for ln in lines:
        if route.method and route.method not in ln.methods:
            continue
        for d in ln.paths:
            # A source pattern ("{}" from a regex group or an id segment) covers the doc paths it matches.
            if (route.kind in ("regex", "sub") or "{}" in route.path) and template_matches(route.path, d):
                return True
            # A doc placeholder ("{id}") covers one concrete segment of a source route ("admin-root").
            if "{}" in d and template_matches(d, route.path, multi=False):
                return True
            # A literal (often a dispatch prefix such as "/v1/projects") is covered by itself or a longer doc path.
            if d == route.path or d.startswith(route.path + "/"):
                return True
    return False


def check(root: Path, names: list[str], services: list[Service] | None = None) -> dict:
    """Run the check for the chosen services (all when names is empty); return a report dict.

    services defaults to SERVICES; tests pass their own list.
    """
    report = {"services": [], "missing": 0, "routes": 0}
    for svc in SERVICES if services is None else services:
        if names and svc.name not in names:
            continue
        routes = scan_service(root, svc)
        lines = scan_docs(root, svc.docs)
        entries = []
        for r in routes:
            ok = covered(r, lines)
            entries.append({"path": r.path, "method": r.method, "kind": r.kind, "where": r.where, "documented": ok})
            report["routes"] += 1
            if not ok:
                report["missing"] += 1
        report["services"].append({"name": svc.name, "title": svc.title, "docs": svc.docs, "routes": entries})
    return report


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point; returns the exit code."""
    ap = argparse.ArgumentParser(description="Check that every HTTP route in the source is named in docs/api/.")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--service", action="append", default=[])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    known = {s.name for s in SERVICES}
    bad = [n for n in a.service if n not in known]
    if bad:
        print(f"unknown service: {', '.join(bad)} (known: {', '.join(sorted(known))})", file=sys.stderr)
        return 2
    try:
        report = check(root, a.service)
    except CheckError as e:
        print(f"check-api-docs: {e}", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        for s in report["services"]:
            miss = [e for e in s["routes"] if not e["documented"]]
            print(f"{s['name']}: {len(s['routes'])} routes, {len(miss)} missing  ({', '.join(s['docs'])})")
            for e in s["routes"] if a.list else miss:
                mark = "ok     " if e["documented"] else "MISSING"
                meth = (e["method"] + " ") if e["method"] else ""
                print(f"  {mark} {meth}{e['path']}  [{e['kind']}: {e['where']}]")
        print(f"total: {report['routes']} routes, {report['missing']} missing")
    return 1 if report["missing"] else 0


if __name__ == "__main__":
    sys.exit(main())
