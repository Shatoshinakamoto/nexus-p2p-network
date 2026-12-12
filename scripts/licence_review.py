#!/usr/bin/env python3
"""Per-dependency licence review of everything the project ships (REQUIREMENTS R-017, MASTER-TODO 6).

Purpose: lists every third-party package in the project's lockfiles with its declared licence, checks each
licence against the project's policy (docs/files/licence-policy.md) and writes a reviewable report, so a
copyleft or unknown licence cannot slip into a release unnoticed.

Inputs (all read-only, from a fixed, reviewed list in LOCKFILES; nothing is globbed from the working tree):
  * npm package-lock.json (lockfile v2/v3 records each package's `license` field),
  * Cargo.lock via `cargo metadata --locked` (the crate's declared `license`),
  * Go modules compiled into the build, via `go list -deps` (licence text in the module cache, by fingerprint),
  * hash-locked Python requirements (deploy/requirements/*.txt) via the PyPI JSON API.
Outputs: a Markdown report (default docs/files/dependency-licences.md) and optional JSON (--json FILE).
Exit codes: 0 every package allowed or accepted, 1 a package needs review or is denied, 2 usage/tool error.

Trust boundary: licence fields come from third parties (registries, package metadata). They are treated as
untrusted text: length-capped, reduced to SPDX-like tokens before evaluation, and escaped before they reach
Markdown (CWE-20, CWE-116). Subprocesses get argument lists, never a shell (CWE-78). Network calls go to
pypi.org only, over HTTPS with verification on (NIST SC-8, CWE-295). A licence the script cannot classify is
reported as "review", never guessed as allowed (fail closed, NIST SA-4, CISA Secure by Design).

Dependencies: the Python standard library, plus the `go` and `cargo` tools already used to build the project.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Fixed list of the lockfiles that describe shipped components (component name, ecosystem, path).
# HistoryTest/ copies and test fixtures are deliberately absent: they are never shipped.
LOCKFILES: list[tuple[str, str, str]] = [
    ("web", "npm", "P2P-AI-Web/TypeScript/package-lock.json"),
    ("desktop-app-ui", "npm", "P2P-AI-Desktop/app/package-lock.json"),
    ("node-typescript", "npm", "P2P-AI-Nodes/TypeScript/package-lock.json"),
    ("node-go-fs-workspace-toolkit", "npm", "P2P-AI-Nodes/Go/internal/node/toolkits/fs-workspace/package-lock.json"),
    ("desktop-commander-image", "npm", "deploy/desktop-commander/package-lock.json"),
    ("client-typescript", "npm", "P2P-AI-Clients/TypeScript/package-lock.json"),
    ("decentralized-gateway", "npm", "decentralized/gateway/package-lock.json"),
    ("decentralized-web", "npm", "decentralized/web/package-lock.json"),
    ("decentralized-directory", "npm", "decentralized/directory/package-lock.json"),
    ("decentralized-protocol", "npm", "decentralized/protocol/package-lock.json"),
    ("protocol-control", "npm", "protocol/control/package-lock.json"),
    ("decentralized-gateway-core", "npm", "decentralized/gateway-core/package-lock.json"),  # ADR-031: was P2P-AI-Gateways/TypeScript
    ("desktop-app-shell", "cargo", "P2P-AI-Desktop/app/src-tauri/Cargo.toml"),
    ("desktop-core", "cargo", "P2P-AI-Desktop/core/Cargo.toml"),
    ("node-rust", "cargo", "P2P-AI-Nodes/Rust/Cargo.toml"),
    ("gateway-go", "go", "P2P-AI-Gateways/Go/go.mod"),
    ("node-go", "go", "P2P-AI-Nodes/Go/go.mod"),
    ("client-go", "go", "P2P-AI-Clients/Go/go.mod"),
    ("node-python-image", "pypi", "deploy/requirements/node.txt"),
    # The Python node's optional direct path (aioquic, ADR-026 phase 2b), added 2026-11-17.
    ("node-python-punch", "pypi", "deploy/requirements/node-punch.txt"),
    ("sandbox-dev-core", "pypi", "deploy/requirements/sandbox-dev-core.txt"),
    ("sandbox-dev-data", "pypi", "deploy/requirements/sandbox-dev-data.txt"),
    # Offline lab toolbox image (ADR-063, added 2026-12-12): semgrep + bandit, and the gosec + gitleaks tools module.
    ("sandbox-lab-toolbox", "pypi", "deploy/requirements/sandbox-lab-toolbox.txt"),
    ("sandbox-lab-gotools", "go", "deploy/lab/gotools/go.mod"),
    # REA (rea-agents, MIT) for the same image (B5 part 2, added 2026-12-12); installed without optional packages.
    ("sandbox-lab-rea", "npm", "deploy/lab/rea/package-lock.json"),
]

# npm components whose image installs with `npm ci --omit=optional`: their optional packages are never shipped,
# so they are left out of the review (docs/files/lab-rea-lockfile.md). Every other npm component keeps its
# optional packages in the review, because a normal `npm ci` installs them.
NPM_OMIT_OPTIONAL = {"sandbox-lab-rea"}

# Policy (docs/files/licence-policy.md). Permissive licences are compatible with shipping under Apache-2.0.
ALLOWED = {
    "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Unlicense", "CC0-1.0", "Zlib",
    "BlueOak-1.0.0", "Python-2.0", "PSF-2.0", "Unicode-3.0", "Unicode-DFS-2016", "BSL-1.0", "CC-BY-4.0",
    "Apache-2.0-WITH-LLVM-exception", "WTFPL", "X11", "NCSA", "bzip2-1.0.6", "CDLA-Permissive-2.0",
}
# Weak (file-level or library) copyleft: allowed when the package is used unmodified as a separate library;
# each one is listed in the report so a maintainer can confirm that condition.
CONDITIONAL = {"MPL-2.0", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "EPL-2.0"}
# Strong copyleft or non-open licences: never shipped without a maintainer decision.
DENIED = {"GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only",
          "AGPL-3.0-or-later", "SSPL-1.0", "BUSL-1.1", "CC-BY-NC-4.0"}

# Common non-SPDX spellings seen in package metadata, mapped to SPDX ids.
ALIASES = {
    "APACHE 2.0": "Apache-2.0", "APACHE-2": "Apache-2.0", "APACHE LICENSE 2.0": "Apache-2.0", "APACHE2": "Apache-2.0",
    "APACHE SOFTWARE LICENSE": "Apache-2.0", "APACHE LICENSE, VERSION 2.0": "Apache-2.0", "BSD": "BSD-3-Clause",
    "BSD LICENSE": "BSD-3-Clause", "NEW BSD": "BSD-3-Clause", "3-CLAUSE BSD": "BSD-3-Clause", "MIT LICENSE": "MIT",
    "PSF": "PSF-2.0", "PYTHON SOFTWARE FOUNDATION LICENSE": "PSF-2.0", "ISC LICENSE": "ISC", "MPL 2.0": "MPL-2.0",
    "LGPL-3.0": "LGPL-3.0-only", "LGPL-2.1": "LGPL-2.1-only", "GPL-2.0": "GPL-2.0-only", "GPL-3.0": "GPL-3.0-only",
    "AGPL-3.0": "AGPL-3.0-only", "LGPLV3+": "LGPL-3.0-or-later",
    # Deprecated SPDX "+" ids mean "or later" (SPDX licence list, deprecated identifiers); added 2026-12-12 for
    # openpgp (LGPL-3.0+) inside rea-agents.
    "LGPL-3.0+": "LGPL-3.0-or-later", "LGPL-2.1+": "LGPL-2.1-or-later", "GPL-2.0+": "GPL-2.0-or-later",
    "GPL-3.0+": "GPL-3.0-or-later",
}
# PyPI trove classifiers -> SPDX.
CLASSIFIERS = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: Public Domain": "Unlicense",
}

MAX_LICENCE_LEN = 200  # SECURITY: untrusted metadata is capped before any parsing (CWE-400, CWE-20)
_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9.+-]+(?:\s+WITH\s+[A-Za-z0-9.+-]+)?")


@dataclass
class Package:
    """One third-party package as the report shows it."""
    component: str
    ecosystem: str
    name: str
    version: str
    licence: str            # normalised expression, "" when none was found
    verdict: str = ""       # allowed | conditional | review | denied | accepted
    dev: bool = False       # npm dev-only dependency (not in the shipped bundle)
    note: str = ""


@dataclass
class Report:
    packages: list[Package] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------------------- licence logic

def normalise(raw: str) -> str:
    """Return an SPDX-style expression for a declared licence string ("" when empty or unusable).

    Security: input is untrusted; it is capped, and only SPDX-like tokens, parentheses and the operators
    AND/OR/WITH survive, so nothing else reaches the report or the evaluator (CWE-20, CWE-116).
    """
    s = (raw or "").strip()[:MAX_LICENCE_LEN]
    if not s:
        return ""
    if s.upper() in ALIASES:
        return ALIASES[s.upper()]
    s = s.replace("/", " OR ")  # "MIT/Apache-2.0" (cargo's old style) means either
    out = []
    for tok in _TOKEN_RE.findall(s):
        up = tok.upper()
        if up in ("AND", "OR"):
            out.append(up)
        elif tok in "()":
            out.append(tok)
        else:
            tok = re.sub(r"\s+WITH\s+", "-WITH-", tok)
            out.append(ALIASES.get(tok.upper(), tok))
    return " ".join(out)


def _classify_id(lic: str) -> str:
    if lic in ALLOWED:
        return "allowed"
    if lic in CONDITIONAL:
        return "conditional"
    if lic in DENIED:
        return "denied"
    return "review"


_RANK = {"allowed": 0, "conditional": 1, "review": 2, "denied": 3}


def evaluate(expr: str) -> str:
    """Verdict of an SPDX expression: OR takes the best option, AND the worst part. Unknown -> review.

    A tiny recursive-descent parser over normalise() output; malformed input is "review", never allowed.
    """
    toks = expr.replace("(", " ( ").replace(")", " ) ").split()
    if not toks:
        return "review"
    pos = 0

    def atom() -> str:
        nonlocal pos
        if pos >= len(toks):
            raise ValueError
        t = toks[pos]
        pos += 1
        if t == "(":
            v = disj()
            if pos >= len(toks) or toks[pos] != ")":
                raise ValueError
            pos += 1
            return v
        if t in ("AND", "OR", ")"):
            raise ValueError
        return _classify_id(t)

    def conj() -> str:
        nonlocal pos
        v = atom()
        while pos < len(toks) and toks[pos] == "AND":
            pos += 1
            w = atom()
            v = v if _RANK[v] >= _RANK[w] else w
        return v

    def disj() -> str:
        nonlocal pos
        v = conj()
        while pos < len(toks) and toks[pos] == "OR":
            pos += 1
            w = conj()
            v = v if _RANK[v] <= _RANK[w] else w
        return v

    try:
        v = disj()
        return v if pos == len(toks) else "review"
    except ValueError:
        return "review"


# Fingerprints for Go licence files (Go modules declare no licence field). Order matters: the most specific
# texts first. Anything else is "review".
_FINGERPRINTS = [
    ("AGPL-3.0-only", r"GNU AFFERO GENERAL PUBLIC LICENSE"),
    ("LGPL-3.0-only", r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3"),
    ("LGPL-2.1-only", r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1"),
    ("GPL-3.0-only", r"GNU GENERAL PUBLIC LICENSE\s+Version 3"),
    ("GPL-2.0-only", r"GNU GENERAL PUBLIC LICENSE\s+Version 2"),
    ("MPL-2.0", r"Mozilla Public License,? (?:Version|v\.?) ?2\.0"),
    ("Apache-2.0", r"Apache License,?\s+Version 2\.0"),
    ("BSD-3-Clause", r"Neither the name of .{0,200}? nor the names of"),
    ("BSD-2-Clause", r"Redistributions in binary form must reproduce"),
    ("ISC", r"Permission to use, copy, modify, and/or distribute this software for any"),
    ("MIT", r"Permission is hereby granted, free of charge, to any person obtaining"),
    ("Unlicense", r"This is free and unencumbered software released into the public domain"),
]


def fingerprint(text: str) -> str:
    """SPDX id of a licence file's text, "" when it matches no fingerprint."""
    head = text[:20000]
    for spdx, pat in _FINGERPRINTS:
        if re.search(pat, head, re.S | re.I):
            return spdx
    return ""


# ------------------------------------------------------------------------------------------- collectors

def collect_npm(component: str, lock: Path) -> list[Package]:
    """Every package of an npm lockfile v2/v3 with its `license` field; the root project itself is skipped."""
    data = json.loads(lock.read_text(encoding="utf-8"))
    out = []
    for key, meta in (data.get("packages") or {}).items():
        if not key or meta.get("link"):
            continue  # "" is the project itself; links point at workspace folders of the project
        if component in NPM_OMIT_OPTIONAL and meta.get("optional"):
            continue  # not installed: the image runs npm ci --omit=optional for this component
        name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
        lic = meta.get("license")
        if isinstance(lic, dict):  # very old packages: {"type": "MIT"}
            lic = lic.get("type", "")
        out.append(Package(component, "npm", str(name)[:214], str(meta.get("version", ""))[:64],
                           normalise(lic if isinstance(lic, str) else ""), dev=bool(meta.get("dev"))))
    return out


def _run(argv: list[str], cwd: Path, timeout: int = 900) -> str:
    """Run a build tool with an argument list (no shell, CWE-78) and return stdout; raise on failure."""
    # SECURITY: decode subprocess output as UTF-8 with replacement. On Windows the
    # locale is cp1252, and cargo/go metadata can emit UTF-8 with bytes that are
    # invalid in cp1252 (e.g. 0x81, a UTF-8 continuation byte for a non-ASCII
    # package name), so the default text=True locale decode raises
    # UnicodeDecodeError mid-stream and the review dies silently (CWE-20 /
    # CWE-116: output must be decoded with a declared encoding). errors=
    # "replace" keeps one odd byte from aborting the whole scan.
    r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"{argv[0]} {argv[1]} failed in {cwd.relative_to(ROOT)}: {r.stderr.strip()[-300:]}")
    return r.stdout


def collect_cargo(component: str, manifest: Path) -> list[Package]:
    """Every non-workspace crate of a Cargo project, with its declared licence (`cargo metadata --locked`)."""
    meta = json.loads(_run(["cargo", "metadata", "--format-version", "1", "--locked", "--manifest-path",
                            str(manifest)], manifest.parent))
    members = set(meta.get("workspace_members", []))
    out = []
    for p in meta.get("packages", []):
        if p["id"] in members or p.get("source") is None:
            continue  # the project's own crates (path dependencies have no source)
        out.append(Package(component, "cargo", p["name"], p["version"], normalise(p.get("license") or "")))
    return out


def collect_go(component: str, gomod: Path) -> list[Package]:
    """Every module that is compiled into the Go module's packages (`go list -deps ./...`), not test-only or
    graph-only modules, classified from its licence file in the module cache."""
    # A tools-only module (deploy/lab/gotools: `tool` directives, no Go files of its own) is listed through the
    # `tool` meta-package, which names exactly the programs built from it.
    pattern = "./..." if any(gomod.parent.rglob("*.go")) else "tool"
    raw = _run(["go", "list", "-mod=readonly", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}",
                pattern], gomod.parent)
    out, seen = [], set()
    for line in raw.splitlines():
        parts = line.split(" ", 2)
        if len(parts) != 3 or (parts[0], parts[1]) in seen:
            continue
        seen.add((parts[0], parts[1]))
        path, ver, d = parts
        lic = ""
        if d and os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                if re.match(r"^(LICEN[CS]E|COPYING)(\.(md|txt))?$", fn, re.I):
                    lic = fingerprint(Path(d, fn).read_text(encoding="utf-8", errors="replace"))
                    if lic:
                        break
        out.append(Package(component, "go", path, ver, lic, note="" if d else "module not in the cache"))
    return out


_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,99})==([A-Za-z0-9.+!_-]{1,64})\b")


def _pypi_licence(name: str, version: str) -> str:
    """Declared licence of name==version on PyPI: licence_expression, then classifiers, then the free-text field."""
    url = f"https://pypi.org/pypi/{name}/{version}/json"  # name and version passed _REQ_RE (CWE-918: fixed host)
    with urllib.request.urlopen(url, timeout=30) as r:  # SECURITY: default context verifies TLS (CWE-295)
        info = json.loads(r.read(5_000_000))["info"]
    if info.get("license_expression"):
        return info["license_expression"]
    cls = [CLASSIFIERS[c] for c in info.get("classifiers") or [] if c in CLASSIFIERS]
    if cls:
        return " OR ".join(sorted(set(cls)))
    return (info.get("license") or "").split("\n", 1)[0]


def collect_pypi(component: str, req: Path, offline: bool) -> list[Package]:
    """Every pinned package of a hash-locked requirements file, licence looked up on PyPI."""
    out = []
    for line in req.read_text(encoding="utf-8").splitlines():
        m = _REQ_RE.match(line.strip())
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        lic, note = "", ""
        if offline:
            note = "offline: not looked up"
        else:
            try:
                lic = normalise(_pypi_licence(name, ver))
            except Exception as e:  # network or JSON trouble is reported, never hidden
                note = "PyPI lookup failed: " + type(e).__name__
        out.append(Package(component, "pypi", name, ver, lic, note=note))
    return out


# ------------------------------------------------------------------------------------------- policy + report

def load_accepted(path: Path) -> dict[tuple[str, str], str]:
    """Maintainer-accepted exceptions: lines `ecosystem name reason...` in a fixed-format file (# comments)."""
    acc: dict[tuple[str, str], str] = {}
    if not path.exists():
        return acc
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) == 3:
            acc[(parts[0], parts[1])] = parts[2][:200]
    return acc


def apply_policy(pkgs: list[Package], accepted: dict[tuple[str, str], str]) -> None:
    """Set each package's verdict; an accepted exception turns review/denied into accepted with its reason."""
    for p in pkgs:
        p.verdict = evaluate(p.licence) if p.licence else "review"
        if p.verdict in ("review", "denied") and (p.ecosystem, p.name) in accepted:
            p.verdict, p.note = "accepted", accepted[(p.ecosystem, p.name)]


def _md(s: str) -> str:
    """Escape text for a Markdown table cell (CWE-116)."""
    return re.sub(r"([\\|`*_<>\[\]])", r"\\\1", s).replace("\n", " ")


def render(rep: Report, when: str) -> str:
    """The Markdown report: summary, then every non-allowed package, then the full inventory per component."""
    from collections import Counter
    lines = ["# Dependency licences (generated)", "",
             f"Generated by `scripts/licence_review.py` on {when}. Do not edit by hand; rerun the script. "
             "Policy and how to accept an exception: [licence-policy.md](licence-policy.md).", ""]
    c = Counter(p.verdict for p in rep.packages)
    lines += ["## Summary", "", "| Verdict | Packages |", "|---|---|"]
    lines += [f"| {v} | {c.get(v, 0)} |" for v in ("allowed", "conditional", "accepted", "review", "denied")]
    lines += ["", f"Shipped and dev-only packages are both counted; npm dev-only ones are marked `dev`.", ""]
    if rep.errors:
        lines += ["## Collection errors", ""] + [f"- {_md(e)}" for e in rep.errors] + [""]
    flagged = [p for p in rep.packages if p.verdict != "allowed"]
    lines += ["## Needs a look", "", "| Verdict | Component | Ecosystem | Package | Version | Licence | Dev | Note |",
              "|---|---|---|---|---|---|---|---|"]
    order = {"denied": 0, "review": 1, "conditional": 2, "accepted": 3}
    for p in sorted(flagged, key=lambda p: (order.get(p.verdict, 9), p.component, p.name)):
        lines.append(f"| {p.verdict} | {p.component} | {p.ecosystem} | {_md(p.name)} | {_md(p.version)} | "
                     f"{_md(p.licence or '(none found)')} | {'dev' if p.dev else ''} | {_md(p.note)} |")
    lines += ["", "## Licences per component", "", "| Component | Ecosystem | Packages | Licences (count) |",
              "|---|---|---|---|"]
    comps: dict[tuple[str, str], list[Package]] = {}
    for p in rep.packages:
        comps.setdefault((p.component, p.ecosystem), []).append(p)
    for (comp, eco), ps in sorted(comps.items()):
        lc = Counter(p.licence or "(none)" for p in ps)
        lines.append(f"| {comp} | {eco} | {len(ps)} | " + ", ".join(f"{_md(k)} ({v})" for k, v in lc.most_common()) + " |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Per-dependency licence review of the project's lockfiles.")
    ap.add_argument("--out", default="docs/files/dependency-licences.md", help="Markdown report path (repo-relative)")
    ap.add_argument("--json", help="also write the full inventory as JSON to this path")
    ap.add_argument("--accepted", default="docs/files/licence-exceptions.txt", help="accepted exceptions file")
    ap.add_argument("--only", choices=["npm", "cargo", "go", "pypi"], action="append", help="limit to an ecosystem")
    ap.add_argument("--offline", action="store_true", help="skip the PyPI lookups (Python licences become review)")
    ap.add_argument("--when", default="", help="date line for the report (default: today, UTC)")
    a = ap.parse_args(argv)
    import datetime
    when = a.when or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    rep = Report()
    for comp, eco, rel in LOCKFILES:
        if a.only and eco not in a.only:
            continue
        path = ROOT / rel
        if not path.exists():
            rep.errors.append(f"{comp}: {rel} not found")
            continue
        try:
            if eco == "npm":
                rep.packages += collect_npm(comp, path)
            elif eco == "cargo":
                rep.packages += collect_cargo(comp, path)
            elif eco == "go":
                rep.packages += collect_go(comp, path)
            else:
                rep.packages += collect_pypi(comp, path, a.offline)
        except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as e:
            rep.errors.append(f"{comp}: {e}")
    apply_policy(rep.packages, load_accepted(ROOT / a.accepted))
    out = ROOT / a.out
    out.write_text(render(rep, when), encoding="utf-8")
    if a.json:
        Path(a.json).write_text(json.dumps([asdict(p) for p in rep.packages], indent=1), encoding="utf-8")
    bad = [p for p in rep.packages if p.verdict in ("review", "denied")]
    print(f"{len(rep.packages)} packages, {len(bad)} need review or are denied, {len(rep.errors)} errors -> {a.out}")
    return 1 if bad or rep.errors else 0


if __name__ == "__main__":
    sys.exit(main())
