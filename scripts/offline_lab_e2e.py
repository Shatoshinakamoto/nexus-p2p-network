#!/usr/bin/env python3
"""End-to-end check of the offline security lab's native engine and its fail-closed guard (ADR-063).

Purpose
    Exercise the parts of the offline security lab that run without a container stack, so the check is
    reproducible in the cloud and on a developer machine:
      1. positive: the native engine (`p2plab scan`) finds planted issues in a throw-away target, writes
         findings.json / findings.sarif (SARIF 2.1.0) / report.md, and REDACTS a planted secret in the human
         report (CWE-532);
      2. negative: `p2psandbox` with P2P_SANDBOX_OFFLINE_LAB=on refuses to start in this environment (which has a
         network and is not a locked-down no-network PID-1 container), proving the no-network guard fails closed;
      3. tool plan (2026-12-12): `p2plab catalog` and `p2plab plan` work, the report carries a tool plan with a
         reason for every catalogue tool, and NO report file (findings.json, findings.sarif, report.md) holds the
         planted secret or the machine path of the target;
      4. optional --offline: the scan runs inside a fresh network namespace (`unshare -rn`, Linux), the way the lab
         runs it, and every external tool that was selected must finish without a tool error (an offline tool that
         silently needs the network fails here). --require-tools a,b,... also demands that those catalogue tools
         ran (use it on the toolbox image: semgrep,bandit,gosec,gitleaks,flawfinder,shellcheck,trivy-fs).

    The full gateway -> node -> lab-runner container path, and the egress canaries on a real no-network container,
    are covered by the Go unit tests (internal/sandbox/lab_linux_test.go, internal/node/lab_broker_test.go,
    internal/lab, internal/gateway/labs_test.go) and by a container run of the lab image; this script is the
    engine + guard integration slice.

Security
    Standard library only; no network; -I safe. The fixture is written into a fresh temp dir and removed; the
    planted "secret" is a fake value, never a real credential (CWE-532, CWE-798). Run code only from this repo.

Usage
    python3 -I scripts/offline_lab_e2e.py [--keep] [--offline] [--require-tools ID[,ID...]]
Exit codes: 0 all checks passed, 1 a check failed, 2 setup/usage error.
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

ROOT = pathlib.Path(__file__).resolve().parent.parent
NODES = ROOT / "P2P-AI-Nodes" / "Go"

# A fake AWS-style key: shape only, not a real credential (CWE-798, CWE-532 test data).
FAKE_SECRET = "AKIAIOSFODNN7EXAMPLE"

FIXTURES = {
    # Python: eval of untrusted input, a weak hash, and a hard-coded secret.
    "app.py": (
        "import hashlib\n"
        "def run(x):\n"
        "    return eval(x)  # planted: dynamic eval (CWE-95)\n"
        "def digest(b):\n"
        "    return hashlib.md5(b).hexdigest()  # planted: weak hash (CWE-327)\n"
        f"AWS_KEY = '{FAKE_SECRET}'  # planted: hard-coded secret (CWE-798)\n"
    ),
    # C: unbounded strcpy into a stack buffer (flawfinder, CWE-120). In a folder of its own, because Go refuses to build a
    # Go package with a C file beside it unless the package uses cgo; gosec 2.31 and later reports that as a load error.
    "c/copy.c": "#include <string.h>\nint f(char *s) { char b[8]; strcpy(b, s); return b[0]; }\n",
    # Shell: unquoted variable in rm (shellcheck SC2086, CWE-78).
    "clean.sh": "#!/bin/sh\nrm -rf $1/*\n",
    # Go module file so Go tools can load the package offline (standard library only).
    "go.mod": "module example.com/fixture\n\ngo 1.22\n",
    # Go: TLS verification disabled.
    "net.go": (
        "package main\n"
        "import \"crypto/tls\"\n"
        "func cfg() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }\n"
    ),
}


def run(cmd, **kw):
    return subprocess.run(cmd, cwd=kw.pop("cwd", ROOT), capture_output=True, text=True, timeout=600, **kw)


def build(tmp: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    bindir = tmp / "bin"
    bindir.mkdir()
    env = {**os.environ, "CGO_ENABLED": "0", "GOFLAGS": "-trimpath"}
    for name, pkg in (("p2plab", "./cmd/p2plab"), ("p2psandbox", "./cmd/p2psandbox")):
        r = subprocess.run(["go", "build", "-o", str(bindir / name), pkg],
                           cwd=NODES, env=env, capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            print(f"build {name} failed:\n{r.stderr}", file=sys.stderr)
            sys.exit(2)
    return bindir / "p2plab", bindir / "p2psandbox"


def lab_env(out: pathlib.Path) -> dict[str, str]:
    """The driver's environment: the caller's, minus any target override, plus the repo's semgrep rule pack."""
    env = {**os.environ, "P2P_LAB_OUT": str(out),
           # No broker: the model-triage step is skipped (it is optional).
           "P2P_LAB_INFER_SOCKET": ""}
    env.pop("P2P_LAB_TARGET", None)
    env.setdefault("P2P_LAB_SEMGREP_RULES", str(ROOT / "deploy" / "lab" / "semgrep-rules"))
    return env


def check_native_engine(p2plab: pathlib.Path, tmp: pathlib.Path, wrap: list[str],
                        require: list[str]) -> list[str]:
    fails: list[str] = []
    target = tmp / "proj"
    target.mkdir()
    for name, body in FIXTURES.items():
        (target / name).parent.mkdir(exist_ok=True)
        (target / name).write_text(body, encoding="utf-8")
    out = tmp / "out"
    # The driver scans its working directory (P2P_LAB_TARGET is a clean RELATIVE subpath, default the workspace
    # root). Run with the target as the working directory and let P2P_LAB_TARGET default. P2P_LAB_OUT is absolute.
    env = lab_env(out)
    # catalog and plan modes: JSON, no tool runs.
    for mode in ("catalog", "plan"):
        r = subprocess.run(wrap + [str(p2plab), mode], cwd=str(target), env=env, capture_output=True, text=True,
                           timeout=300)
        try:
            doc = json.loads(r.stdout) if r.returncode == 0 else None
        except json.JSONDecodeError:
            doc = None
        if doc is None:
            fails.append(f"p2plab {mode} did not print JSON (exit {r.returncode})")
        elif mode == "catalog" and doc.get("schema") != "p2p-lab-tools/v1":
            fails.append("p2plab catalog: wrong schema")
        elif mode == "plan" and not doc.get("items"):
            fails.append("p2plab plan: no items")
    r = subprocess.run(wrap + [str(p2plab), "scan"], cwd=str(target), env=env, capture_output=True, text=True,
                       timeout=900)
    if r.returncode != 0:
        fails.append(f"p2plab scan exited {r.returncode}: {r.stderr.strip()[:300]}")
        return fails

    fj, fs, md = out / "findings.json", out / "findings.sarif", out / "report.md"
    missing = [f"missing report file {f.name}" for f in (fj, fs, md) if not f.exists()]
    if missing:
        return fails + missing

    findings = json.loads(fj.read_text(encoding="utf-8"))
    items = findings if isinstance(findings, list) else findings.get("findings", [])
    blob = json.dumps(items).lower()
    for want in ("eval", "md5", "insecureskipverify"):
        if want not in blob:
            fails.append(f"native engine did not flag '{want}' (findings: {len(items)})")

    sarif = json.loads(fs.read_text(encoding="utf-8"))
    if sarif.get("version") != "2.1.0" or not sarif.get("runs"):
        fails.append("findings.sarif is not valid SARIF 2.1.0 with runs")

    # SECURITY: no report file may hold the planted secret or the machine path of the target (CWE-532, CWE-200).
    for f in (fj, fs, md):
        text = f.read_text(encoding="utf-8")
        if FAKE_SECRET in text:
            fails.append(f"{f.name} leaked the planted secret (redaction failed, CWE-532)")
        if str(target) in text:
            fails.append(f"{f.name} holds the absolute target path (CWE-200)")

    # The tool plan: one item per catalogue tool, each with a reason; "## Tool plan" in the human report.
    plan = findings.get("tool_plan") if isinstance(findings, dict) else None
    if not plan or not plan.get("items") or any(not it.get("reason") for it in plan["items"]):
        fails.append("findings.json has no tool plan with a reason for every tool")
    elif "## Tool plan" not in md.read_text(encoding="utf-8"):
        fails.append("report.md has no tool plan section")
    ran = set(findings.get("tools") or []) if isinstance(findings, dict) else set()
    errors = findings.get("tool_errors") or [] if isinstance(findings, dict) else []
    print(f"  external tools run: {sorted(ran) or 'none'}; findings: {len(items)}; tool errors: {len(errors)}")
    for e in errors:
        print(f"    tool error: {e}")
    if wrap and errors:
        fails.append(f"{len(errors)} tool error(s) with no network: a selected tool needs the network or failed")
    for want in require:
        if want not in ran:
            fails.append(f"required tool {want} did not run (see the tool plan in report.md for why)")
    return fails


def check_fail_closed(p2psandbox: pathlib.Path, tmp: pathlib.Path) -> list[str]:
    # This environment has a network and is not a locked no-network PID-1 container, so lab mode must refuse.
    env = {**os.environ, "P2P_SANDBOX_OFFLINE_LAB": "on",
           "P2P_SANDBOX_SOCKET": str(tmp / "s.sock")}
    r = subprocess.run([str(p2psandbox)], env=env, capture_output=True, text=True, timeout=60)
    if r.returncode == 0:
        return ["p2psandbox started in lab mode in a networked environment (guard did NOT fail closed)"]
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="keep the temp working dir")
    ap.add_argument("--offline", action="store_true",
                    help="run p2plab in a fresh network namespace (unshare -rn, Linux) and fail on any tool error")
    ap.add_argument("--require-tools", default="",
                    help="comma-separated catalogue tool ids that must have run (e.g. on the toolbox image)")
    args = ap.parse_args()
    require = [t for t in args.require_tools.split(",") if t]
    if any(not t.replace("-", "").isalnum() or len(t) > 41 for t in require):
        print("--require-tools takes catalogue ids (letters, digits, '-')", file=sys.stderr)
        return 2
    wrap: list[str] = []
    if args.offline:
        unshare = shutil.which("unshare")
        if not unshare or not sys.platform.startswith("linux"):
            print("--offline needs Linux with unshare (util-linux)", file=sys.stderr)
            return 2
        wrap = [unshare, "-rn"]
    if not NODES.is_dir():
        print(f"nodes module not found at {NODES}", file=sys.stderr)
        return 2

    # Create the working dir inside the repo tree. Some sandboxed CI environments restrict what a freshly built
    # binary may read under the system temp dir, which would make a scan see zero files; a repo-local temp dir
    # avoids that and is removed in `finally`.
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=".offline-lab-e2e-", dir=str(ROOT)))
    try:
        p2plab, p2psandbox = build(tmp)
        fails = check_native_engine(p2plab, tmp, wrap, require) + check_fail_closed(p2psandbox, tmp)
    finally:
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)

    if fails:
        print("FAIL:")
        for f in fails:
            print("  -", f)
        return 1
    print("PASS: native engine flagged eval/md5/InsecureSkipVerify, SARIF 2.1.0 ok, secret and target path absent "
          "from all three report files, tool plan present, catalog/plan modes ok"
          + (", no tool errors with no network" if wrap else "")
          + (f", required tools ran: {','.join(require)}" if require else "")
          + "; lab mode failed closed in a networked environment")
    return 0


if __name__ == "__main__":
    sys.exit(main())
