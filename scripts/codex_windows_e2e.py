#!/usr/bin/env python3
"""Native end-to-end check of the Codex Windows sandbox backend (ADR-036; docs/commands/codex-windows-e2e.md).

Purpose: prove on a real Windows computer that a project's Windows copy is placed on a runner that uses OpenAI
Codex's elevated sandbox, and that a workspace tool runs there as the sandbox account:

    client --(REST)--> gateway --(signed commands)--> Go node --(loopback TCP, sandbox_addr)--> p2psandbox.exe
                                                                   --(JSON on stdin)--> p2p-winbox-codex.exe --> job

Checks: the runner starts in codex-elevated mode and the gateway sees its record (isolation host-os, backend
codex-elevated); a flow file asking for windows.backends [codex-elevated] places the copy on that runner; a tool
command reads the project's file inside the copy; the command runs as another Windows account than this script;
the copies list names the backend; a flow asking for [vm] only gets no_capacity (never a fallback).

Inputs: the checkout (gateway, node and runner are built from it), --helper (a p2p-winbox-codex.exe build with
codex-command-runner.exe and codex-windows-sandbox-setup.exe beside it; `--setup` must have been run once), --keep.
Outputs: PASS/FAIL lines and a summary; exit 0 when every check passed, 1 otherwise, 2 on a setup error.

Trust boundaries: loopback only, ephemeral ports. Keys and tokens are generated per run with a CSPRNG, kept in a
private temp folder and never printed (CWE-532). The runner's work root is a fresh user-only folder under
%LOCALAPPDATA% (the runner refuses Everyone-writable roots). The runner gets the real LOCALAPPDATA and USERPROFILE,
because the Codex library keeps its one-time setup there; every other child gets an environment built from scratch.

Security notes: test-only; argument lists only, never a shell (CWE-78); every child is stopped in a finally block;
nothing is downloaded (the model is the test-only mock Ollama).
Dependencies: Python standard library, the helpers of scripts/selftrain_e2e.py, the Go toolchain, Windows 10/11.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from selftrain_e2e import ROOT, Checks, build, child_env, free_port, http, node_command, wait_for  # noqa: E402

GATEWAY_ID = "codex-windows-e2e"
MOCK_MODEL = "mock-model:1b"
FILE_TEXT = "hello from the codex copy"


def flow_file(backends: list[str]) -> bytes:
    """A P2P-AI.md flow file that narrows the project's Windows copies to `backends` (ADR-035/036)."""
    return ("---\np2p_flow: 1\nwindows:\n  backends: [" + ", ".join(backends) + "]\n---\n").encode()


def upload(url: str, key: str, name: str, data: bytes) -> tuple[int, dict | None]:
    """POST one file as multipart/form-data (field "file") and return (status, JSON)."""
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n"
            "Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
    req = urllib.request.Request(url, method="POST", data=body)
    req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
    req.add_header("Authorization", "Bearer " + key)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 - loopback URL built by this script
            return r.status, json.loads(r.read(1 << 20))
    except urllib.error.HTTPError as e:
        return e.code, None


def commit(gw: str, key: str, pid: str, base: int, files: dict[str, bytes]) -> tuple[int, dict | None]:
    """Upload `files` and commit them to project `pid` on top of version `base`."""
    changes = []
    for path, data in files.items():
        st, up = upload(gw + "/v1/files", key, path, data)
        if st not in (200, 201) or not (up or {}).get("id"):
            return st, up
        changes.append({"path": path, "file_id": up["id"]})
    return http(f"{gw}/v1/projects/{pid}/workspace/commit", "POST", key, 30,
                # The script's key owns the project and changes P2P-AI.md on purpose (docs/files/flow-file.md).
                {"base_version": base, "changes": changes, "confirm_flow_change": True})


def runner_env(extra: dict) -> dict:
    """The runner's environment: PATH, SystemRoot, the real profile folders (Codex setup lives there) and extra."""
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "LOCALAPPDATA", "USERPROFILE", "TEMP", "TMP")
           if k in os.environ}
    env.update(extra)
    return env


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--helper", required=True, help="absolute path of p2p-winbox-codex.exe (setup done)")
    ap.add_argument("--keep", action="store_true", help="keep the work folder and logs")
    args = ap.parse_args()
    if os.name != "nt":
        print("this check runs on Windows only", file=sys.stderr)
        return 2
    helper = Path(args.helper)
    if not helper.is_absolute() or helper.name != "p2p-winbox-codex.exe" or not helper.is_file():
        print("--helper must be the absolute path of p2p-winbox-codex.exe", file=sys.stderr)
        return 2
    if shutil.which("go") is None:
        print("the Go toolchain is required", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="codex-windows-e2e-"))
    # SECURITY: the runner's work root must be user-only; a fresh folder under LOCALAPPDATA inherits the profile's
    # ACL (the user, SYSTEM, Administrators), unlike a Python mkdtemp folder (OWNER RIGHTS only).
    run_root = Path(os.environ["LOCALAPPDATA"]) / "P2P-AI" / ("codex-e2e-" + secrets.token_hex(4))
    run_root.mkdir(parents=True)
    procs: list[subprocess.Popen] = []
    logs = []
    c = Checks()
    try:
        built = build("go", None, work)
        if built is None:
            return 2
        gw_bin, node_bin = built
        sb_bin = work / "p2psandbox.exe"
        r = subprocess.run(["go", "build", "-o", str(sb_bin), "./cmd/p2psandbox"], cwd=ROOT / "P2P-AI-Nodes" / "Go",
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr[-2000:], file=sys.stderr)
            return 2
        admin, enroll, signing = (secrets.token_hex(24) for _ in range(3))
        gw_port, node_port, ol_port, sb_port = free_port(), free_port(), free_port(), free_port()
        token_file = work / "enroll.token"
        token_file.write_text(enroll)

        def start(name: str, argv: list[str], env: dict, cwd: Path) -> subprocess.Popen:
            log = open(work / f"{name}.log", "wb")
            logs.append(log)
            p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
            procs.append(p)
            return p

        start("mock-ollama", [sys.executable, str(ROOT / "deploy" / "mock_ollama.py")],
              child_env(work, {"PYTHONPATH": str(ROOT / "P2P-AI-Nodes" / "Python"), "MOCK_OLLAMA_MODELS": MOCK_MODEL,
                               "MOCK_OLLAMA_PORT": str(ol_port), "MOCK_OLLAMA_HOST": "127.0.0.1"}), ROOT / "deploy")
        gw_env = child_env(work, {
            "GATEWAY_LISTEN": f"127.0.0.1:{gw_port}", "GATEWAY_ID": GATEWAY_ID, "GATEWAY_ADMIN_KEY": admin,
            "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_SIGNING_KEY": signing, "GATEWAY_NODE_LISTEN": f"127.0.0.1:{node_port}",
            "GATEWAY_NODE_KEY_FILE": str(work / "gateway-node.key"),
            "GATEWAY_NODE_PUBKEY_FILE": str(work / "gateway_public_key_hex"),
            "GATEWAY_ATTACHMENT_DIR": str(work / "attachments"), "GATEWAY_WORKSPACE_DIR": str(work / "workspaces"),
            # The features this check needs (universal sandbox thread, PR 637): workspace copies, tools, exec for
            # every key, and host runners (a desktop runner reports isolation host-os).
            "GATEWAY_WORKSPACE_SYNC": "true", "GATEWAY_WORKSPACE_TOOLS": "true", "GATEWAY_EXEC": "all",
            "GATEWAY_AGENT_RUNS": "true", "GATEWAY_ACCEPT_HOST_RUNNERS": "true"})
        gw = start("gateway", [str(gw_bin)], gw_env, work)
        gw_url = f"http://127.0.0.1:{gw_port}"
        if not wait_for("gateway health", lambda: http(gw_url + "/health")[0] == 200 or gw.poll() is not None, 30) \
                or gw.poll() is not None:
            print("the gateway did not start; see gateway.log with --keep", file=sys.stderr)
            return 2
        pub = wait_for("gateway public key", lambda: (work / "gateway_public_key_hex").exists()
                       and (work / "gateway_public_key_hex").read_text().strip(), 10)
        if not pub:
            return 2

        # The runner: codex-elevated, loopback listener, user-only work root (its start-up proof runs first).
        sb = start("p2psandbox", [str(sb_bin)], runner_env({
            "P2P_SANDBOX_GATEWAY_ID": GATEWAY_ID, "P2P_SANDBOX_GATEWAY_PUBKEY_FILE": str(work / "gateway_public_key_hex"),
            "P2P_SANDBOX_BACKEND": "codex-elevated", "P2P_SANDBOX_CODEX_HELPER": str(helper),
            "P2P_SANDBOX_WORK_DIR": str(run_root), "P2P_SANDBOX_LISTEN": f"127.0.0.1:{sb_port}"}), work)
        info = wait_for("runner info", lambda: sb.poll() is None and
                        http(f"http://127.0.0.1:{sb_port}/v1/sandbox/info")[1], 180)
        c.check(bool(info) and info.get("backend") == "codex-elevated" and info.get("isolation") == "host-os",
                f"runner: passed its start-up proof, record {(info or {}).get('isolation')}/{(info or {}).get('backend')}")
        if not info:
            return 1

        cfg = {"node_name": "codex-node", "gateway_url": f"http://127.0.0.1:{node_port}", "gateway_id": GATEWAY_ID,
               "gateway_public_key_hex": pub, "identity_key_file": str(work / "codex-node.key"),
               "enroll_token_file": str(token_file), "ollama_url": f"http://127.0.0.1:{ol_port}",
               "heartbeat_interval_s": 1, "status_listen": f"127.0.0.1:{free_port()}",
               "hardware": {"cpu_cores": 4, "ram_gb": 16}, "allowed_models": [MOCK_MODEL],
               "workspace_root": str(work / "node-ws"), "sandbox_addr": f"127.0.0.1:{sb_port}"}
        (work / "node-ws").mkdir()
        cfg_path = work / "codex-node.json"
        cfg_path.write_text(json.dumps(cfg))
        argv, env = node_command("go", node_bin, work, cfg_path)
        start("node", argv, env, work)

        def attached():
            # The admin list does not show the sandbox record; the sync answer below proves the gateway read it.
            _, body = http(gw_url + "/v1/admin/nodes/attached", key=admin)
            for n in (body or {}).get("nodes") or []:
                if str(n.get("node_name", "")).startswith("codex-node") and n.get("capabilities_received"):
                    return n
            return None
        node = wait_for("node attached with capabilities", attached, 120)
        c.check(bool(node), "gateway: the node (sandbox_addr to the runner) is attached and sent capabilities")
        if not node:
            return 1

        st, kb = http(gw_url + "/v1/admin/keys", "POST", admin, body={"name": "owner"})
        key = (kb or {}).get("key", "")
        st, pj = http(gw_url + "/v1/projects", "POST", key, body={"name": "Win"})
        pid = (pj or {}).get("id", "")
        if not key or not pid:
            print(f"could not create the key or project ({st})", file=sys.stderr)
            return 2
        st, cm = commit(gw_url, key, pid, 0, {"a.txt": FILE_TEXT.encode(), "P2P-AI.md": flow_file(["codex-elevated"])})
        c.check(st in (200, 201), f"project: files and flow file committed ({st})")
        version = int((http(f"{gw_url}/v1/projects/{pid}", key=key)[1] or {}).get("version") or 1)

        # The gateway confirms a new runner with a probe job first (a few seconds through the Codex sandbox);
        # until then a sync answers 503 "still being probed", which is retried here, not a failure.
        deadline = time.monotonic() + 120
        while True:
            st, sy = http(f"{gw_url}/v1/projects/{pid}/workspace/sync", "POST", key, 30, {"os": "windows"})
            if not (st == 503 and "still being probed" in json.dumps(sy)) or time.monotonic() > deadline:
                break
            time.sleep(3)
        c.check(st == 202 and (sy or {}).get("backend") == "codex-elevated",
                f"sync: Windows copy placed on codex-elevated ({st} {json.dumps(sy)[:200]})")
        ready = wait_for("copy ready", lambda: (http(f"{gw_url}/v1/projects/{pid}/workspace/sync?os=windows",
                                                     key=key)[1] or {}).get("state") == "ready", 120)
        c.check(bool(ready), "sync: the Windows copy is ready")

        tool = f"{gw_url}/v1/projects/{pid}/workspace/tools/windows.exec.run_command"
        st, out = http(tool, "POST", key, 180, {"arguments": {"argv": ["cmd.exe", "/d", "/c", "type a.txt"]}})
        c.check(st == 200 and FILE_TEXT in json.dumps(out), f"tool: run_command read a.txt inside the copy ({st})")
        print("  run_command answer:", json.dumps(out)[:400])
        st, out = http(tool, "POST", key, 180, {"arguments": {"argv": ["whoami.exe"]}})
        me = subprocess.run(["whoami.exe"], capture_output=True, text=True).stdout.strip().lower()
        text = json.dumps(out).lower()
        c.check(st == 200 and "codexsandbox" in text and me not in text,
                f"tool: the command ran as the Codex sandbox account, not as this user ({st})")

        _, cp = http(f"{gw_url}/v1/projects/{pid}/copies", key=key)
        c.check("codex-elevated" in json.dumps(cp), "copies: the Windows copy names backend codex-elevated")

        # Negative: a flow that allows only the VM must not fall back to this runner.
        st, _ = commit(gw_url, key, pid, version, {"P2P-AI.md": flow_file(["vm"])})
        st2, sy2 = http(f"{gw_url}/v1/projects/{pid}/workspace/sync", "POST", key, 30, {"os": "windows"})
        c.check(st2 == 503 and "no_capacity" in json.dumps(sy2) and "still being probed" not in json.dumps(sy2),
                f"flow [vm] only: no_capacity, no fallback to codex-elevated ({st2})")
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        for log in logs:
            log.close()
        if args.keep:
            print(f"kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(run_root, ignore_errors=True)
    print(f"summary: {c.passed} passed, {c.failed} failed")
    return 0 if c.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
