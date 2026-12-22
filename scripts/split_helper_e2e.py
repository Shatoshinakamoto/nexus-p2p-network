#!/usr/bin/env python3
"""split_helper_e2e.py -- end-to-end test of the split helper, p2psplit (docs/commands/p2psplit.md).

Purpose:
    Tests what the desktop app's "Split a big model across my GPUs" checkbox does: `p2psplit init` prepares a
    setup folder (CA, certificates, seeds, the gateway's pipelines file), the gateway signs a plan for each
    request, and `p2psplit run` keeps the tail stage and the p2pshard head node running. Two modes:

    native   Builds a stand-in setup folder (.env, secrets/, tls/ like setup.sh makes them), runs the Go gateway
             natively over HTTPS with the helper's pipelines file and CA (SSL_CERT_DIR, as compose.split.yml does),
             then p2psplit run. Needs host.docker.internal to resolve to the helper's listen address (an
             /etc/hosts line in a test container). Used in the cloud.
    compose  Uses a real deploy/volunteer setup that setup.sh made with --split-model (the gateway in its
             container). Only runs p2psplit run and the checks. Used on the maintainer PC with Docker Desktop.

    Checks: the helper becomes ready, a non-streamed and a streamed answer through the gateway with the same greedy
    text, the gateway's audit line per plan (native mode), owner-only state files (POSIX), no private key in the
    gateway-facing folder, name constraints on the helper's CA, and that stopping the helper stops both stages.

Usage:
    python3 scripts/split_helper_e2e.py native --p2psplit BIN --gateway BIN --bin DIR --model FILE.gguf \
        [--split K] [--backend cpu|vulkan] [--head-gpu I] [--tail-gpu J] [--tokens N] [--out DIR] [--keep]
    python3 scripts/split_helper_e2e.py compose --p2psplit BIN --bin DIR --setup DEPLOY_VOLUNTEER_DIR \
        [--tokens N] [--out DIR]
    Exit 0 when every check passed, 1 when one failed, 2 on a setup problem.

Inputs and trust boundaries:
    Command-line paths (operator input, checked to exist). In native mode every key and token is made per run in a
    private temporary folder and removed at the end (unless --keep). In compose mode the script reads the setup's
    admin key to call its gateway and never prints it.

Security controls:
    CWE-798 (disposable keys from the OS CSPRNG in native mode), CWE-732 (umask 077), CWE-78 (argument lists, no
    shell), CWE-532 (keys never printed; the copied logs hold none), CWE-295 (the gateway is called over HTTPS with
    the setup's CA pinned, in both modes), CWE-400 (timeouts everywhere).

Dependencies:
    Python 3.10+ standard library and the OpenSSL command-line tool (native mode, for the stand-in gateway's
    certificate and to read the helper CA's name constraints).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

GATEWAY_ID = "gw-helper-e2e"
PROMPT = "The capital of France is"
WIN = os.name == "nt"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write(path: Path, data: str, mode: int) -> None:
    """Create path with mode and write data (CWE-732)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), mode)
    with os.fdopen(fd, "w", newline="\n") as f:
        f.write(data)
    os.chmod(path, mode)


def openssl(cwd: Path, *args: str) -> None:
    r = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True, timeout=60, check=False)
    if r.returncode:
        raise SystemExit(f"setup: openssl {args[0]} failed: {(r.stderr.strip().splitlines() or ['?'])[-1]}")


def https(method: str, url: str, ca: Path, body: bytes | None = None, headers: dict | None = None,
          timeout: float = 30) -> tuple[int, bytes]:
    """One HTTPS call with the setup CA pinned (CWE-295). Returns (status, body); status 0 when unreachable."""
    ctx = ssl.create_default_context(cafile=str(ca))
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError):
        return 0, b""


def wait_for(fn, timeout: float, step: float = 0.5) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(step)
    return False


class Checks:
    def __init__(self) -> None:
        self.passed = self.failed = 0
        self.lines: list[str] = []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        line = ("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f": {detail}")
        print(line, flush=True)
        self.lines.append(line)
        if ok:
            self.passed += 1
        else:
            self.failed += 1
        return ok


def flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)


def make_stand_in_setup(setup: Path, work: Path, api_port: int) -> dict:
    """Writes what setup.sh writes that the helper reads: .env, secrets/ (0644 in a 0700 folder) and tls/."""
    setup.mkdir(mode=0o700)
    write(setup / ".env", f"P2P_GATEWAY_ID={GATEWAY_ID}\nGATEWAY_API_PORT={api_port}\n", 0o644)
    (setup / "secrets").mkdir(mode=0o700)
    sec = {"admin_key": secrets.token_hex(24), "enroll_token": secrets.token_hex(24), "signing_key": secrets.token_hex(32)}
    for k, v in sec.items():
        write(setup / "secrets" / k, v, 0o644)
    (setup / "tls" / "ca").mkdir(parents=True, mode=0o700)
    ca = work / "gw-ca"
    ca.mkdir(mode=0o700)
    openssl(ca, "req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-keyout", "ca.key", "-out", "ca.pem", "-days", "1", "-sha256", "-subj", "/CN=helper e2e setup CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign")
    openssl(ca, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-keyout", "tls.key", "-out", "tls.csr", "-subj", "/CN=gateway")
    (ca / "ext").write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n")
    openssl(ca, "x509", "-req", "-in", "tls.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1", "-sha256",
            "-set_serial", "0x" + secrets.token_hex(16), "-extfile", "ext", "-out", "tls.crt")
    shutil.copyfile(ca / "ca.pem", setup / "tls" / "ca" / "ca.pem")
    (ca / "ca.key").unlink()
    sec["tls_cert"], sec["tls_key"] = str(ca / "tls.crt"), str(ca / "tls.key")
    return sec


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("mode", choices=["native", "compose"])
    ap.add_argument("--p2psplit", type=Path, required=True)
    ap.add_argument("--bin", type=Path, required=True, help="folder with p2pshard, p2p_stage_head, p2p_stage_worker")
    ap.add_argument("--gateway", type=Path, help="native mode: the Go gateway binary")
    ap.add_argument("--model", type=Path, help="native mode: the GGUF file")
    ap.add_argument("--setup", type=Path, help="compose mode: the deploy/volunteer folder setup.sh used")
    ap.add_argument("--split", type=int, default=0)
    ap.add_argument("--backend", default="cpu", choices=["cpu", "vulkan", "rocm", "hip", "cuda", "metal"])
    ap.add_argument("--head-gpu", type=int, default=0)
    ap.add_argument("--tail-gpu", type=int, default=0)
    ap.add_argument("--tokens", type=int, default=12)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--keep", action="store_true", help="native mode: keep the work folder (debugging only)")
    a = ap.parse_args()
    if not a.p2psplit.is_file() or not a.bin.is_dir():
        print("setup: --p2psplit must be a file and --bin a folder", file=sys.stderr)
        return 2
    if a.mode == "native" and not (a.gateway and a.gateway.is_file() and a.model and a.model.is_file()):
        print("setup: native mode needs --gateway and --model", file=sys.stderr)
        return 2
    if a.mode == "compose" and not (a.setup and (a.setup / ".env").is_file() and (a.setup / "split" / "state.json").is_file()):
        print("setup: compose mode needs --setup with a setup made by setup.sh --split-model", file=sys.stderr)
        return 2
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="split-helper-e2e-"))
    procs: list[subprocess.Popen] = []
    logs: dict[str, Path] = {}
    c = Checks()
    timings: dict[str, float] = {}
    helper_out: list[str] = []
    state: dict = {}
    try:
        env = dict(os.environ)
        env["P2PSPLIT_TEST_ALLOW_ROOT"] = env["P2PSHARD_TEST_ALLOW_ROOT"] = "1" if not WIN and os.geteuid() == 0 else ""
        if a.mode == "native":
            api_port = free_port()
            setup = work / "setup"
            sec = make_stand_in_setup(setup, work, api_port)
            listen_port, tail_port = free_port(), free_port()
            try:
                resolved = socket.gethostbyname("host.docker.internal")
            except OSError:
                resolved = ""
            if resolved != "127.0.0.1":
                print("setup: native mode needs host.docker.internal to resolve to 127.0.0.1 "
                      f"(got {resolved or 'nothing'}); add it to the hosts file of a test machine", file=sys.stderr)
                return 2
            argv = [str(a.p2psplit), "init", "--setup", str(setup), "--model", str(a.model), "--backend", a.backend,
                    "--head-gpu", str(a.head_gpu), "--tail-gpu", str(a.tail_gpu), "--n-ctx", "2048",
                    "--max-new-tokens", str(a.tokens), "--listen", f"127.0.0.1:{listen_port}",
                    "--tail-port", str(tail_port)]
            if a.split:
                argv += ["--split", str(a.split)]
            t0 = time.monotonic()
            r = subprocess.run(argv, capture_output=True, text=True, timeout=1800, env=env, check=False)
            timings["init_s"] = round(time.monotonic() - t0, 1)
            c.check("p2psplit init succeeds", r.returncode == 0, (r.stderr or r.stdout)[-300:])
            if r.returncode:
                return 1
            print(r.stdout.strip(), flush=True)
            gwenv = dict(os.environ)
            gwenv.update({"GATEWAY_LISTEN": f"127.0.0.1:{api_port}", "GATEWAY_ID": GATEWAY_ID,
                          "GATEWAY_ADMIN_KEY": sec["admin_key"], "GATEWAY_ENROLL_TOKEN": sec["enroll_token"],
                          "GATEWAY_SIGNING_KEY": sec["signing_key"], "GATEWAY_TLS_CERT": sec["tls_cert"],
                          "GATEWAY_TLS_KEY": sec["tls_key"], "GATEWAY_PLAN_KEY_FILE": str(work / "plan.key"),
                          "GATEWAY_SHARDED_PIPELINES_FILE": str(setup / "split-gateway" / "pipelines.json"),
                          # What compose.split.yml sets: the helper's CA joins the gateway's trust store.
                          "SSL_CERT_DIR": str(setup / "split-gateway" / "ca"),
                          "GATEWAY_P2P_ONLY": "true", "GATEWAY_ALLOW_PRIVATE_NODES": "false",
                          # As in compose.split.yml: the head node is the one private address the gateway may call.
                          "GATEWAY_NODE_PRIVATE_HOSTS": f"host.docker.internal:{listen_port}",
                          "GATEWAY_LOG_FORMAT": "json", "GATEWAY_NODE_TIMEOUT_SEC": "1200",
                          "GATEWAY_ATTACHMENT_DIR": str(work / "att"), "GATEWAY_WORKSPACE_DIR": str(work / "ws")})
            logs["gateway"] = work / "gateway.log"
            with open(logs["gateway"], "wb") as f:
                procs.append(subprocess.Popen([str(a.gateway)], cwd=work, env=gwenv, stdin=subprocess.DEVNULL,
                                              stdout=f, stderr=subprocess.STDOUT, creationflags=flags()))
            ca = setup / "tls" / "ca" / "ca.pem"
            gw_url = f"https://127.0.0.1:{api_port}"
            if not wait_for(lambda: https("GET", gw_url + "/health", ca)[0] == 200 or procs[0].poll() is not None, 30) \
                    or procs[0].poll() is not None:
                print("setup: the gateway did not start:\n" + logs["gateway"].read_text(errors="replace")[-1500:],
                      file=sys.stderr)
                return 2
            admin = sec["admin_key"]
        else:
            setup = a.setup.resolve()
            ca = setup / "tls" / "ca" / "ca.pem"
            env_text = (setup / ".env").read_text(errors="replace")
            m = re.search(r"^GATEWAY_API_PORT=(\d+)", env_text, re.M)
            gw_url = f"https://127.0.0.1:{m.group(1) if m else 8080}"
            admin = (setup / "secrets" / "admin_key").read_text().strip()
        state = json.loads((setup / "split" / "state.json").read_text())

        # The helper itself, as the desktop app runs it.
        logs["p2psplit"] = work / "p2psplit.log"
        hf = open(logs["p2psplit"], "wb")
        helper = subprocess.Popen([str(a.p2psplit), "run", "--setup", str(setup), "--bin", str(a.bin)], cwd=work,
                                  env=env, stdin=subprocess.DEVNULL, stdout=hf, stderr=subprocess.STDOUT,
                                  creationflags=flags())
        hf.close()
        procs.append(helper)
        t1 = time.monotonic()
        ready = wait_for(lambda: helper.poll() is not None or "p2psplit: ready" in logs["p2psplit"].read_text(errors="replace"), 2400)
        timings["helper_ready_s"] = round(time.monotonic() - t1, 1)
        c.check("p2psplit run becomes ready (tail loaded, head registered)", ready and helper.poll() is None,
                logs["p2psplit"].read_text(errors="replace")[-400:])
        if helper.poll() is not None:
            return 1

        hdr = {"Authorization": "Bearer " + admin, "Content-Type": "application/json"}
        chat = {"model": state["model_name"], "messages": [{"role": "user", "content": PROMPT}], "stream": False,
                "options": {"num_predict": a.tokens}}
        t2 = time.monotonic()
        st, raw = https("POST", gw_url + "/api/chat", ca, json.dumps(chat).encode(), hdr, timeout=1800)
        timings["first_answer_s"] = round(time.monotonic() - t2, 1)
        ans = json.loads(raw) if st == 200 else {}
        text1 = (ans.get("message") or {}).get("content", "") if isinstance(ans, dict) else ""
        c.check("non-streamed /api/chat through the gateway answers 200 with text", st == 200 and bool(text1.strip()),
                f"status {st}: {raw[:300]!r}")
        if isinstance(ans, dict) and ans.get("eval_count") and ans.get("eval_duration"):
            timings["eval_tok_s"] = round(ans["eval_count"] / (ans["eval_duration"] / 1e9), 2)
        chat["stream"] = True
        t3 = time.monotonic()
        st, raw = https("POST", gw_url + "/api/chat", ca, json.dumps(chat).encode(), hdr, timeout=1800)
        timings["second_answer_s"] = round(time.monotonic() - t3, 1)
        parts, done = [], False
        for line in raw.decode("utf-8", "replace").splitlines():
            try:
                o = json.loads(line)
            except ValueError:
                continue
            parts.append((o.get("message") or {}).get("content", ""))
            done = done or o.get("done") is True
        text2 = "".join(parts)
        c.check("streamed /api/chat answers 200 with a done line and the same greedy text",
                st == 200 and done and text1 == text2, f"status {st}: {text1[:60]!r} vs {text2[:60]!r}")
        # Resident head: p2pshard loaded the head's layers once, before it registered, and both answers used them.
        slog_path = (a.setup or work / "setup") / "split" / "logs" / "p2pshard.log"
        slog = slog_path.read_text(errors="replace") if slog_path.exists() else ""
        reg_at, load_at = slog.find("registered with the gateway"), slog.find("loading the head's layers")
        c.check("the head loaded its layers once, before registering, and stayed loaded for both answers",
                slog.count("resident head ready") == 1 and 0 <= load_at < reg_at,
                f"ready lines {slog.count('resident head ready')}")
        if a.mode == "native":
            glog = logs["gateway"].read_text(errors="replace")
            c.check("the gateway logged a signed plan per request", glog.count("plan signed for request") == 2)

        sdir = setup / "split"
        if not WIN:
            bad = [p.name for p in sdir.rglob("*") if p.is_file() and stat.S_IMODE(p.stat().st_mode) & 0o077]
            c.check("the helper's state folder is 0700 and every file in it 0600",
                    stat.S_IMODE(sdir.stat().st_mode) == 0o700 and not bad, ", ".join(bad))
        leaked = [p.name for p in (setup / "split-gateway").rglob("*") if p.is_file() and b"PRIVATE KEY" in p.read_bytes()]
        c.check("no private key in the gateway-facing folder", not leaked, ", ".join(leaked))
        if shutil.which("openssl"):
            r = subprocess.run(["openssl", "x509", "-noout", "-text", "-in", str(sdir / "ca.pem")], capture_output=True,
                               text=True, timeout=30, check=False)
            c.check("the helper CA is name-constrained to host.docker.internal and its trust domain",
                    "Name Constraints: critical" in r.stdout and "host.docker.internal" in r.stdout
                    and "p2p-split.local" in r.stdout, r.stderr[-200:])

        # Stopping the helper stops both stages (the desktop app's Stop button, or the app closing).
        # POSIX: SIGTERM, a clean stop. Windows: TerminateProcess, as when the desktop app ends; the helper's job
        # object then ends both stages.
        helper.terminate()
        try:
            helper.wait(timeout=40)
        except subprocess.TimeoutExpired:
            helper.kill()

        def port_closed(port: int) -> bool:
            with socket.socket() as s:
                s.settimeout(1)
                return s.connect_ex(("127.0.0.1", port)) != 0

        listen_port = int(state["listen"].rsplit(":", 1)[1])
        c.check("stopping p2psplit stops the tail and the head node",
                wait_for(lambda: port_closed(state["tail_port"]) and port_closed(listen_port), 30))
        print(f"answer: {text1!r}", flush=True)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
        if a.out:
            a.out.mkdir(parents=True, exist_ok=True)
            for name, path in logs.items():
                if path.exists():
                    shutil.copyfile(path, a.out / f"{name}.log")
            sl = (a.setup or work / "setup") / "split" / "logs"
            for n in ("tail.log", "p2pshard.log"):
                if (sl / n).exists():
                    shutil.copyfile(sl / n, a.out / n)
            (a.out / "results.json").write_text(json.dumps(
                {"mode": a.mode, "passed": c.passed, "failed": c.failed, "checks": c.lines, "timings": timings,
                 "model_sha256": state.get("model_sha256"), "split": f"{state.get('split')}:{state.get('layers')}",
                 "backend": state.get("backend"), "head_gpu": state.get("head_gpu"), "tail_gpu": state.get("tail_gpu")},
                indent=2) + "\n")
        if a.keep:
            print(f"work folder kept: {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)
    print(f"split helper e2e: {c.passed} passed, {c.failed} failed", flush=True)
    return 0 if c.failed == 0 and c.passed > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
