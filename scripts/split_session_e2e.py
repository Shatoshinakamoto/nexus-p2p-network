#!/usr/bin/env python3
"""split_session_e2e.py -- end-to-end test of split sessions started by the gateway (docs/features/split-sessions.md).

Purpose:
    Runs the whole S5 path on one host with real binaries and a real model, no containers:
    a client calls the Go gateway's /api/chat for a split model; the gateway signs a fresh one-time plan and sends
    the request to the p2pshard head node; p2pshard runs p2p_stage_head with that plan; the head runs the first
    layers and talks to a long-running p2p_stage_worker tail over mutual TLS for the rest. Works on Linux and on
    Windows (native binaries, for example the PC's two GPUs through Vulkan).

    Checks: a non-streamed and a streamed answer through the gateway, the same greedy text both times (every
    request is a fresh plan, so this also shows plans are single use without breaking the next request), the
    gateway's audit line for each signed plan, and that p2pshard refuses an unsigned request.

    With --second-split the model runs on THREE machines' worth of processes (head, middle, tail) plus a spare tail:
    the same checks, then the gateway's redundant samples on the spare (GATEWAY_SHARD_SAMPLE_SHARE), a head that is
    killed in the middle of an answer and resumes it from its sealed checkpoint, and a failover to the spare after
    the tail is gone.

Usage:
    python3 scripts/split_session_e2e.py --gateway BIN --p2pshard BIN --head BIN --worker BIN \
        --model MODEL.gguf --layers 24 --split 12 [--second-split 18] [--activation-codec f16] [--backend cpu|vulkan] [--head-gpu 0] [--tail-gpu 0] \
        [--model-sha256 HEX] [--tokens 12] [--out DIR] [--keep]
    Exit 0 when every check passed, 1 when one failed, 2 on a setup problem.

Inputs and trust boundaries:
    Command-line paths (operator input, checked to exist). Every key, certificate, token and seed is created per
    run in a private temporary directory and removed at the end (unless --keep). The gateway, p2pshard and the
    stage binaries are the code under test; their answers are parsed, never executed.

Security controls:
    CWE-798 (no key material in the repository: a disposable CA, seeds and tokens per run, CSPRNG via secrets),
    CWE-732 (umask 077, private files 0600; the CA key is deleted as soon as the node certificates exist),
    CWE-78 (every subprocess is an argument list, no shell), CWE-532 (keys and tokens never printed; the logs
    written to --out are the binaries' own sanitized logs and hold no secrets), CWE-400 (timeouts everywhere).
    SECURITY-WARNING: INSECURE - DEV ONLY: the gateway and p2pshard talk plain HTTP on 127.0.0.1 only; the two
    stages always use mTLS. This is test tooling, not a deployment recipe.

Dependencies:
    Python 3.10+ standard library and the OpenSSL command-line tool (on Windows, MSYS2's openssl).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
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
import urllib.error
import urllib.request
from pathlib import Path

GATEWAY_ID = "gw-split-e2e"
HEAD_ID = "split-head"
TAIL_ID = "split-tail"
MIDDLE_ID = "split-middle"
SPARE_ID = "split-spare"
HEAD_NODE = "shard-head-e2e"
TRUST_DOMAIN = "p2p-ai-split.test"
MODEL_NAME = "split-e2e-model"
PROMPT = "The capital of France is"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_private(path: Path, data: str | bytes, mode: int = 0o600) -> None:
    """Create path with mode (never wider) and write data. SECURITY: CWE-732."""
    b = data.encode() if isinstance(data, str) else data
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), mode)
    with os.fdopen(fd, "wb") as f:
        f.write(b)
    os.chmod(path, mode)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def openssl(cwd: Path, *args: str) -> None:
    r = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True, timeout=60, check=False)
    if r.returncode:
        raise SystemExit(f"setup: openssl {args[0]} failed: {(r.stderr.strip().splitlines() or ['?'])[-1]}")


def make_pki(work: Path, nodes: tuple[str, ...]) -> None:
    """Disposable P-256 CA and one certificate per stage (URI SAN = SPIFFE peer id, IP SAN 127.0.0.1)."""
    ca = work / "ca-tmp"
    ca.mkdir(mode=0o700)
    openssl(ca, "req", "-x509", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
            "-keyout", "ca.key", "-out", "ca.pem", "-days", "1", "-sha256", "-subj", "/CN=split e2e CA (disposable)",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for node in nodes:
        openssl(ca, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc",
                "-keyout", f"{node}.key", "-out", f"{node}.csr", "-subj", f"/CN={node}")
        (ca / f"{node}.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                        "extendedKeyUsage=serverAuth,clientAuth\n"
                                        f"subjectAltName=IP:127.0.0.1,URI:spiffe://{TRUST_DOMAIN}/peer/{node}\n")
        openssl(ca, "x509", "-req", "-in", f"{node}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", "0x" + secrets.token_hex(16), "-days", "1", "-sha256", "-extfile", f"{node}.ext",
                "-out", f"{node}.pem")
        write_private(work / f"{node}.key", (ca / f"{node}.key").read_bytes())
        write_private(work / f"{node}.pem", (ca / f"{node}.pem").read_bytes(), 0o644)
    write_private(work / "ca.pem", (ca / "ca.pem").read_bytes(), 0o644)
    shutil.rmtree(ca)  # SECURITY: the CA key is gone; no further certificates for this run (CWE-798)


def http(method: str, url: str, body: bytes | None = None, headers: dict | None = None, timeout: float = 30):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(8 << 20)
    except urllib.error.HTTPError as e:
        return e.code, e.read(1 << 20)
    except OSError:
        return 0, b""


def wait_for(what: str, fn, timeout: float) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if fn():
            return True
        time.sleep(0.5)
    print(f"setup: timed out waiting for {what}", file=sys.stderr)
    return False


class Checks:
    def __init__(self) -> None:
        self.passed, self.failed, self.lines = 0, 0, []

    def check(self, name: str, ok: bool, detail: str = "") -> bool:
        line = ("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else ": " + detail)
        print(line, flush=True)
        self.lines.append(line)
        if ok:
            self.passed += 1
        else:
            self.failed += 1
        return ok


def chain_checks(a, c: Checks, work: Path, logs, start, http_json, ask, metrics, model, stages, common, digest,
                 first_port: int, tail: subprocess.Popen, wire: list[str]) -> None:
    """Three-stage extras: redundant samples on the spare, a resumed answer, a failover to the spare."""
    def count(result: str) -> int:
        m = re.search(r'p2p_gateway_shard_checks_total\{kind="sample",result="' + result + r'"\} (\d+)', metrics())
        return int(m.group(1)) if m else -1

    # Each answer is sampled with chance one half; 14 answers without a sample happen once in 16,000 runs.
    for _ in range(14):
        ask()
        if wait_for("a redundant sample", lambda: count("identical") + count("mismatch") > 0, 2):
            break
    c.check("a redundant sample ran on the spare machine", count("done") > 0 and
            "event=session_ok" in logs["spare"].read_text(errors="replace"))
    c.check("both pipelines gave the same text", count("identical") > 0 and count("mismatch") == 0)

    def plan(name: str, tail_id: str) -> Path:
        st, raw = http_json({"model": model, "stages": stages(tail_id), "ttl_s": 600})
        p = work / f"{name}.plan"
        write_private(p, json.loads(raw)["plan_b64"] if st in (200, 201) else "")
        return p

    prompt = work / "prompt.txt"
    write_private(prompt, PROMPT)
    write_private(work / "ckpt.key", secrets.token_hex(32))

    def head(name: str, out: Path, *extra: str) -> tuple[subprocess.Popen, Path]:
        p = start(name, [str(a.head), "--connect", f"127.0.0.1:{first_port}", *common, *wire,
                         "--cert", str(work / f"{HEAD_ID}.pem"), "--key", str(work / f"{HEAD_ID}.key"),
                         "--peer-id", HEAD_ID, "--identity-seed", str(work / f"{HEAD_ID}.seed"),
                         "--trust", str(work / f"{HEAD_ID}.trust"), "--model", str(a.model), "--model-sha256", digest,
                         "--n-ctx", str(a.n_ctx), "--backend", a.backend, "--gpu-device", str(a.head_gpu),
                         "--activation-codec", a.activation_codec, "--max-new-tokens", "48", *extra], None, out)
        return p, logs[name]

    def answer(log: Path) -> str:
        return log.read_text(errors="replace")

    out = {n: work / f"{n}.answer" for n in ("whole", "killed", "resumed", "moved")}
    p, log = head("head-whole", out["whole"], "--plan", str(plan("whole", TAIL_ID)), "--prompt-file", str(prompt))
    p.wait(timeout=600)
    whole = out["whole"].read_text()
    c.check("a direct three-stage run answers", p.returncode == 0 and whole != "", answer(log)[-300:])
    ck = ["--checkpoint", str(work / "s.ckpt"), "--checkpoint-key", str(work / "ckpt.key"), "--checkpoint-every", "1"]
    p, log = head("head-killed", out["killed"], "--plan", str(plan("killed", TAIL_ID)), "--prompt-file", str(prompt), *ck)
    wait_for("the first checkpoint", lambda: (work / "s.ckpt").exists() or p.poll() is not None, 300)
    p.kill()
    p.wait(timeout=30)
    c.check("the head was killed in the middle of its answer", (work / "s.ckpt").exists() and p.returncode != 0)
    c.check("the checkpoint file does not show the prompt", PROMPT.encode() not in (work / "s.ckpt").read_bytes())
    p, log = head("head-resumed", out["resumed"], "--plan", str(plan("resumed", TAIL_ID)), "--resume", "on", "--replay", "exact", *ck)
    p.wait(timeout=600)
    c.check("the resumed answer equals the whole one", p.returncode == 0 and whole != "" and
            out["resumed"].read_text() == whole, answer(log)[-300:])
    tail.terminate()
    tail.wait(timeout=30)
    p, log = head("head-moved", out["moved"], "--plan", str(plan("lost", TAIL_ID)), "--failover-plan", str(plan("moved", SPARE_ID)),
                  "--prompt-file", str(prompt))
    p.wait(timeout=600)
    c.check("with the tail gone the answer moves to the spare and is the same", p.returncode == 0 and whole != "" and
            out["moved"].read_text() == whole, answer(log)[-300:])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    for b in ("gateway", "p2pshard", "head", "worker", "model"):
        ap.add_argument("--" + b, required=True, type=Path)
    ap.add_argument("--layers", type=int, required=True, help="the model's transformer layer count")
    ap.add_argument("--split", type=int, required=True, help="first tail layer (head runs [0, split))")
    ap.add_argument("--second-split", type=int, default=0,
                    help="first layer of the third stage; the middle stage runs [split, second-split) (0 = two stages)")
    ap.add_argument("--activation-codec", default="none", choices=["none", "lz4", "zstd", "adaptive", "f16"])
    ap.add_argument("--backend", default="cpu", choices=["cpu", "vulkan", "rocm", "hip", "cuda", "metal"])
    ap.add_argument("--head-gpu", type=int, default=0)
    ap.add_argument("--tail-gpu", type=int, default=0)
    ap.add_argument("--model-sha256", default="")
    ap.add_argument("--tokens", type=int, default=12)
    ap.add_argument("--n-ctx", type=int, default=2048)
    ap.add_argument("--out", type=Path, help="directory for results.json and the sanitized logs")
    ap.add_argument("--keep", action="store_true", help="keep the private work directory (debugging only)")
    a = ap.parse_args()
    for b in ("gateway", "p2pshard", "head", "worker", "model"):
        if not getattr(a, b).is_file():
            print(f"setup: --{b} {getattr(a, b)} is not a file", file=sys.stderr)
            return 2
    if not (0 < a.split < a.layers <= 4096) or not (1 <= a.tokens <= 512):
        print("setup: need 0 < --split < --layers and 1 <= --tokens <= 512", file=sys.stderr)
        return 2
    if a.second_split and not a.split < a.second_split < a.layers:
        print("setup: need --split < --second-split < --layers", file=sys.stderr)
        return 2
    chain = a.second_split > 0
    nodes = (HEAD_ID, MIDDLE_ID, TAIL_ID, SPARE_ID) if chain else (HEAD_ID, TAIL_ID)
    tail_begin = a.second_split or a.split
    os.umask(0o077)
    digest = a.model_sha256.lower() or sha256_file(a.model)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        print("setup: --model-sha256 must be 64 hex characters", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="split-e2e-"))
    procs: list[subprocess.Popen] = []
    logs: dict[str, Path] = {}
    c = Checks()
    timings: dict[str, float] = {}
    try:
        make_pki(work, nodes)
        for node in nodes:
            write_private(work / f"{node}.seed", secrets.token_hex(32) + "\n")
        pubs = {}
        for node in nodes:
            r = subprocess.run([str(a.worker), "--print-public-key", str(work / f"{node}.seed")],
                               capture_output=True, text=True, timeout=30, check=False)
            if r.returncode or not re.fullmatch(r"[0-9a-f]{64}", r.stdout.strip()):
                print("setup: --print-public-key failed: " + r.stderr.strip()[-300:], file=sys.stderr)
                return 2
            pubs[node] = r.stdout.strip()
        admin, enroll, signing = secrets.token_hex(24), secrets.token_hex(24), secrets.token_hex(32)
        metrics = secrets.token_hex(24)
        write_private(work / "enroll.token", enroll)
        write_private(work / "signing.key", signing)
        gw_port, shard_port = free_port(), free_port()
        ports = {n: free_port() for n in nodes[1:]}
        def stages(tail_id: str) -> list[dict]:
            cut = [0, a.split, *([a.second_split] if chain else []), a.layers]
            ids = [HEAD_ID, *([MIDDLE_ID] if chain else []), tail_id]
            return [{"peer_id": p, "device_index": 0, "layer_begin": cut[i], "layer_end": cut[i + 1]} for i, p in enumerate(ids)]

        model = {"name": MODEL_NAME, "digest": digest, "layer_count": a.layers}
        pipeline = {"head_node": HEAD_NODE, "ttl_s": 600, "model": model, "stages": stages(TAIL_ID)}
        if chain:
            pipeline["check_stages"] = stages(SPARE_ID)
        pipelines = {"pipelines": [pipeline]}
        write_private(work / "pipelines.json", json.dumps(pipelines, indent=2), 0o644)

        def start(name: str, argv: list[str], env: dict | None = None, out: Path | None = None) -> subprocess.Popen:
            logs[name] = work / f"{name}.log"
            f = open(logs[name], "wb")
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)
            # out: keep standard output (an answer) apart from the log.
            o = open(out, "wb") if out else f
            p = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=o,
                                 stderr=f if out else subprocess.STDOUT, creationflags=flags)
            o.close()
            f.close()
            procs.append(p)
            return p

        env = dict(os.environ)
        env.update({"GATEWAY_LISTEN": f"127.0.0.1:{gw_port}", "GATEWAY_ID": GATEWAY_ID, "GATEWAY_ADMIN_KEY": admin,
                    "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_SIGNING_KEY": signing,
                    "GATEWAY_PLAN_KEY_FILE": str(work / "plan-signing.key"),
                    "GATEWAY_SHARDED_PIPELINES_FILE": str(work / "pipelines.json"),
                    "GATEWAY_P2P_ONLY": "true", "GATEWAY_ALLOW_INSECURE_HTTP": "true",
                    "GATEWAY_ALLOW_PRIVATE_NODES": "true", "GATEWAY_LOG_FORMAT": "json",
                    "GATEWAY_NODE_TIMEOUT_SEC": "1200", "GATEWAY_METRICS_TOKEN": metrics,
                    "GATEWAY_SHARD_SAMPLE_SHARE": "0.5" if chain else "0",
                    "GATEWAY_ATTACHMENT_DIR": str(work / "attachments"), "GATEWAY_WORKSPACE_DIR": str(work / "workspaces")})
        gw = start("gateway", [str(a.gateway)], env)
        gw_url = f"http://127.0.0.1:{gw_port}"
        if not wait_for("gateway", lambda: http("GET", gw_url + "/health")[0] == 200 or gw.poll() is not None, 30) \
                or gw.poll() is not None:
            print("setup: the gateway did not start:\n" + logs["gateway"].read_text(errors="replace")[-1500:], file=sys.stderr)
            return 2
        st, raw = http("GET", gw_url + "/v1/admin/plans/key", headers={"Authorization": "Bearer " + admin})
        key = json.loads(raw) if st == 200 else {}
        if key.get("gateway_id") != GATEWAY_ID or not re.fullmatch(r"[0-9a-f]{64}", str(key.get("public_key_hex"))):
            print(f"setup: GET /v1/admin/plans/key answered {st}", file=sys.stderr)
            return 2
        for node in nodes:
            write_private(work / f"{node}.trust", f"{GATEWAY_ID} {key['public_key_hex']}\n" +
                          "".join(f"{o} {pubs[o]}\n" for o in nodes if o != node), 0o644)

        # The stages refuse files over 8 GiB unless told otherwise (CWE-770); raise the cap to exactly this file's
        # size, the way p2pshard does for the head (internal/shard/runner.go).
        size = a.model.stat().st_size
        big_model = ["--max-model-bytes", str(size)] if size > (8 << 30) else []
        common = ["--ca", str(work / "ca.pem"), "--trust-domain", TRUST_DOMAIN, "--trusted-gateway", GATEWAY_ID]
        t0 = time.monotonic()

        def worker(name: str, node: str, begin: int, end: int, extra: list[str]) -> subprocess.Popen:
            return start(name, [str(a.worker), "--listen", f"127.0.0.1:{ports[node]}", *common,
                                "--cert", str(work / f"{node}.pem"), "--key", str(work / f"{node}.key"),
                                "--peer-id", node, "--identity-seed", str(work / f"{node}.seed"),
                                "--trust", str(work / f"{node}.trust"), "--model", str(a.model), "--model-sha256", digest,
                                "--layers", f"{begin}:{end}", "--ledger", str(work / f"ledger-{name}"),
                                "--n-ctx", str(a.n_ctx), "--backend", a.backend, "--gpu-device", str(a.tail_gpu),
                                "--recv-timeout-ms", "600000", *wire, *big_model, *extra])

        # Half-size activations need stage protocol 2; every codec but none must be allowed by the receiving stage.
        wire = ["--protocol-range", "1:2"] if a.activation_codec == "f16" else []
        if a.activation_codec not in ("none", "f16"):
            wire += ["--accept-compressed", "on"]
        tail = worker("tail", TAIL_ID, tail_begin, a.layers, [])
        workers = {"tail": tail}
        if chain:
            workers["spare"] = worker("spare", SPARE_ID, tail_begin, a.layers, [])
            workers["middle"] = worker("middle", MIDDLE_ID, a.split, a.second_split,
                                       ["--next", f"{TAIL_ID}=127.0.0.1:{ports[TAIL_ID]}",
                                        "--next", f"{SPARE_ID}=127.0.0.1:{ports[SPARE_ID]}",
                                        "--next-codec", a.activation_codec])
        for name, p in workers.items():
            # A worker logs event=listening after it hashed the file and loaded its layers.
            if not wait_for(name + " stage", lambda: p.poll() is not None or
                            "event=listening" in logs[name].read_text(errors="replace"), 1200) or p.poll() is not None:
                print(f"setup: the {name} did not start:\n" + logs[name].read_text(errors="replace")[-1500:], file=sys.stderr)
                return 2
        timings["tail_load_s"] = round(time.monotonic() - t0, 1)

        shard_cfg = {"name": HEAD_NODE, "listen": f"127.0.0.1:{shard_port}", "endpoint": f"http://127.0.0.1:{shard_port}",
                     "gateway_url": gw_url, "enroll_token_file": str(work / "enroll.token"),
                     "signing_key_file": str(work / "signing.key"),
                     "model": {"name": MODEL_NAME, "path": str(a.model), "sha256": digest},
                     "head": {"binary": str(a.head), "connect": f"127.0.0.1:{ports[nodes[1]]}", "activation_codec": a.activation_codec, "ca": str(work / "ca.pem"),
                              "cert": str(work / f"{HEAD_ID}.pem"), "key": str(work / f"{HEAD_ID}.key"),
                              "trust_domain": TRUST_DOMAIN, "peer_id": HEAD_ID,
                              "identity_seed": str(work / f"{HEAD_ID}.seed"), "trust": str(work / f"{HEAD_ID}.trust"),
                              "trusted_gateways": [GATEWAY_ID], "backend": a.backend, "gpu_device": a.head_gpu,
                              "n_ctx": a.n_ctx, "recv_timeout_ms": 600000},
                     "max_new_tokens": a.tokens, "run_timeout_s": 1800}
        write_private(work / "p2pshard.json", json.dumps(shard_cfg, indent=2), 0o644)
        senv = dict(os.environ)
        senv["P2PSHARD_TEST_ALLOW_ROOT"] = "1"  # cloud containers run as root; the PC does not
        shard = start("p2pshard", [str(a.p2pshard), "serve", "--config", str(work / "p2pshard.json")], senv)
        if not wait_for("p2pshard registration", lambda: shard.poll() is not None or
                        "registered with the gateway" in logs["p2pshard"].read_text(errors="replace"), 30) \
                or shard.poll() is not None:
            print("setup: p2pshard did not register:\n" + logs["p2pshard"].read_text(errors="replace")[-1500:], file=sys.stderr)
            return 2

        hdr = {"Authorization": "Bearer " + admin, "Content-Type": "application/json"}
        chat = {"model": MODEL_NAME, "messages": [{"role": "user", "content": PROMPT}], "stream": False,
                "options": {"num_predict": a.tokens}}
        t1 = time.monotonic()
        st, raw = http("POST", gw_url + "/api/chat", json.dumps(chat).encode(), hdr, timeout=1800)
        timings["first_answer_s"] = round(time.monotonic() - t1, 1)
        ans = json.loads(raw) if st == 200 else {}
        text1 = (ans.get("message") or {}).get("content", "") if isinstance(ans, dict) else ""
        c.check("non-streamed /api/chat through the gateway answers 200", st == 200, f"status {st}: {raw[:300]!r}")
        c.check("the answer has text", bool(text1.strip()))
        c.check("the answer reports eval_count", isinstance(ans.get("eval_count"), int) and ans.get("eval_count", 0) > 0)

        chat["stream"] = True
        t2 = time.monotonic()
        st, raw = http("POST", gw_url + "/api/chat", json.dumps(chat).encode(), hdr, timeout=1800)
        timings["second_answer_s"] = round(time.monotonic() - t2, 1)
        parts, done = [], False
        for line in raw.decode("utf-8", "replace").splitlines():
            try:
                o = json.loads(line)
            except ValueError:
                continue
            parts.append((o.get("message") or {}).get("content", ""))
            done = done or o.get("done") is True
        text2 = "".join(parts)
        c.check("streamed /api/chat answers 200 with a done line", st == 200 and done, f"status {st}")
        c.check("greedy text is the same for both requests (two fresh plans)", text1 == text2,
                f"{text1[:80]!r} vs {text2[:80]!r}")

        # The gateway's own redundant samples (job ids check-...) have plans too; count the client's requests only.
        glog = logs["gateway"].read_text(errors="replace")
        signed = [l for l in glog.splitlines() if "plan signed for request" in l and '"job_id":"check-' not in l]
        ids = {m.group(1) for l in signed for m in [re.search(r'"plan_id":"(\d+)"', l)] if m}
        c.check("the gateway logged a signed plan per request, each with its own id", len(signed) == 2 and len(ids) == 2,
                f"{len(signed)} lines, {len(ids)} ids")
        # The tail logs a session when the head closes the connection; a resident head answers first, so the
        # line may land a moment after the answer.
        wait_for("the tail's second session line",
                 lambda: logs["tail"].read_text(errors="replace").count("event=session_ok") >= 2, 15)
        tlog = logs["tail"].read_text(errors="replace")
        c.check("the tail served two sessions", tlog.count("event=session_ok") == 2, tlog[-300:])
        if chain:
            chain_checks(a, c, work, logs, start, http_json=lambda b: http("POST", gw_url + "/v1/admin/plans",
                         json.dumps(b).encode(), hdr), ask=lambda: http("POST", gw_url + "/api/chat",
                         json.dumps({**chat, "stream": False}).encode(), hdr, timeout=1800),
                         metrics=lambda: http("GET", gw_url + "/metrics", headers={"Authorization": "Bearer " + metrics})[1].decode(),
                         model=model, stages=stages, common=common, digest=digest, first_port=ports[MIDDLE_ID], tail=tail, wire=wire)

        # SECURITY: p2pshard refuses a request without the gateway's signature (NIST IA-3).
        st, _ = http("POST", f"http://127.0.0.1:{shard_port}/api/chat", json.dumps(chat).encode(),
                     {"Content-Type": "application/json", "X-P2P-Plan": "AAAA"})
        c.check("p2pshard refuses an unsigned request (401)", st == 401, f"status {st}")
        # A correctly signed request with a forged plan reaches the head, which must refuse the plan (exit 2 -> 502).
        body = json.dumps({"model": MODEL_NAME, "messages": [{"role": "user", "content": "x"}], "stream": False}).encode()
        ts, nonce = str(int(time.time())), secrets.token_hex(16)
        mac = hmac.new(signing.encode(), f"{ts}.{nonce}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256)
        st, _ = http("POST", f"http://127.0.0.1:{shard_port}/api/chat", body,
                     {"Content-Type": "application/json", "X-P2P-Timestamp": ts, "X-P2P-Nonce": nonce,
                      "X-P2P-Signature": mac.hexdigest(), "X-P2P-Plan": "AAAAAAAAAAAAAAAA"}, timeout=120)
        c.check("a forged plan is refused by the head (502, no session)", st == 502, f"status {st}")
        slog = logs["p2pshard"].read_text(errors="replace")
        c.check("p2pshard logged the head's refusal with exit code 2", '"exit_code":2' in slog)
        c.check("no prompt text in the p2pshard log", PROMPT not in slog)
        print(f"answer: {text1!r}", flush=True)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                p.kill()
        if a.out:
            a.out.mkdir(parents=True, exist_ok=True)
            for name, path in logs.items():
                if path.exists():
                    shutil.copyfile(path, a.out / f"{name}.log")
            (a.out / "results.json").write_text(json.dumps({"passed": c.passed, "failed": c.failed, "checks": c.lines,
                                                            "timings": timings, "model_sha256": digest,
                                                            "split": f"{a.split}:{a.layers}", "backend": a.backend},
                                                           indent=2) + "\n")
        if a.keep:
            print(f"work directory kept: {work}", file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)
    print(f"split session e2e: {c.passed} passed, {c.failed} failed", flush=True)
    return 0 if c.failed == 0 and c.passed > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
