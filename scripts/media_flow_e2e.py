#!/usr/bin/env python3
"""End-to-end check of media tool jobs with real programs (docs/commands/media-flow-e2e.md).

Purpose: the unit tests use a fake NEXUS runtime. This script starts the real gateway, the real Go node and a real
nexus-runtime (``--profile p2p-ai --p2p-media``) on loopback, uploads a recording through the gateway, runs tool
jobs on it and checks what comes back.

Inputs: ``--runtime`` the built nexus-runtime program (nexus-engine), ``--models`` a folder with media models
(vits-ljs for the built-in voice; whisper-tiny optional), ``--recording`` a WAV file. Nothing is downloaded.
Outputs: one line per check, exit 0 when all pass.

Security: loopback only; TLS with a private CA made for the run; tokens from a CSPRNG in 0600 files of a temporary
folder that is deleted at the end (CWE-295, CWE-522, CWE-377). The models folder is linked into the temporary folder,
so the runtime writes nothing into it. No shell is used (CWE-78).
Dependencies: Python standard library, Go, the helpers of client_sdk_e2e.py (same folder).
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
import urllib.request
import ssl
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import client_sdk_e2e as sdk  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def call(url: str, ca: Path, key: str, method: str = "GET", body: bytes | None = None, kind: str = "application/json"):
    """One HTTPS request to the loopback gateway; returns (status, bytes)."""
    req = urllib.request.Request(url, data=body, method=method, headers={"Authorization": f"Bearer {key}", "Content-Type": kind})
    try:
        with urllib.request.urlopen(req, context=ssl.create_default_context(cafile=str(ca)), timeout=120) as r:  # nosec B310 - https loopback
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def plain_status(url: str) -> int:
    """The status of a loopback health address, or 0 while nothing answers."""
    try:
        with urllib.request.urlopen(url, timeout=2) as r:  # nosec B310 - loopback, no secret is sent
            return r.status
    except OSError:
        return 0


def upload(base: str, ca: Path, key: str, name: str, data: bytes) -> str:
    """Uploads a small file with multipart/form-data and returns its id."""
    b = secrets.token_hex(16)
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nuser_upload\r\n"
            f"--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
    st, out = call(base + "/v1/files", ca, key, "POST", body + data + f"\r\n--{b}--\r\n".encode(), f"multipart/form-data; boundary={b}")
    if st not in (200, 201):
        raise SystemExit(f"upload failed: {st} {out[:200]!r}")
    return json.loads(out)["id"]


def run_job(base: str, ca: Path, key: str, flow: dict, inputs: dict, seconds: int = 600) -> dict:
    """Starts a flow job and waits for its end."""
    st, out = call(base + "/v1/media/jobs", ca, key, "POST", json.dumps({"kind": "flow", "flow": flow, "inputs": inputs}).encode())
    j = json.loads(out)
    if st != 202:
        return {"state": "refused", "status": st, "error": j}
    end = time.time() + seconds
    while j.get("state") == "running" and time.time() < end:
        time.sleep(1)
        j = json.loads(call(f"{base}/v1/media/jobs/{j['id']}", ca, key)[1])
    return j


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runtime", type=Path, required=True)
    ap.add_argument("--models", type=Path, required=True)
    ap.add_argument("--recording", type=Path, required=True, help="a WAV file with speech")
    ap.add_argument("--also", default="", help="comma list of the other media job kinds to check: image, speech, music, video")
    args = ap.parse_args()
    also = [k for k in args.also.split(",") if k]
    if any(k not in ("image", "speech", "music", "video") for k in also):
        ap.error("--also takes image, speech, music and video")
    passed = failed = 0
    procs: list[subprocess.Popen] = []

    def check(ok: bool, what: str) -> None:
        nonlocal passed, failed
        passed, failed = passed + ok, failed + (not ok)
        print(("pass  " if ok else "FAIL  ") + what, flush=True)

    with tempfile.TemporaryDirectory(prefix="media-flow-e2e-") as tmp:
        work = Path(tmp)
        models = work / "models"
        models.mkdir()
        # The runtime does not look into linked folders, so the folders are made anew and their files linked one by one
        # (copied where the temporary folder is on another disk). Nothing writes into a model file.
        def take(src: str, dst: str) -> None:
            try:
                os.link(src, dst)
            except OSError:
                shutil.copy2(src, dst)

        for m in args.models.resolve().iterdir():
            if m.is_dir():
                shutil.copytree(m, models / m.name, copy_function=take)
        # The runtime looks for its two safety classifiers in <models>/safety.
        for name in ("vit-nsfw-image", "distilbert-nsfw-text"):
            if (models / name).is_dir():
                shutil.copytree(models / name, models / "safety" / name, copy_function=take)
        gw_bin, node_bin = work / "gateway", work / "p2pnode"
        for mod, pkg, out in (("P2P-AI-Gateways/Go", "./cmd/gateway", gw_bin), ("P2P-AI-Nodes/Go", "./cmd/p2pnode", node_bin)):
            subprocess.run(["go", "build", "-o", str(out), pkg], cwd=ROOT / mod, check=True)
        ca, cert, tls_key = sdk.make_tls(work)
        admin, enroll, signing, rt_token = (secrets.token_hex(24) for _ in range(4))
        for name, value in (("enroll.token", enroll), ("runtime.token", rt_token)):
            (work / name).write_text(value)
            (work / name).chmod(0o600)
        gw_port, node_port, rt_port, st_port, ol_port = (sdk.free_port() for _ in range(5))

        def start(name: str, argv: list[str], env: dict) -> subprocess.Popen:
            with open(work / f"{name}.log", "wb") as log:
                p = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            procs.append(p)
            return p

        try:
            start("runtime", [str(args.runtime.resolve()), "serve", "--profile", "p2p-ai", "--p2p-media", "--p2p-token-file",
                              str(work / "runtime.token"), "--models-dir", str(models), "--port", str(rt_port)],
                  sdk.child_env(work, {}))
            if not sdk.wait_for("runtime", lambda: plain_status(f"http://127.0.0.1:{rt_port}/health") == 200, 120):
                return 2
            start("mock-ollama", [sys.executable, str(ROOT / "deploy" / "mock_ollama.py")],
                  sdk.child_env(work, {"PYTHONPATH": str(ROOT / "P2P-AI-Nodes" / "Python"), "MOCK_OLLAMA_MODELS": "mock:latest",
                                       "MOCK_OLLAMA_PORT": str(ol_port), "MOCK_OLLAMA_HOST": "127.0.0.1"}))
            start("gateway", [str(gw_bin)], sdk.child_env(work, {
                "GATEWAY_LISTEN": f"127.0.0.1:{gw_port}", "GATEWAY_ID": "gw-e2e", "GATEWAY_ADMIN_KEY": admin,
                "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_SIGNING_KEY": signing, "GATEWAY_NODE_LISTEN": f"127.0.0.1:{node_port}",
                "GATEWAY_NODE_KEY_FILE": str(work / "gateway-node.key"), "GATEWAY_NODE_PUBKEY_FILE": str(work / "gateway.pub"),
                "GATEWAY_ATTACHMENT_DIR": str(work / "attachments"), "GATEWAY_TLS_CERT": str(cert), "GATEWAY_TLS_KEY": str(tls_key),
                "GATEWAY_MEDIA": "true", "GATEWAY_MEDIA_KINDS": ",".join(["flow", *also])}))
            base = f"https://127.0.0.1:{gw_port}"
            if not sdk.wait_for("gateway", lambda: (work / "gateway.pub").exists() and sdk.https_status(base + "/health", ca)[0] == 200, 30):
                return 2
            cfg = {"node_name": "flow-node", "gateway_url": f"https://127.0.0.1:{node_port}", "gateway_id": "gw-e2e",
                   "gateway_public_key_hex": (work / "gateway.pub").read_text().strip(), "identity_key_file": str(work / "node.key"),
                   "enroll_token_file": str(work / "enroll.token"), "tls": {"ca_file": str(ca)},
                   "ollama_url": f"http://127.0.0.1:{ol_port}", "heartbeat_interval_s": 1, "status_listen": f"127.0.0.1:{st_port}",
                   "max_cpu_util_pct": 100, "max_ram_util_pct": 100, "hardware": {"cpu_cores": 4, "ram_gb": 16},
                   "nexus_runtime_url": f"http://127.0.0.1:{rt_port}", "nexus_runtime_token_file": str(work / "runtime.token"),
                   "media_kinds": ["flow", *also]}
            (work / "node.json").write_text(json.dumps(cfg))
            (work / "node.json").chmod(0o600)
            argv, env = sdk.node_command("go", node_bin, work, work / "node.json")
            start("node", argv, env)
            st, key_out = sdk.post_json(base + "/v1/admin/keys", ca, admin, {"name": "flow-e2e"})
            key = (key_out or {}).get("key", "")

            def offered() -> list[str]:
                out = json.loads(call(base + "/v1/media/kinds", ca, key)[1])
                return (out.get("data") or [{}])[0].get("limits", {}).get("tools", [])

            tools = sdk.wait_for("tools", offered, 60) and offered()
            check(bool(tools), f"the node offers the runtime's ready tools: {tools}")
            if tools:
                source = upload(base, ca, key, "speech.wav", args.recording.read_bytes())
                flow = {"format": "nexus-media-flow-v1", "inputs": {"a": "sound"}, "outputs": ["loud"],
                        "steps": [{"id": "fast", "tool": "sound.speed", "in": {"sound": "input.a"}, "set": {"speed": 1.25}},
                                  {"id": "loud", "tool": "sound.level", "in": {"sound": "fast"}}]}
                j = run_job(base, ca, key, flow, {"a": source})
                r = (j.get("results") or [{}])[0]
                check(j.get("state") == "done" and r.get("mark", {}).get("edited") is True, f"speed and loudness: {j.get('state')} {j.get('error', '')}")
                if r.get("download_url"):
                    st, wav = call(base + r["download_url"], ca, key)
                    check(st == 200 and wav[:4] == b"RIFF" and b"nxED" in wav, f"the result downloads with its mark ({len(wav)} bytes)")
                if "speech.words" in tools:
                    flow = {"format": "nexus-media-flow-v1", "inputs": {"a": "sound"}, "outputs": ["cap"],
                            "steps": [{"id": "w", "tool": "speech.words", "in": {"sound": "input.a"}},
                                      {"id": "cap", "tool": "speech.captions", "in": {"words": "w"}}]}
                    j = run_job(base, ca, key, flow, {"a": source})
                    r = (j.get("results") or [{}])[0]
                    text = call(base + r["download_url"], ca, key)[1].decode("utf-8", "replace") if r.get("download_url") else ""
                    check(j.get("state") == "done" and "-->" in text, f"captions: {j.get('state')} {j.get('error', '')} {text[:80]!r}")
                if "speech.say" in tools:
                    flow = {"format": "nexus-media-flow-v1", "outputs": ["say"],
                            "steps": [{"id": "say", "tool": "speech.say", "set": {"text": "The peer computer made this sound."}}]}
                    j = run_job(base, ca, key, flow, {})
                    r = (j.get("results") or [{}])[0]
                    check(j.get("state") == "done" and r.get("mark", {}).get("ai_generated") is True, f"spoken text is marked as AI: {j.get('state')} {j.get('error', '')}")
            kept = [p for p in models.rglob("*") if p.is_file() and not p.is_symlink() and p.suffix in (".wav", ".png")]
            check(not kept, f"the provider's runtime kept no file of the jobs {kept[:3]}")
            requests = {"image": {"prompt": "a red bicycle beside a white wall", "width": 256, "height": 256, "steps": 8},
                        "speech": {"prompt": "A peer computer read this sentence aloud."},
                        "music": {"prompt": "calm piano melody", "duration_s": 3},
                        "video": {"prompt": "a red kite over a beach", "width": 256, "height": 256, "frames": 4, "steps": 8}}
            # The mark each kind must carry: how the file starts and the name of the mark.
            expected = {"image": (b"\x89PNG", b"NexusProvenance"), "speech": (b"RIFF", b"nxPV"), "music": (b"RIFF", b"nxPV"),
                        "video": (b"GIF89a", b"NEXUSMRK1.0")}
            for kind in also:
                began = time.time()
                st, out = call(base + "/v1/media/jobs", ca, key, "POST", json.dumps({"kind": kind, **requests[kind]}).encode())
                j = json.loads(out)
                while j.get("state") == "running" and time.time() < began + (1800 if kind == "video" else 420):
                    time.sleep(2)
                    j = json.loads(call(f"{base}/v1/media/jobs/{j['id']}", ca, key)[1])
                body = call(base + j["download_url"], ca, key)[1] if j.get("download_url") else b""
                magic, mark = expected[kind]
                check(j.get("state") == "done" and body.startswith(magic) and mark in body and j.get("mark", {}).get("ai_generated") is True,
                      f"{kind} job: {j.get('state')} {j.get('error', '')} {len(body)} bytes in {time.time() - began:.0f} s")
        finally:
            for p in procs:
                p.terminate()
            for p in procs:
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
            if failed or not passed:
                for f in work.glob("*.log"):
                    print(f"--- {f.name}\n" + f.read_text(errors="replace")[-1500:])
    print(f"media-flow-e2e: {passed} passed, {failed} failed")
    return 0 if passed and not failed else 1


if __name__ == "__main__":
    sys.exit(main())
