#!/usr/bin/env python3
"""scripts/bench/p2pbench_nexus_hf_runner.py -- runner for `p2pbench`: benchmark a downloaded Hugging Face model (NBS-41).

Purpose
    `p2pbench` has just downloaded and verified a model. This program serves that folder with the native `nexus-runtime`
    on this computer's processor, runs one shard with the NEXUS adapters, signs the nexus-bench-result-v1 record and stops
    the server again. One file for Linux, macOS and Windows: for a provider with a nexus-engine checkout
    (p2pbench-nexus-hf-runner.sh starts it), and in the desktop app's benchmark kit (scripts/bench_kit.py).
    Docs: docs/commands/p2pbench-nexus-hf-runner.md.

Inputs (environment variables; there are no arguments)
    NEXUS_BENCH_*   from p2pbench, checked by pattern there and checked again here.
    NBS_KIT         folder of a benchmark kit; or instead NBS_ENGINE, a nexus-engine checkout with built programs, and
                    NBS_PACK_ROOT, a folder with one verified pack folder per suite.
    NBS_KEY_DIR     folder with the provider's result-signing key.
    Optional        NBS_RUNTIME (another nexus-runtime), NBS_LIMIT (questions of the whole job), NBS_HARDWARE.

Output
    result.json in the workspace. Exit codes: 0 written; 3 this computer will never run this job (no pack for the suite, no
    usable model file, the runtime refuses the model), so p2pbench asks not to get it again; anything else may be retried.

Trust boundary
    The model files are verified bytes from a stranger, so they stay untrusted input for the runtime.

Security controls
    * Every variable must match a pattern before it becomes part of a path or an argument (CWE-20, CWE-22, CWE-88).
      Programs are started with argument lists, never through a shell (CWE-78).
    * The server listens on 127.0.0.1 only. It must be our own child process that still runs (CWE-290), it doesn't get the
      place of the signing key (CWE-526), and it is the only program that is stopped, by its handle.
    * No GPU option is passed, so no GPU work starts (owner's display rule).
    * Everything is written inside the workspace, which p2pbench deletes (owner rule: providers keep nothing).

Dependencies
    Python 3.11+ standard library (the adapters need the same); nexus-runtime and nexus-bench from nexus-engine.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

# How many questions the WHOLE job has. Every provider must use the same number, or the shards don't add up. 0 = all.
QUESTIONS = {"quick": 100, "standard": 400, "full": 0}
# Of several GGUF models the first kind in this order is run. The gateway chooses in the same order (benchHFPick).
GGUF_ORDER = ("q8_0", "q6_k", "q5_k_m", "q4_k_m", "q4_0", "f16")
START_SECONDS = 60
LOAD_SECONDS = 1800
MAX_ANSWER = 1 << 20  # the server's answers read here are a short list and one token (CWE-400)
EXE = ".exe" if os.name == "nt" else ""


class Stop(Exception):
    """Ends the run with exit code `code`; the text goes to standard error, which p2pbench keeps in the workspace."""

    def __init__(self, code: int, text: str):
        super().__init__(text)
        self.code = code


def bad(text: str) -> Stop:
    """A setting or the installation is wrong (exit code 2)."""
    return Stop(2, text)


def never(text: str) -> Stop:
    """This computer will never run this job (exit code 3)."""
    return Stop(3, text)


def setting(name: str, pattern: str, default: str = "") -> str:
    """The variable `name`, or `default` when it is unset or empty. SECURITY: it must match `pattern` as a whole (CWE-20)."""
    value = os.environ.get(name) or default
    if not re.fullmatch(pattern, value, re.ASCII):
        raise bad(f"bad or missing {name}")
    return value


def folder(name: str) -> Path:
    """The variable `name` as an existing folder with an absolute path."""
    path = Path(os.environ.get(name, ""))
    if not path.is_absolute() or not path.is_dir():
        raise bad(f"{name} is not the absolute path of a folder")
    return path


def tools() -> tuple[Path, Path, Path, Path]:
    """(nexus-runtime, nexus-bench, nbs_adapters.py, folder of the packs), from a kit or from a nexus-engine checkout."""
    runtime, bench = "nexus-runtime" + EXE, "nexus-bench" + EXE
    if os.environ.get("NBS_KIT"):
        kit = folder("NBS_KIT")
        found = (kit / "bin" / runtime, kit / "bin" / bench, kit / "adapters" / "nbs_adapters.py")
        packs = kit / "packs"
    else:
        engine, packs = folder("NBS_ENGINE"), folder("NBS_PACK_ROOT")
        target = engine / "target"
        debug = target / "debug" / bench
        found = (Path(os.environ.get("NBS_RUNTIME") or target / "release" / runtime),
                 debug if debug.is_file() else target / "release" / bench,
                 engine / "scripts" / "bench" / "nbs_adapters.py")
    for path in found:
        # SECURITY: only absolute paths, so no file of the workspace is ever started (CWE-426).
        if not path.is_absolute() or not path.is_file():
            raise bad(f"{path.name} is not there; is it built?")
    return (*found, packs)


def pick(names: list[str]) -> tuple[str, list[str]]:
    """Which files of the download are run: (label for the record, files). `names` are relative, with `/`.

    The model's id covers every weight file that was downloaded, so all providers must choose alike: a safetensors model in
    the top folder first, else the first GGUF model of GGUF_ORDER, else the only one. A GGUF model that is split over
    several files counts as one, and only with all its parts. Raises exit code 3 when nothing fits.
    """
    top = [n for n in names if "/" not in n]
    if "config.json" in top and any(n.endswith(".safetensors") for n in top):
        # Top folder only: sub folders may hold other models (adapters, other precisions).
        return "safetensors", sorted(n for n in top if not n.endswith(".gguf"))
    models: dict[tuple[str, str], list[str]] = {}
    for name in sorted(n for n in names if n.lower().endswith(".gguf")):
        base = name.rpartition("/")[2].lower()
        if "mmproj" in base or "imatrix" in base:
            continue  # picture readers of vision models and statistics are not language models
        part = re.fullmatch(r"(.*)-\d{5}-of-(\d{5})", name[:-5])
        models.setdefault((part[1], part[2]) if part else (name, ""), []).append(name)
    whole = [files for (stem, n), files in models.items()
             if not n or [f[:-5] for f in files] == [f"{stem}-{i + 1:05d}-of-{n}" for i in range(int(n))]]
    chosen = whole[0] if len(whole) == 1 else None
    for kind in GGUF_ORDER:
        hits = [m for m in whole if re.search(rf"(^|[^a-z0-9]){kind}[.-]", m[0].rpartition("/")[2].lower())]
        if hits:
            chosen = hits[0]
            break
    if chosen is None:
        raise never("no model file this runner can serve")
    return chosen[0].rpartition("/")[2], chosen


def give(src: Path, dst: Path) -> None:
    """Puts one file into the server's folder: as a hard link, or by moving it on a disk without links (exFAT)."""
    try:
        os.link(src, dst)
    except OSError:
        os.rename(src, dst)  # the same workspace, so the same disk; p2pbench deletes both folders


def serve_folder(download: Path, serve: Path) -> str:
    """Fills the new folder `serve` with the chosen model under a fixed name. Returns the label for the record."""
    names = [p.relative_to(download).as_posix() for p in download.rglob("*") if p.is_file() and not p.is_symlink()]
    label, files = pick(names)
    serve.mkdir(mode=0o700)
    if label == "safetensors":
        (serve / "model").mkdir()
        for name in files:
            give(download / name, serve / "model" / name)
    else:
        for i, name in enumerate(files, 1):  # the runtime finds the other parts by their names
            fixed = "model.gguf" if len(files) == 1 else f"model-{i:05d}-of-{len(files):05d}.gguf"
            give(download / name, serve / fixed)
    return label


class Server:
    """The model server: our own child process on 127.0.0.1. Use it with `with`; it is stopped on every way out."""

    def __init__(self, runtime: Path, models: Path, log: Path):
        # A free port. If another program takes it before the server does, the server ends and the checks below notice.
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        # SECURITY: the program that reads a stranger's model is not told where the signing key is (CWE-526).
        env = {k: v for k, v in os.environ.items() if not k.startswith("NBS_")}
        with log.open("wb") as out:
            self.child = subprocess.Popen(
                [str(runtime), "serve", "--models-dir", str(models), "--host", "127.0.0.1", "--port", str(self.port)],
                stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, env=env)

    def __enter__(self) -> "Server":
        return self

    def __exit__(self, *_: object) -> None:
        self.child.terminate()
        try:
            self.child.wait(timeout=3)  # p2pbench gives a stopped run 5 seconds
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait()

    def ask(self, method: str, path: str, body: dict | None, timeout: float) -> tuple[int, bytes]:
        """One request; (0, b"") when there is no answer. http.client never uses a proxy. Fails when the server ended."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            c.request(method, path, None if body is None else json.dumps(body), {"Content-Type": "application/json"})
            r = c.getresponse()
            answer = r.status, r.read(MAX_ANSWER)
        except (OSError, http.client.HTTPException):
            answer = 0, b""
        finally:
            c.close()
        # SECURITY: with our server gone, whoever answers on this port is a stranger (CWE-290).
        if self.child.poll() is not None:
            raise Stop(1, "the runtime stopped")
        return answer

    def model(self) -> str:
        """Waits until the server lists the model, and returns its name."""
        until = time.monotonic() + START_SECONDS
        while time.monotonic() < until:
            code, raw = self.ask("GET", "/v1/models", None, 2)
            try:
                ids = [m["id"] for m in json.loads(raw)["data"] if m["id"] in ("model", "model.gguf")] if code == 200 else []
            except (ValueError, KeyError, TypeError):
                ids = []
            if len(ids) == 1:
                return ids[0]
            time.sleep(0.5)
        raise never("the runtime does not list this model")

    def load(self, model: str) -> None:
        """One short answer loads the weights. A server that is up but refuses the model will refuse it next time too."""
        code, raw = self.ask("POST", "/v1/chat/completions", {
            "model": model, "messages": [{"role": "user", "content": "Hi"}], "max_tokens": 1, "temperature": 0,
        }, LOAD_SECONDS)
        if code != 200:
            raise never(f"the runtime cannot run this model (HTTP {code}): {raw[:400].decode('utf-8', 'replace')}")


def call(what: str, command: list[str]) -> None:
    """Runs one program to its end. Its answer on standard output is dropped; what it reports goes to our standard error."""
    # An own proxy setting keeps Python from using the one of the Windows or macOS settings for 127.0.0.1.
    done = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, env={**os.environ, "NO_PROXY": "*"})
    if done.returncode != 0:
        raise Stop(1, f"{what} failed with exit code {done.returncode}")


def run() -> None:
    """One shard, from the settings to result.json."""
    suite = setting("NEXUS_BENCH_SUITE", r"[a-z0-9][a-z0-9-]{0,63}")
    shard = setting("NEXUS_BENCH_SHARD", r"[0-9]{1,3}")
    shards = setting("NEXUS_BENCH_SHARDS", r"[0-9]{1,3}")
    model_cid = setting("NEXUS_BENCH_MODEL_CID", r"[A-Za-z0-9]{20,128}")
    tier = setting("NEXUS_BENCH_TIER", "|".join(QUESTIONS), "quick")
    repo = os.environ.get("NEXUS_BENCH_HF_REPO", "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,200}", repo, re.ASCII):
        raise never("this runner is for Hugging Face jobs")
    limit = setting("NBS_LIMIT", r"[0-9]{1,6}", str(QUESTIONS[tier]))
    hardware = setting("NBS_HARDWARE", r"[a-z0-9-]{1,48}", "cpu-provider")
    work, download, keys = folder("NEXUS_BENCH_WORKSPACE"), folder("NEXUS_BENCH_MODEL_DIR"), folder("NBS_KEY_DIR")
    runtime, bench, adapters, packs = tools()
    pack = packs / suite
    if not (pack / "pack.json").is_file():
        raise never("no pack for this suite on this computer")
    label = serve_folder(download, work / "serve")
    with Server(runtime, work / "serve", work / "runtime.log") as server:
        name = server.model()
        server.load(name)
        # -B: no __pycache__ is written beside the adapters, which may be part of a checked kit.
        call("the benchmark", [
            sys.executable, "-I", "-B", str(adapters), "run", "--adapter", suite, "--pack", str(pack),
            "--endpoint", f"http://127.0.0.1:{server.port}", "--model", name, "--model-name", f"{repo} ({label})",
            "--model-cid", model_cid, "--out-dir", str(work / "run"), "--limit", limit, "--seed", "1",
            "--shard", shard, "--shards", shards, "--hardware", hardware, "--nexus-bench", str(bench)])
    call("signing the result", [str(bench), "sign-result", str(work / "run" / "result.unsigned.json"),
                                "--key-dir", str(keys), "--out", str(work / "result.json"), "--pq"])


def main() -> int:
    """Runs one shard and returns the exit code."""
    if sys.version_info < (3, 11):
        print("Python 3.11 or newer is needed", file=sys.stderr)
        return 2

    def stopped(*_: object) -> None:
        for s in signals:  # a second signal must not interrupt the clean-up
            signal.signal(s, signal.SIG_IGN)
        raise Stop(1, "stopped")

    # Windows knows only one of these; there p2pbench ends the runner and its children as a group.
    signals = [getattr(signal, s) for s in ("SIGHUP", "SIGINT", "SIGTERM") if hasattr(signal, s)]
    for s in signals:
        signal.signal(s, stopped)
    try:
        run()
    except Stop as end:
        print(end, file=sys.stderr)
        return end.code
    return 0


if __name__ == "__main__":
    sys.exit(main())
