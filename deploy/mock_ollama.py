"""TEST-ONLY deterministic Ollama stand-in for the compose integration stack (no model download, no GPU).

Reuses the node test mock (tests/mocks.py). It answers /api/chat with "hi there". It proves wiring
(gateway -> node -> Ollama API), NOT model quality or hardware inference. Never expose it publicly.

Slow-stream mode (added 2026-11-08 for the smoke's cancellation check): a chat or generate request whose
text contains SLOW_MARKER streams SLOW_CHUNKS small chunks SLOW_DELAY_S apart (about 20 s) instead of
answering at once, so a client that goes away does so while the node is still reading. The mock counts
the slow streams it started and the ones whose reader closed the connection early, and the generations
it served per installed model, and reports them on GET /mock/stats. POST /api/embed answers fixed stand-in
vectors (see ComposeOllamaHandler.embed). The smoke reads that to prove the
node closed its Ollama request after the gateway cancelled the job; the multi-node smoke
(deploy/smoke_multi.py) reads the generation counts to tell which node served a request.

Busy-model mode (added 2026-11-17, MOCK_OLLAMA_BUSY_S): every chat or generate request with text streams for that many
seconds (ten chunks a second), and a GET /api/ps or /api/tags made while such a generation runs waits until no
generation runs (at most the same number of seconds). That is what the first real-model load runs looked like from the
node: status reads stalled while the model was busy, so heartbeats came late (scripts/busy_heartbeat_e2e.py --mock-busy).
MOCK_OLLAMA_BUSY_STALL=0 (added 2026-11-21) keeps the slow streams but lets status reads answer at once, as the real
Ollama on the PC did in the 2026-11-21 runs; MOCK_OLLAMA_TAGS_MS (0-10000, added 2026-11-21) makes every /api/tags take
that many milliseconds, as the PC's Ollama with 54 installed models did (about 2300 ms).

Inputs: HTTP requests from the node on the private compose network (port 11434, never published).
Security: test-only, no secrets, no file or shell access. Request bodies are bounded by the shared
handler's Content-Length read; the slow stream is bounded in time and stops at the first failed write.
"""
import hashlib
import json
import os
import sys
import threading
import time
from http.server import ThreadingHTTPServer

from tests.mocks import OllamaHandler

SLOW_MARKER = "[mock-slow-stream]"
SLOW_CHUNKS = 400
SLOW_DELAY_S = 0.05


class Mock:
    def __init__(self, models):
        # A distinct stand-in digest per model, as real Ollama has: the node resolves a signed job to a
        # model by digest, so one shared digest would let it run any installed model for any job.
        self.installed = {m: hashlib.sha256(m.encode()).hexdigest() for m in models}
        self.loaded = set(models)  # the node advertises only loaded models
        self.requests = []
        self.pull_digest = "e" * 64
        self.lock = threading.Lock()
        self.slow_started = 0
        self.slow_aborted = 0
        # Generations served per installed model, so a multi-node test can tell which provider (and so
        # which node) served a request. Keys are only the installed names, so the map cannot grow.
        self.generations = {m: 0 for m in models}
        # Knobs the shared OllamaHandler reads on its owner (tests/mocks.py MockOllama has the same
        # ones). Without them GET /api/tags and POST /api/generate raised AttributeError and dropped
        # the connection (added 2026-11-09: #44 taught the handler these knobs after #52 wrote this
        # class). Compose keeps the defaults: size 1000 bytes per model, no delay, no hang.
        # scripts/test_mock_ollama.py fails if the handler needs an attribute this class lacks.
        self.sizes = {}  # model name -> /api/tags size in bytes (handler default 1000)
        self.chunk_delay = 0.0  # seconds between /api/generate chunks
        self.hang = 0.0  # seconds before /api/generate answers at all
        # Streamed /api/pull (NODE-SPEC 4.1) is node-suite only; compose keeps the one-shot answer (None).
        self.pull_events = None
        # Request bookkeeping the shared handler reads since 9f40706 (tests/mocks.py _Srv, added 2026-11-14): it counts
        # running handlers under active_lock and its slow and hanging answers wait on `closing`. Without these three
        # every request raised AttributeError and the mock answered nothing (all native e2e scripts and compose
        # stacks that use it). This process never closes early, so `closing` is never set here.
        self.closing = threading.Event()
        self.active = 0
        self.active_lock = threading.Condition()
        # The node suite's /api/show and /api/embed overrides (tests/mocks.py, 599a867): compose answers those two
        # paths with its own methods below, so these stay at "no override" here; they exist so the drift check
        # (scripts/test_mock_ollama.py) passes and the shared handler never meets a missing attribute.
        self.show_reply = None
        self.show_status = 0
        self.embed_reply = None
        self.embed_status = 0
        self.pull_delay = 0.0
        self.pull_size = 1000
        # Backend timings added to the final chunk, in nanoseconds, as real Ollama reports them (added 2026-11-09):
        # nodes forward them in their completed event (NODE-SPEC 3.3), so a stack run fills the gateway's
        # node-reported latency histograms for attached nodes too. Fixed stand-in values, not measurements.
        self.timings = {"load_duration": 2_000_000, "prompt_eval_duration": 1_000_000, "eval_duration": 4_000_000}
        # Busy-model mode (MOCK_OLLAMA_BUSY_S, see the module docstring): 0 = off. generating counts the busy streams
        # running now; status reads wait on busy_cond while it is above 0.
        self.busy_s = 0.0
        self.generating = 0
        self.busy_cond = threading.Condition()
        self.busy_stall = True  # MOCK_OLLAMA_BUSY_STALL: status reads wait while a busy stream runs
        self.tags_delay = 0.0  # MOCK_OLLAMA_TAGS_MS / 1000: every /api/tags waits this long


class ComposeOllamaHandler(OllamaHandler):
    """OllamaHandler plus the slow-stream mode and GET /mock/stats (see the module docstring)."""

    def body(self):
        # The base do_POST reads the body itself, so cache it: the slow check below reads it first.
        if not hasattr(self, "_cached_body"):
            self._cached_body = super().body()
        return self._cached_body

    def do_GET(self):
        if self.path == "/mock/stats":
            # SECURITY: counters only (no prompts, no secrets); the port is never published.
            s = self.server.owner
            with s.lock:
                return self.reply({"slow_started": s.slow_started, "slow_aborted": s.slow_aborted,
                                   "generations": dict(s.generations)})
        s = self.server.owner
        if self.path == "/api/tags" and s.tags_delay > 0:
            time.sleep(s.tags_delay)  # a backend with many models to list (bounded: at most 10 s, CWE-400)
        if s.busy_s > 0 and s.busy_stall and self.path in ("/api/ps", "/api/tags"):
            # Busy-model mode: a status read waits while a generation runs (bounded by busy_s, CWE-400).
            end = time.monotonic() + s.busy_s
            with s.busy_cond:
                while s.generating > 0 and time.monotonic() < end:
                    s.busy_cond.wait(max(0.0, end - time.monotonic()))
        return super().do_GET()

    def do_POST(self):
        b = self.body()
        text = ""
        if self.path == "/api/chat":
            text = " ".join(str(m.get("content", "")) for m in b.get("messages") or [] if isinstance(m, dict))
        elif self.path == "/api/generate":
            text = str(b.get("prompt", ""))
        # A request with text is a generation; an empty /api/generate is the node loading or unloading.
        if text:
            s = self.server.owner
            with s.lock:
                if b.get("model") in s.generations:
                    s.generations[b["model"]] += 1
        if SLOW_MARKER in text:
            return self.slow_stream(self.path == "/api/chat")
        if text and self.server.owner.busy_s > 0 and self.path in ("/api/chat", "/api/generate"):
            return self.busy_stream(self.path == "/api/chat")
        if self.path == "/api/embed":
            return self.embed(b)
        if self.path == "/api/show":
            return self.show(b)
        return super().do_POST()

    def show(self, b):
        """POST /api/show (added 2026-11-12, scripts/embed_e2e.py): a fixed llama-like record for an installed model.
        It also carries a modelfile, template, license and tokenizer list, which the node must drop (NODE-SPEC
        "Model metadata"), so the e2e can prove they never reach a client. Test-only stand-in values.
        """
        name = b.get("model") or b.get("name")
        if name not in self.server.owner.installed:
            return self.reply({"error": "model not found"}, 404)
        return self.reply({
            "modelfile": "FROM /root/.ollama/models/blobs/mock", "template": "{{ .Prompt }}", "license": "mock licence",
            "parameters": "stop <|eot|>",
            "details": {"format": "gguf", "family": "llama", "families": ["llama"], "parameter_size": "1.2B",
                        "quantization_level": "Q8_0", "parent_model": ""},
            "model_info": {"general.architecture": "llama", "general.parameter_count": 1235814432,
                           "llama.context_length": 131072, "llama.embedding_length": 2048,
                           "tokenizer.ggml.tokens": ["a", "b"]},
            "capabilities": ["embedding"] if "embed" in str(name).lower() else ["completion", "tools"]})

    def embed(self, b):
        """POST /api/embed (added 2026-11-12, scripts/embed_e2e.py): vector i is [len(input_i), 0.5, -1], padded with
        zeros to `dimensions` when given (3-4096). Deterministic stand-in values, not a real embedding.

        SECURITY: test-only; the input list and the dimensions are bounded, so a request cannot make it build a
        huge answer (CWE-400).
        """
        s = self.server.owner
        name = b.get("model")
        inputs = b.get("input")
        if isinstance(inputs, str):
            inputs = [inputs]
        if name not in s.installed or not isinstance(inputs, list) or not 1 <= len(inputs) <= 256:
            return self.reply({"error": "bad embed request"}, 400)
        if "embed" not in str(name).lower():
            return self.reply({"error": f"{name} does not support embeddings"}, 400)
        dims = b.get("dimensions") if isinstance(b.get("dimensions"), int) and 3 <= b.get("dimensions") <= 4096 else 3
        vecs = [[float(len(str(x))), 0.5, -1.0] + [0.0] * (dims - 3) for x in inputs]
        return self.reply({"model": name, "embeddings": vecs, "prompt_eval_count": len(inputs)})

    def busy_stream(self, chat):
        """Busy-model mode: stream ten chunks a second for busy_s seconds, then the done chunk; status reads wait
        meanwhile (do_GET). SECURITY: bounded in time (busy_s <= 120) and stops at the first failed write (CWE-400)."""
        s = self.server.owner
        with s.busy_cond:
            s.generating += 1
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.end_headers()
            n = max(1, int(s.busy_s * 10))
            for i in range(n):
                piece = f"{i + 1} "
                chunk = {"message": {"role": "assistant", "content": piece}, "done": False} if chat else \
                    {"response": piece, "done": False}
                self.wfile.write(json.dumps(chunk).encode() + b"\n")
                self.wfile.flush()
                time.sleep(0.1)
            done = {"done": True, "done_reason": "stop", "eval_count": n}
            done.update(s.timings)
            self.wfile.write(json.dumps(done).encode() + b"\n")
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        finally:
            with s.busy_cond:
                s.generating -= 1
                s.busy_cond.notify_all()

    def slow_stream(self, chat):
        """Stream SLOW_CHUNKS chunks; count the stream as aborted if a write fails before the end."""
        s = self.server.owner
        with s.lock:
            s.slow_started += 1
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.end_headers()
        try:
            for i in range(SLOW_CHUNKS):
                piece = f"{i + 1} "
                if chat:
                    chunk = {"message": {"role": "assistant", "content": piece}, "done": False}
                else:
                    chunk = {"response": piece, "done": False}
                self.wfile.write(json.dumps(chunk).encode() + b"\n")
                self.wfile.flush()
                time.sleep(SLOW_DELAY_S)
            self.wfile.write(json.dumps({"done": True, "done_reason": "stop", "eval_count": SLOW_CHUNKS}).encode() + b"\n")
            self.wfile.flush()
        # SECURITY: stop at the first failed write, so a dropped reader frees this thread (CWE-400).
        except (BrokenPipeError, ConnectionResetError):
            # The reader (the node) closed the connection: it stopped this generation.
            with s.lock:
                s.slow_aborted += 1
            self.close_connection = True


def main() -> int:
    models = [m.strip() for m in os.environ.get("MOCK_OLLAMA_MODELS", "").split(",") if m.strip()]
    if not models:
        print("MOCK_OLLAMA_MODELS is required", file=sys.stderr)
        return 2
    # MOCK_OLLAMA_PORT lets a native test run two mocks on one host; Compose uses the default.
    port_text = os.environ.get("MOCK_OLLAMA_PORT", "11434")
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        print("MOCK_OLLAMA_PORT must be 1-65535", file=sys.stderr)
        return 2
    # MOCK_OLLAMA_HOST is the bind address. Compose keeps 0.0.0.0 (the node reaches the mock over the private
    # compose network, and the port is never published); a native run (scripts/selftrain_e2e.py) sets 127.0.0.1.
    # SECURITY: only these two values are accepted, so the test-only mock cannot be bound somewhere else by a typo.
    host = os.environ.get("MOCK_OLLAMA_HOST", "0.0.0.0")
    if host not in ("0.0.0.0", "127.0.0.1"):
        print("MOCK_OLLAMA_HOST must be 0.0.0.0 or 127.0.0.1", file=sys.stderr)
        return 2
    # SECURITY: container-internal network only; compose never publishes this port.
    srv = ThreadingHTTPServer((host, int(port_text)), ComposeOllamaHandler)
    srv.daemon_threads = True
    srv.owner = Mock(models)
    # MOCK_OLLAMA_SLOW_PULL_S (0-900, default 0 = the one-shot answer) makes /api/pull stream one progress line every
    # 0.5 s for that many seconds and then succeed, as a large download does (scripts/pull_heartbeat_e2e.py). The
    # pulled model gets the mock's fixed pull digest ("e" * 64) and a 1 GB size. Test-only, nothing is downloaded.
    slow_text = os.environ.get("MOCK_OLLAMA_SLOW_PULL_S", "0")
    if not slow_text.isdigit() or int(slow_text) > 900:
        print("MOCK_OLLAMA_SLOW_PULL_S must be 0-900", file=sys.stderr)
        return 2
    if int(slow_text) > 0:
        lines = 2 * int(slow_text)
        total = 10**9
        srv.owner.pull_events = [{"status": "pulling manifest"}] + [
            {"status": "pulling " + "a" * 12, "digest": "sha256:" + "a" * 64, "total": total, "completed": total * i // lines}
            for i in range(lines)] + [{"status": "verifying sha256 digest"}, {"status": "success"}]
        srv.owner.pull_delay, srv.owner.pull_size = 0.5, total
    # MOCK_OLLAMA_HANG_S (0-120, default 0 = answer at once, added 2026-11-15) makes every /api/generate wait that many
    # seconds before its first chunk, like a slow model on a busy machine. scripts/selftrain_e2e.py --expect-idle-lost
    # uses it so an eval is still running when an idle condition turns false. The handler thread waits the full time
    # even when the caller hangs up; other requests are not blocked (one thread per request).
    # SECURITY: whole seconds in a closed range (CWE-20); a hang cannot exceed 120 s per request (CWE-400).
    hang_text = os.environ.get("MOCK_OLLAMA_HANG_S", "0")
    if not hang_text.isdigit() or int(hang_text) > 120:
        print("MOCK_OLLAMA_HANG_S must be 0-120", file=sys.stderr)
        return 2
    srv.owner.hang = float(int(hang_text))
    # MOCK_OLLAMA_BUSY_S (0-120, default 0 = off, added 2026-11-17): busy-model mode (module docstring).
    # SECURITY: whole seconds in a closed range (CWE-20), so a stream or a waiting status read is bounded (CWE-400).
    busy_text = os.environ.get("MOCK_OLLAMA_BUSY_S", "0")
    if not busy_text.isdigit() or int(busy_text) > 120:
        print("MOCK_OLLAMA_BUSY_S must be 0-120", file=sys.stderr)
        return 2
    srv.owner.busy_s = float(int(busy_text))
    # MOCK_OLLAMA_BUSY_STALL (0 or 1, default 1) and MOCK_OLLAMA_TAGS_MS (0-10000, default 0), both added 2026-11-21
    # (module docstring). SECURITY: closed allow-lists and ranges (CWE-20); the delay is bounded (CWE-400).
    stall_text = os.environ.get("MOCK_OLLAMA_BUSY_STALL", "1")
    tags_text = os.environ.get("MOCK_OLLAMA_TAGS_MS", "0")
    if stall_text not in ("0", "1") or not tags_text.isdigit() or int(tags_text) > 10000:
        print("MOCK_OLLAMA_BUSY_STALL must be 0 or 1 and MOCK_OLLAMA_TAGS_MS 0-10000", file=sys.stderr)
        return 2
    srv.owner.busy_stall = stall_text == "1"
    srv.owner.tags_delay = int(tags_text) / 1000.0
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
