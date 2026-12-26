"""Job executor: validation, decompression, rate limiting, streaming from Ollama (NODE-SPEC sections 3.2, 3.3, 6, 7).

Security controls: job admission limits (token bucket, concurrency), prompt size caps, and the output-token cap
(``output_token_limit``; NODE-SPEC 7, vectors ``max_tokens``), which bounds how long one job can hold the GPU no
matter what the gateway asks for (CWE-770, NIST SP 800-53 SC-6).
"""
import math
import threading
import time

from . import compression, job_attest

# Backend timings a completed event may carry (NODE-SPEC 3.3): Ollama's model load, prompt evaluation and
# generation times, in nanoseconds.
BACKEND_TIMING_FIELDS = ("load_duration", "prompt_eval_duration", "eval_duration")
# 2^53-1: the largest whole number every node and gateway language holds exactly.
MAX_TIMING_NS = 2**53 - 1
# Largest prompt token count passed on (NODE-SPEC 3.3; CWE-20).
MAX_PROMPT_EVAL_COUNT = 10**9


def backend_timings(final):
    """Return the backend timings of Ollama's final (done) chunk as a dict of integers (NODE-SPEC 3.3).

    :param final: the decoded final chunk, or None when the stream ended without one (nothing is returned).
    :returns: a dict holding only the fields that passed the check below; it may be empty.

    SECURITY: the backend's answer is input, so a field is kept only when it is a whole JSON number in
    [0, 2^53-1]; anything else (negative, fractional, too large, a string, a boolean) is left out rather than
    clamped or guessed (CWE-20). The gateway range-checks the values again.
    """
    out = {}
    if not isinstance(final, dict):
        return out
    for field in BACKEND_TIMING_FIELDS:
        v = final.get(field)
        # SECURITY: bool is a subclass of int in Python, so it is refused explicitly.
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            continue
        if isinstance(v, float) and (not math.isfinite(v) or not v.is_integer()):
            continue
        if 0 <= v <= MAX_TIMING_NS:
            out[field] = int(v)
    # The prompt token count, checked like the timings but with its own bound (the Go gateway bills with it).
    n = final.get("prompt_eval_count")
    if not isinstance(n, bool) and isinstance(n, (int, float)) and 0 <= n <= MAX_PROMPT_EVAL_COUNT and n == int(n):
        out["prompt_eval_count"] = int(n)
    # SECURITY: of the backend's stop reasons only the allow-listed word "length" is passed on (CWE-20).
    if final.get("done_reason") == "length":
        out["done_reason"] = "length"
    return out


class RateLimiter:
    """Token bucket, thread-safe. SECURITY: bounds job admission regardless of gateway behaviour (CWE-770)."""

    def __init__(self, per_min, clock=time.monotonic):
        self.cap = float(per_min)
        self.tokens = float(per_min)
        self.rate = per_min / 60.0
        self.clock = clock
        self.last = clock()
        self.lock = threading.Lock()

    def allow(self):
        with self.lock:
            now = self.clock()
            self.tokens = min(self.cap, self.tokens + (now - self.last) * self.rate)
            self.last = now
            if self.tokens >= 1:
                self.tokens -= 1
                return True
            return False


def prepare_prompt(body, cfg):
    """Return (prompt, error_message). Inflates compressed prompt/files with caps and verifies file hashes."""
    limit = cfg["max_decompressed_bytes"]
    total = cfg["max_prompt_bytes"]
    prompt = body.get("prompt", "")
    if body.get("prompt_gzip_b64"):
        prompt = compression.decompress_b64(body["prompt_gzip_b64"], limit).decode("utf-8", "strict")
    parts = [prompt]
    for f in body.get("files") or []:
        data = compression.decompress_b64(f.get("gzip_b64", ""), limit)
        if f.get("sha256") and compression.sha256_hex(data) != f["sha256"]:
            raise compression.CompressionError("file hash mismatch")
        parts.append("\n\n[file: %s]\n%s" % (str(f.get("name", ""))[:128], data.decode("utf-8", "replace")))
    out = "".join(parts)
    if len(out.encode("utf-8")) > total:
        raise compression.CompressionError("prompt too large")
    if not body.get("messages") and not out.strip():
        raise compression.CompressionError("empty prompt")
    return out


class OptionsError(ValueError):
    """``options`` in a run_inference body is invalid. ``str(err)`` is safe to return to the gateway."""


def output_token_limit(options, limit):
    """Return the number of tokens this job may generate (NODE-SPEC section 7, vectors ``max_tokens``).

    :param options: the ``options`` object of the run_inference body (``None`` when absent).
    :param limit: config ``max_output_tokens`` (already validated, 1-1048576).
    :returns: ``limit`` when ``options.max_tokens`` is absent or null, else ``min(max_tokens, limit)``.
    :raises OptionsError: ``options`` is not an object, or ``max_tokens`` is not a whole number >= 1.

    Security: the gateway (and the client behind it) chooses ``max_tokens``; the node caps it with its own limit so
    a huge or negative value (Ollama treats -1 as "no limit") cannot keep the GPU busy forever (CWE-770). The type
    checks are strict, so ``true``, ``"100"`` and ``5.5`` are refused rather than coerced (CWE-1287).
    """
    if options is None:
        options = {}
    if not isinstance(options, dict):
        raise OptionsError("options must be an object")
    value = options.get("max_tokens")
    if value is None:
        return limit
    # SECURITY: bool is an int subclass in Python, so refuse it explicitly before the numeric checks.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OptionsError("options.max_tokens must be a whole number")
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        raise OptionsError("options.max_tokens must be a whole number")
    if value < 1:
        raise OptionsError("options.max_tokens must be at least 1")
    return int(min(value, limit))


class _Job:
    """Cancellation state of one admitted job: ``event`` is set to stop it, ``code`` says why (NODE-SPEC 11)."""

    __slots__ = ("event", "code")

    def __init__(self):
        self.event = threading.Event()
        self.code = "cancelled"

    def stop(self, code):
        self.code = code
        self.event.set()

    def is_set(self):
        return self.event.is_set()


#: Fixed messages for the two ways a running job is stopped (no internals, ASVS V7.4).
STOP_MESSAGES = {"cancelled": "job cancelled", "unavailable": "node shutting down"}


class Executor:
    def __init__(self, cfg, ollama, emit, identity=None):
        """identity: the node's ``crypto.Identity``; with it the node co-signs paid jobs (job_attest.py, NSR-33b)."""
        self.cfg, self.ollama, self.emit = cfg, ollama, emit
        self.identity = identity
        self.limiter = RateLimiter(cfg["rate_limit_per_min"])
        self.active = {}
        self.lock = threading.Lock()
        self.idle = threading.Condition(self.lock)
        self.closing = False
        self.counters = {"jobs_ok": 0, "jobs_failed": 0, "jobs_rejected": 0}

    def admit(self, job_id):
        """Return error code or None; registers job as active. After ``shutdown`` every job is refused."""
        with self.lock:
            if self.closing:
                self.counters["jobs_rejected"] += 1
                return "unavailable"
            if len(self.active) >= self.cfg["max_concurrent_jobs"] or job_id in self.active:
                self.counters["jobs_rejected"] += 1
                return "resource_exhausted"
        if not self.limiter.allow():
            self.counters["jobs_rejected"] += 1
            return "resource_exhausted"
        with self.lock:
            self.active[job_id] = _Job()
        return None

    def release(self, job_id):
        """End an admitted job that does not run through ``run`` (an embed request, ``embed.py``)."""
        with self.idle:
            self.active.pop(job_id, None)
            self.idle.notify_all()

    def cancel(self, job_id):
        with self.lock:
            job = self.active.get(job_id)
        if job:
            job.stop("cancelled")

    def shutdown(self):
        """Refuse new jobs and stop every admitted one with ``unavailable`` (NODE-SPEC 11, shutdown step 2)."""
        with self.lock:
            self.closing = True
            jobs = list(self.active.values())
        for job in jobs:
            job.stop("unavailable")

    def wait_idle(self, timeout):
        """Wait until no job is active, at most ``timeout`` seconds. Returns True when idle."""
        deadline = time.monotonic() + timeout
        with self.idle:
            while self.active:
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self.idle.wait(left)
            return True

    def active_jobs(self):
        with self.lock:
            return len(self.active)

    def run(self, job_id, model_name, body):
        """Execute an admitted job; always emits a terminal event and releases the slot."""
        with self.lock:
            cancel = self.active.get(job_id) or _Job()
        try:
            if cancel.is_set():  # cancelled or shutting down before it started: never call Ollama
                self._fail(job_id, cancel.code, STOP_MESSAGES[cancel.code])
                return
            self.emit(job_id, {"type": "scheduled"})
            try:
                body = dict(body, prompt=prepare_prompt(body, self.cfg))
                # SECURITY: checked before Ollama is called; the result is always sent as num_predict (CWE-770).
                limit = output_token_limit(body.get("options"), self.cfg["max_output_tokens"])
            except (compression.CompressionError, UnicodeDecodeError, OptionsError) as e:
                self._fail(job_id, "invalid_argument", str(e))
                return
            text, tokens, pending, last = [], 0, [], time.monotonic()
            tool_calls = []
            chunks = None
            cut = False  # the node itself stopped reading at the output token limit
            final = None  # Ollama's done chunk, for the backend timings (NODE-SPEC 3.3)
            try:
                chunks = self.ollama.stream(model_name, body, limit)
                for chunk in chunks:
                    if cancel.is_set():
                        self._fail(job_id, cancel.code, STOP_MESSAGES[cancel.code])
                        return
                    msg = chunk.get("message") or {}
                    tok = chunk.get("response") or msg.get("content") or ""
                    if msg.get("tool_calls"):
                        tool_calls.extend(msg["tool_calls"])
                        self.emit(job_id, {"type": "token", "token": "", "tool_calls": msg["tool_calls"]})
                    if tok:
                        text.append(tok)
                        pending.append(tok)
                        tokens += 1
                    if pending and (len(pending) >= 8 or time.monotonic() - last > 0.2 or chunk.get("done")):
                        self.emit(job_id, {"type": "token", "token": "".join(pending)})
                        pending, last = [], time.monotonic()
                    if chunk.get("done"):
                        tokens = chunk.get("eval_count", tokens)
                        final = chunk
                        break
                    if tokens >= limit:
                        # SECURITY: the backend ignored num_predict; stop reading so the cap still holds (CWE-770).
                        if pending:
                            self.emit(job_id, {"type": "token", "token": "".join(pending)})
                            pending = []
                        cut = True
                        break
                # A backend stream that ends without a done chunk still leaves its last tokens here; they
                # are sent, so the text the gateway receives matches result_sha256 (NODE-SPEC 3.3; the
                # gateway fails a job whose text does not match, since 2026-11-12).
                if pending:
                    self.emit(job_id, {"type": "token", "token": "".join(pending)})
                    pending = []
            except Exception:
                self._fail(job_id, "internal", "inference backend error")  # SECURITY: no internals leaked
                return
            finally:
                # Closing the generator closes the HTTP connection, so Ollama sees the client go away.
                if chunks is not None and hasattr(chunks, "close"):
                    chunks.close()
            result = "".join(text)
            ev = {"type": "completed", "tokens": tokens, "result_sha256": compression.sha256_hex(result.encode())}
            ev.update(backend_timings(final))
            if cut:  # the node itself ended the answer at the token limit
                ev["done_reason"] = "length"
            raw = result.encode()
            if self.cfg["compress_results"] and len(raw) >= self.cfg["compress_min_bytes"]:
                ev["result_gzip_b64"] = compression.compress_b64(raw)
            # NSR-33b: a paid job's command carries attest_nonce; the node co-signs what it produced (job_attest.py).
            job_attest.add(ev, self.identity, body)
            self.emit(job_id, ev)
            self.counters["jobs_ok"] += 1
        finally:
            with self.idle:
                self.active.pop(job_id, None)
                self.idle.notify_all()

    def _fail(self, job_id, code, msg):
        self.counters["jobs_failed"] += 1
        self.emit(job_id, {"type": "error", "error": {"code": code, "message": msg}})
