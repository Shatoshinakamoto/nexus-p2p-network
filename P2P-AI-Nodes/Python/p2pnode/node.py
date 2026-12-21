"""Node orchestrator: registration, heartbeat/command loop, model manager, policy enforcement, status server.

Lifecycle (NODE-SPEC section 11): jittered reconnect backoff, bounded retries for terminal events and command results,
and a bounded graceful shutdown that ends every running job with ``unavailable`` so the gateway can fail over at once.

Idle-time self-training (ADR-023, NODE-SPEC sections 3.2 and 10): when the operator enabled the ``self_training``
block, the heartbeat reports whether the node is idle by its own readings, and ``eval_job`` commands run through
``selftrain_eval.EvalWorker``. ``eval_job`` and ``train_job`` are refused before any handler otherwise.

Instant pickup (NODE-SPEC section 4, added to this node 2026-11-15): ``run`` sends ``wait_ms`` with each heartbeat, so
a gateway that supports it hands a queued command over at once instead of at the next heartbeat. Without it a job
waited up to one heartbeat interval (about 1 s in the test stacks against about 10 ms for the Go node, PC load runs
2026-11-14). A held heartbeat ends at once when shutdown begins, and a gateway that claims a hold but answers early
with nothing cannot make the node spin.

Model commands (NODE-SPEC section 3.2): ``load_model`` and ``unload_model`` run on one background model worker, in the
order received, so a long download never stops the heartbeat loop (the gateway would otherwise take the node out of
routing until it ended). At most ``MAX_MODEL_QUEUE`` wait (CWE-770); the policy check runs when a command's turn comes.
"""
import http.client
import json
import logging
import os
import secrets
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import activity, crypto, embed, file_history, job_attest, joblog, logjson, hardware, lifecycle, model_info, policy as pol, pull_quota, reach, sandbox, selftrain, selftrain_eval, toolhost, workspace
from .config import HARD_MAX_MODELS, VERSION, parse_dial, read_enroll_token, read_platform
from .executor import Executor
from .httpx import AbortableStream, Http, HttpError
from .models import DEFAULT_CATALOG, select_models
from .ollama import OllamaClient

log = logging.getLogger("p2pnode")
GB = 2**30
# Model commands waiting behind the running one (NODE-SPEC 3.2): room for an unload-then-load pair per model slot.
MAX_MODEL_QUEUE = 8
#: Longest hold a node asks for (NODE-SPEC 4); the Go gateway caps it at the same value and at a third of its
#: heartbeat timeout, so a held node never looks offline.
MAX_WAIT_MS = 10000


# Project-copy commands (NODE-SPEC 3.4) this node answers when workspace_root is set.
WORKSPACE_COMMANDS = ("workspace_materialize", "workspace_drop", "workspace_prune", "workspace_delta",
                      "workspace_tool")


def wait_ms(interval_s):
    """The hold ``run`` asks the gateway for: the heartbeat interval in whole milliseconds, at most MAX_WAIT_MS."""
    return int(min(round(float(interval_s) * 1000), MAX_WAIT_MS))
# pull's verdict when shutdown began during the download (not a quota verdict).
PULL_STOPPED = "shutting_down"


class Node:
    def __init__(self, cfg, ollama=None):
        self.cfg = cfg
        self.ident = crypto.Identity.load_or_create(cfg["identity_key_file"])
        self.ollama = ollama or OllamaClient(cfg["ollama_url"], allow_remote=cfg["ollama_allow_remote"])
        # gateway_dial: a loopback forwarder (p2preach dial) for a gateway behind NAT; TLS stays end to end (config.py).
        dial = parse_dial(cfg["gateway_dial"]) if cfg.get("gateway_dial") else None
        # reach.relays: the same forwarder in-process (reach.py, ADR-026 phase 2b), so no p2preach binary is needed.
        # SECURITY: loopback only, fixed gateway id and port; TLS to the gateway is still end to end (CWE-441, CWE-295).
        self.reach = reach.RelayForwarder.from_config(cfg["gateway_url"], cfg.get("reach") or {})
        if self.reach is not None:
            dial = self.reach.start()
        self.gw = Http(cfg["gateway_url"], cfg["tls"], dial=dial)
        self.verifier = crypto.EnvelopeVerifier(cfg["gateway_id"], bytes.fromhex(cfg["gateway_public_key_hex"]))
        self.token = None
        # Sent only on hello; never logged (CWE-532).
        self._enroll_token = read_enroll_token(cfg.get("enroll_token_file", ""))
        # Capability record v1 (routing hint; the gateway validates it), or None.
        self.platform = read_platform(cfg.get("platform_file", ""))
        self.hw = hardware.detect(cfg["hardware"])
        # The p2psandbox runner (sandbox_socket), or None: every run_job is refused then (sandbox.py).
        self.sandbox = sandbox.SandboxClient(cfg["sandbox_socket"]) if cfg.get("sandbox_socket") else None
        # Set while a run_job is forwarded (one at a time); sandbox_up is whether the last capabilities had a
        # sandbox record, sandbox_check when the runner was last asked (monotonic seconds; refresh_sandbox).
        self._sandbox_busy = threading.Lock()
        # Project copies (workspace.py, NODE-SPEC 3.4): only with workspace_root set (off by default, NIST CM-7).
        self.workspaces = (workspace.Manager(cfg["workspace_root"], cfg["workspace_max_bytes"])
                           if cfg.get("workspace_root") else None)
        # Workspace tools (toolhost.py, tools_v1): the pinned fs-workspace toolkit under Node.js, only with
        # mcp_host.enabled and project copies on. A failure to start raises, so the node does not start with tools
        # silently missing (as the Go node); an embedding app checks for Node.js first.
        self.tools = None
        self._tools_up = False
        mh = toolhost.validate(cfg.get("mcp_host"))
        if mh["enabled"] and self.workspaces is not None:
            wm = self.workspaces
            self.tools = toolhost.ToolHost(mh, wm.root, {"max_file_bytes": wm.max_file,
                                                         "max_workspace_bytes": wm.max_copy,
                                                         "max_entries": wm.max_files})
        self._sandbox_up = False
        self._sandbox_check = 0.0
        self.executor = Executor(cfg, self.ollama, self.post_event, self.ident)
        # Activity list for the desktop app (activity.py, NODE-SPEC 9.1): metadata of the last commands, loopback only.
        self.act = activity.Activity()
        self.pool = ThreadPoolExecutor(max_workers=cfg["max_concurrent_jobs"])
        # SECURITY: bounds concurrent model_info commands (NODE-SPEC 3.2 "Model metadata", CWE-770).
        self.model_info_slots = threading.BoundedSemaphore(model_info.MAX_RUNNING)
        self.stop = threading.Event()
        self.model_lock = threading.Lock()
        # Verified load_model/unload_model commands waiting for the model worker; _model_busy is set while it runs.
        # Both are guarded by _model_q_lock.
        self._model_q = []
        self._model_q_lock = threading.Lock()
        self._model_busy = threading.Event()
        self.registered = False
        self.backoff = 1.0
        # Instant pickup: when model housekeeping (reconcile, auto_load, sandbox refresh) last ran. Held heartbeats come
        # back to back, so housekeeping runs at most once per interval, as it did when cycles were one interval apart.
        self._last_housekeeping = 0.0
        self.drained = True  # False after a shutdown that had to abandon jobs (the CLI then exits at once)
        # Set while a background auto-load is running, so each heartbeat starts at most one.
        self._autoload_busy = threading.Event()
        # idle judges the node's own readings for idle-time self-training (selftrain.py); it never starts work.
        self.idle = selftrain.IdleTracker()
        # evals runs at most one idle eval_job at a time (selftrain_eval.py).
        self.evals = selftrain_eval.EvalWorker(self)
        # Test seam: when set it may overwrite host readings of an idle probe (the load average and the power source
        # of a CI runner are not under a test's control). Never set in production.
        self._probe_hook = None
        if cfg["allow_pull"] and pull_quota.quota_bytes(cfg["max_model_disk_gb"]) == 0:
            # NODE-SPEC section 4.1: without a quota every pull is refused; say so once instead of failing silently.
            log.warning("allow_pull is on but max_model_disk_gb is 0: every model pull is refused until a quota is set")

    # ---- gateway session ----
    def _auth_headers(self):
        return {"Authorization": "Bearer " + self.token}

    def register(self):
        cn = secrets.token_bytes(32)
        hello = self.gw.json("POST", "/v1/node/hello", {
            "protocol_version": 1, "protocol_min": 1, "protocol_max": 1, "client_nonce_hex": cn.hex(),
            "identity": {"peer_id": self.ident.peer_id, "public_key_hex": self.ident.public_key.hex(),
                         "key_algorithm": "ed25519"}},
            {"Authorization": "Bearer " + self._enroll_token} if self._enroll_token else None)
        if hello.get("gateway_id") != self.cfg["gateway_id"]:
            raise RuntimeError("gateway identity mismatch")  # SECURITY: refuse unexpected gateway (CWE-345)
        sn = bytes.fromhex(hello["server_nonce_hex"])
        sig = self.ident.sign(crypto.auth_bytes(cn, sn, self.cfg["gateway_id"]))
        auth = self.gw.json("POST", "/v1/node/auth", {"peer_id": self.ident.peer_id, "signature_hex": sig.hex()})
        self.token = auth["session_token"]
        self.gw.json("POST", "/v1/node/capabilities", self.capabilities(), self._auth_headers())
        self.registered = True
        logjson.set_peer_id(self.ident.peer_id)  # PRC-E-11: peer_id field of the JSON job logs
        log.info("registered as %s", self.ident.peer_id)

    def _authed(self, path, obj):
        try:
            return self.gw.json("POST", path, obj, self._auth_headers())
        except HttpError as e:
            if e.status == 401:
                self.registered = False
            raise

    def _send(self, path, body, retry):
        """POST an authenticated request; with ``retry`` follow the NODE-SPEC 11 retry rule (bounded, never during
        shutdown)."""
        if not retry:
            return self._authed(path, body)
        return lifecycle.send_with_retry(lambda: self._authed(path, body),
                                         lambda e: e.status if isinstance(e, HttpError) else 0, self.stop.is_set)

    def post_event(self, job_id, event):
        # Terminal events are retried: a lost "completed" would leave the user waiting for the job timeout.
        terminal = isinstance(event, dict) and event.get("type") in lifecycle.TERMINAL_EVENTS
        if terminal:
            joblog.ended(job_id, event)  # NODE-SPEC 12: ids and the outcome only
        try:
            self._send("/v1/node/events", {"job_id": job_id, "event": event}, terminal)
        except Exception as e:  # event delivery is best effort; terminal state is also visible via heartbeat
            log.warning("event post failed: %s", e)

    # ---- state ----
    def _backend_down(self):
        """True while the backend breaker is open (breaker.py); a test double without one is never down."""
        down = getattr(self.ollama, "down", None)
        return bool(down()) if callable(down) else False

    def _loaded(self):
        """The loaded models of the local Ollama that this node serves (see _reported), for every caller.

        SECURITY: on a shared Ollama (the host Ollama behind ollama-guard) the owner's own models are neither
        advertised to the gateway (CWE-200) nor counted, unloaded or treated as "something is loaded" by auto_load
        and the limits (NIST AC-3), as in the Go node (NODE-SPEC section 10).
        """
        try:
            return self._reported(self.ollama.ps())
        except Exception:
            return []

    def _allowed_names(self):
        """The model names this node serves: ``allowed_models``, or the default catalog when that list is empty."""
        return set(self.cfg["allowed_models"]) or {m["name"] for m in DEFAULT_CATALOG}

    def _name_allowed(self, name, names=None):
        """True when ``name`` is one this node serves (the same rule as the policy's allowed digests)."""
        names = self._allowed_names() if names is None else names
        return isinstance(name, str) and (name in names or name.split(":")[0] + ":latest" in names)

    def _reported(self, models):
        """Only the entries of ``models`` (dicts with "name") that this node serves.

        SECURITY: an Ollama shared with other programs or users may hold models this node must not serve; their
        names and digests are not sent to the gateway (CWE-200, NIST AC-4).
        """
        names = self._allowed_names()
        return [m for m in models if self._name_allowed(m.get("name"), names)]

    def capabilities(self):
        # SECURITY: only models this node serves are reported (CWE-200; see _reported).
        loaded = self._loaded()
        try:
            model_names = [t.get('name') for t in self._reported(self.ollama.tags())]
        except Exception:
            model_names = []
        devices = [{"index": g.get("index", i), "vendor": g.get("vendor", ""), "model": g.get("model", ""),
                    "vram_total_bytes": int(g.get("vram_gb", 0) * GB),
                    "vram_free_bytes": int(g.get("vram_free_gb", g.get("vram_gb", 0)) * GB),
                    "backend": g.get("backend") or hardware.default_backend(g.get("vendor", "")),
                    "driver": g.get("driver", "")} for i, g in enumerate(self.hw["gpus"])]
        if not devices:
            devices = [{"index": 0, "vendor": "", "model": "cpu", "vram_total_bytes": 0, "vram_free_bytes": 0,
                        "backend": "cpu"}]
        caps = {"peer_id": self.ident.peer_id, "node_name": self.cfg["node_name"], "cpu_cores": self.hw["cpu_cores"],
                "system_ram_bytes": int(self.hw["ram_gb"] * GB), "devices": devices,
                "max_loaded_models": min(self.cfg["max_loaded_models"], HARD_MAX_MODELS),
                # The node's own opt-in to public-network work; the gateway routes such work only to nodes saying true.
                "serve_public_network": self.cfg["serve_public_network"],
                # ADR-032: the node's own opt-out of master gateway work (default true); routed only when true.
                "serve_master": self.cfg["serve_master"],
                "loaded": [{"digest": m["digest"], "name": m["name"], "vram_bytes": m["vram_bytes"]} for m in loaded],
                "mode": self.cfg["mode"], "recommended_models": self.recommended(), "models": model_names, "compression": ["gzip"],
                "version": VERSION,
                # NODE-SPEC 7: the node's own job limits, so a gateway sends no more work than it would accept.
                "limits": {"max_concurrent_jobs": int(self.cfg["max_concurrent_jobs"]),
                           "rate_limit_per_min": int(self.cfg["rate_limit_per_min"])},
                # Node-level features outside the sandbox (NODE-SPEC 3.2): embed_v1 = this node answers "embed",
                # model_info_v1 = it answers "model_info", job_attest_v1 = it co-signs paid jobs (job_attest.py).
                "features": [embed.FEATURE, model_info.FEATURE, job_attest.FEATURE],
                # SECURITY: engine lanes (NR-9, NODE-SPEC 3.2 `engines`): this node serves inference only through Ollama, so it
                # advertises exactly that lane and never a NEXUS lane it cannot serve (honest adverts, CWE-345). The
                # gateway uses the list only to order or narrow nodes that passed its own filters (NIST AC-6).
                "engines": [{"kind": "ollama"}],
                # The node's own opt-in to idle work; the gateway sends eval_job only to a node saying enabled with the kind.
                "self_training": selftrain.caps(self.cfg)}
        if self.platform is not None:
            caps["platform"] = self.platform
        if self.workspaces is not None:
            # NODE-SPEC 3.4: the gateway sends workspace_* commands only to a node that lists them here.
            caps["workspace"] = self.workspaces.caps()
            # tools_v1 is listed only while the toolkit runs, so the gateway stops sending workspace_tool at once.
            self._tools_up = self.tools is not None and self.tools.ready()
            if self._tools_up:
                caps["workspace"]["features"].append(toolhost.FEATURE)
                caps["workspace"]["tools"] = self.tools.describe()
        sb = self.sandbox.info() if self.sandbox is not None else None
        if sb is not None:
            # The runner's own limits and platform record: the gateway routes run_job by these. This node downloads
            # inputs by reference (inputs_v1), forwards process sessions (sessions_v1) and, with project copies on,
            # sends snapshots of them (workspace_v1).
            sb["node_features"] = [sandbox.RUN_INPUTS_FEATURE, sandbox.SESSIONS_FEATURE]
            if self.workspaces is not None:
                sb["node_features"].append(workspace.SNAPSHOT_FEATURE)
            caps["sandbox"] = sb
        self._sandbox_up = sb is not None
        return caps

    def refresh_sandbox(self):
        """Re-send capabilities when the runner has appeared or gone since they were last sent (at most one check per
        30 s), so the gateway stops routing runs to a runner that stopped, or starts once it is up."""
        if self.sandbox is None:
            return
        now = time.monotonic()
        if self._sandbox_check and now - self._sandbox_check < 30:
            return
        self._sandbox_check = now
        if (self.sandbox.info() is not None) != self._sandbox_up:
            try:
                self._authed("/v1/node/capabilities", self.capabilities())
            except Exception as e:  # best effort; retried at the next check
                log.warning("capabilities refresh failed: %s", e)

    def refresh_tools(self):
        """Re-send capabilities when the toolkit has stopped or come back since they were last sent."""
        if self.tools is None or self.tools.ready() == self._tools_up:
            return
        try:
            self._authed("/v1/node/capabilities", self.capabilities())
        except Exception as e:  # best effort; retried at the next heartbeat
            log.warning("capabilities refresh failed: %s", e)

    def recommended(self):
        return select_models(self.hw, DEFAULT_CATALOG, self.cfg["max_loaded_models"])

    def worker_status(self):
        gpus = self.hw["gpus"]
        live = hardware.query_gpus() if gpus else []
        loaded = self._loaded()
        st = {"cpu_util_pct": hardware.cpu_util_pct(),
              "gpu_util_pct": max([g["util_pct"] for g in live] or [0.0]),
              "temperature_c": max([g["temp_c"] for g in live] or [0.0]),
              "vram_free_bytes": int(sum(g.get("vram_free_gb", 0) for g in live) * GB),
              "loaded": [{"digest": m["digest"], "name": m["name"], "vram_bytes": m["vram_bytes"]} for m in loaded],
              "active_jobs": self.executor.active_jobs()}
        if self.cfg["self_training"]["enabled"]:
            # Idle-time self-training (ADR-023): the node, not the gateway, decides when it is idle; the gateway may
            # send idle work only after idle_ready and only of a kind the capabilities listed. A node that did not
            # opt in sends neither field.
            ready, blocked = self.idle.observe(self.cfg, self.idle_probe(live, loaded))
            st["idle_ready"], st["idle_blocked_by"] = ready, blocked
        return st

    def idle_probe(self, live=None, loaded=None):
        """Gather the node's own readings for the idle detector (selftrain.IdleProbe).

        :param live: the GPU probe of this moment when the caller already took one (so the vendor tools are not
            started twice per heartbeat), else None. :param loaded: likewise the loaded-model list.

        SECURITY: every value is measured here, by the node; nothing comes from the gateway (ADR-006, NODE-SPEC 4).
        """
        if live is None:
            live = hardware.query_gpus() if self.hw["gpus"] else []
        if loaded is None:
            loaded = self._loaded()
        ram_pct, _ = hardware.ram_status(self.hw["ram_gb"] * GB)
        on_battery, age, age_known = selftrain.host_idle_readings()
        p = selftrain.IdleProbe(
            active_jobs=self.executor.active_jobs(), sandbox_busy=self._sandbox_busy.locked(),
            auto_load_busy=self._autoload_busy.is_set() or self._model_busy.is_set(), idle_work_busy=self.evals.busy(),
            cpu_util_pct=hardware.cpu_util_pct(), ram_util_pct=ram_pct,
            gpu_util_pct=max([g["util_pct"] for g in live] or [0.0]), gpu_known=bool(live),
            loaded_models=len(loaded), temp_c=max([g["temp_c"] for g in live] or [0.0]),
            on_battery=on_battery, user_input_age_s=age, user_input_known=age_known, **selftrain.clock())
        if self._probe_hook is not None:
            self._probe_hook(p)
        return p

    def _policy(self, extra_digests=()):
        allowed_names = self._allowed_names()
        try:
            tags = self.ollama.tags()
        except Exception:
            tags = []
        digests = {t["digest"] for t in tags if self._name_allowed(t["name"], allowed_names)}
        return {"enabled": True, "mode": self.cfg["mode"], "trusted_gateways": [self.cfg["gateway_id"]],
                "allowed_digests": sorted(digests | set(extra_digests)),
                "max_loaded_models": self.cfg["max_loaded_models"], "max_context_tokens": self.cfg["max_context_tokens"],
                "max_gpu_util_pct": self.cfg["max_gpu_util_pct"], "max_cpu_util_pct": self.cfg["max_cpu_util_pct"],
                "max_temp_c": self.cfg["max_temp_c"], "max_ram_util_pct": self.cfg["max_ram_util_pct"]}, tags

    # ---- command handling ----
    def handle_envelope(self, env):
        cmd = None
        try:
            cmd = self.verifier.verify(env)
        except crypto.EnvelopeError as e:
            log.warning("rejected envelope: %s", e.code)
            code = {"untrusted_gateway": "permission_denied", "expired": "expired", "replay": "replay"}.get(e.code, "unauthenticated")
            # SECURITY: an unverified envelope's payload is not trusted, so only "unverified" and the code are kept.
            self.act.refused("unverified", code)
            self._result(str((env or {}).get("command_id", "")) if isinstance(env, dict) else "", False, code, e.code)
            return
        # SECURITY: a node that did not opt in never runs public-network work (serve_public_network, default
        # false). One gate for every command type, before any handler; the gateway filters too, this is the
        # node's own enforcement (CWE-636, NIST AC-6). Health checks and cancels carry no user data.
        ctype = cmd.get("type", "")
        body = cmd.get(ctype) if isinstance(cmd.get(ctype), dict) else {}
        # Every verified command is recorded once; _result ends it with its outcome (metadata only, CWE-200).
        self.act.begin(str(cmd.get("command_id", "")), ctype, body)
        # ADR-032: the same gate for the master gateway's origin "master" and serve_master (opt-out).
        origin = body.get("origin")
        refused = (origin == "public_network" and not self.cfg["serve_public_network"]) or \
            (origin == "master" and not self.cfg["serve_master"])
        if refused and ctype not in ("health_check", "cancel_job", "cancel_run"):
            if ctype == "run_inference":
                self.executor.counters["jobs_rejected"] += 1
                self.post_event(str(body.get("job_id", "")), {"type": "error", "error": {"code": "permission_denied", "message": "origin_denied"}})
            self._result(str(cmd.get("command_id", "")), False, "permission_denied", "origin_denied")
            return
        # SECURITY: idle-work commands (eval_job, train_job; ADR-023) run only on a node whose operator enabled
        # self_training and listed the kind; refused here before any handler, so the opt-in cannot be bypassed by a
        # gateway that ignores the capabilities report (CWE-636, NIST AC-6). train_job has no handler: an allowed
        # one still ends as unknown_op below.
        is_idle_work, allowed = selftrain.idle_work_allowed(self.cfg, ctype)
        if is_idle_work and not allowed:
            self._result(str(cmd.get("command_id", "")), False, "permission_denied", "self_training_disabled")
            return
        if ctype == "eval_job":
            # Passed the idle-work gate above (self_training enabled, kind eval listed); see selftrain_eval.py.
            self.evals.handle(str(cmd.get("command_id", "")), cmd.get("eval_job"))
            return
        if ctype == "run_job":
            # Forwarded with the original signed envelope so the runner can verify it itself.
            self.handle_run_job(env, cmd, body)
            return
        if ctype == "cancel_run":
            # Also forwarded unchanged: the runner checks the gateway's signature and the job id.
            self.handle_cancel_run(env, cmd)
            return
        if ctype in ("session_open", "session_op"):
            # Process sessions: forwarded unchanged; the runner verifies them and holds the session.
            self.handle_session(env, cmd, ctype, body)
            return
        if ctype in WORKSPACE_COMMANDS and self.workspaces is not None:
            # Project copies (NODE-SPEC 3.4); without workspace_root these end as unknown_op below.
            self.handle_workspace(cmd, ctype, body)
            return
        if ctype in ("load_model", "unload_model"):
            # A pull or a large load can take minutes: run it on the model worker so heartbeats go on.
            self.enqueue_model(cmd)
            return
        self.handle_command(cmd)

    def enqueue_model(self, cmd):
        """Queue a verified load_model/unload_model for the model worker, starting the worker when none runs.

        Security: refuses with ``resource_exhausted`` / ``model queue full`` past ``MAX_MODEL_QUEUE`` waiting commands
        (CWE-770, CWE-400) and with ``unavailable`` once shutdown began (NODE-SPEC 11). The command's own policy check
        (allow-list, mode, model cap, memory, disk quota) runs in ``handle_command`` when its turn comes.
        """
        cid = str(cmd.get("command_id", ""))
        if self.stop.is_set():
            self._result(cid, False, "unavailable", "shutting down")
            return
        with self._model_q_lock:
            if len(self._model_q) >= MAX_MODEL_QUEUE:
                full = True
            else:
                full = False
                self._model_q.append(cmd)
                start = not self._model_busy.is_set()
                if start:
                    self._model_busy.set()
        if full:
            self._result(cid, False, "resource_exhausted", "model queue full")
            return
        if start:
            threading.Thread(target=self._model_worker, name="model-worker", daemon=True).start()

    def _model_worker(self):
        """Run queued model commands one at a time, in order; exit when the queue is empty."""
        while True:
            with self._model_q_lock:
                if not self._model_q:
                    self._model_busy.clear()
                    return
                cmd = self._model_q.pop(0)
            if self.stop.is_set():
                # NODE-SPEC 11: once shutdown has begun no model change starts.
                self._result(str(cmd.get("command_id", "")), False, "unavailable", "shutting down")
                continue
            try:
                self.handle_command(cmd)
            except Exception:  # handle_command reports its own failures; never let the worker die with work queued
                log.exception("model command failed")

    def wait_model_idle(self, timeout):
        """Wait up to ``timeout`` seconds for the model worker to finish; True when it did."""
        end = time.monotonic() + timeout
        while self._model_busy.is_set():
            if time.monotonic() >= end:
                return False
            time.sleep(0.02)
        return True

    def handle_run_job(self, env, cmd, body):
        """Apply the node's own policy to a verified run_job, then forward it to the runner in the background.

        Security: deny by default without a runner, mode and origin rules as for run_inference (sandbox.run_job_refusal;
        NIST CM-7, AC-3); one job at a time (CWE-770); no job starts once shutdown has begun (NODE-SPEC 11).
        """
        cid = str(cmd.get("command_id", ""))
        refusal = sandbox.run_job_refusal(self.cfg, body)
        if refusal:
            self._result(cid, False, *refusal)
            return
        try:
            inputs, grant = sandbox.parse_run_inputs(body)
            ref = self._snapshot_ref(body)
        except (sandbox.SandboxError, workspace.WorkspaceError) as e:
            self._result(cid, False, e.code, e.message)
            return
        if self.stop.is_set():
            self._result(cid, False, "unavailable", "shutting down")
            return
        if not self._sandbox_busy.acquire(blocking=False):
            self._result(cid, False, "resource_exhausted", "sandbox busy")
            return

        def unauthorized():
            self.registered = False  # register again on the next cycle

        def work():
            try:
                data = (sandbox.fetch_run_inputs(self.gw, self._auth_headers, inputs, grant, self.stop, unauthorized)
                        if inputs else None)
                files = self.workspaces.snapshot(ref) if ref is not None else None
                out = self.sandbox.run(env, sandbox.wall_timeout(body), data, files)
            except (sandbox.SandboxError, workspace.WorkspaceError) as e:
                self._result(cid, False, e.code, e.message)
            except Exception:
                log.exception("run_job forward failed")
                self._result(cid, False, "internal", "sandbox call failed")
            else:
                self._result(cid, True, result=out)
            finally:
                self._sandbox_busy.release()

        threading.Thread(target=work, name="run-job", daemon=True).start()

    def handle_session(self, env, cmd, ctype, body):
        """Apply the node's own policy to a verified session_open or session_op, then forward it in the background.

        Security: sandbox.session_refusal (deny by default, mode and origin rule except for close and stop; NIST CM-7,
        AC-3); no new session once shutdown has begun; inputs by reference checked before any download, as for
        run_job. The runner allows one session or job at a time (it answers resource_exhausted), so the node holds no
        lock of its own and a close is never queued behind other work.
        """
        cid = str(cmd.get("command_id", ""))
        refusal = sandbox.session_refusal(self.cfg, ctype, body)
        if refusal:
            self._result(cid, False, *refusal)
            return
        inputs, grant, ref = [], "", None
        if ctype == "session_open":
            if self.stop.is_set():
                self._result(cid, False, "unavailable", "shutting down")
                return
            try:
                inputs, grant = sandbox.parse_run_inputs(body)
                ref = self._snapshot_ref(body)
            except (sandbox.SandboxError, workspace.WorkspaceError) as e:
                self._result(cid, False, e.code, e.message)
                return

        def unauthorized():
            self.registered = False  # register again on the next cycle

        def work():
            try:
                if ctype == "session_op":
                    out = {"result": self.sandbox.session_op(env)}
                else:
                    data = (sandbox.fetch_run_inputs(self.gw, self._auth_headers, inputs, grant, self.stop,
                                                     unauthorized) if inputs else None)
                    files = self.workspaces.snapshot(ref) if ref is not None else None
                    out = {"result": self.sandbox.session_open(env, data, files)}
            except (sandbox.SandboxError, workspace.WorkspaceError) as e:
                self._result(cid, False, e.code, e.message)
            except Exception:
                log.exception("%s forward failed", ctype)
                self._result(cid, False, "internal", "sandbox call failed")
            else:
                self._result(cid, True, **out)

        threading.Thread(target=work, name=ctype.replace("_", "-"), daemon=True).start()

    def _snapshot_ref(self, body):
        """The checked ``workspace`` field of a run_job or session_open, or None when it has none.

        Raises:
            workspace.WorkspaceError: a malformed field (``invalid_argument``). Refused before any download or lock.
        Security: only reached with project copies on (run_job_refusal / session_refusal refuse a snapshot
        otherwise; NIST CM-7).
        """
        raw = body.get("workspace")
        if raw is None or self.workspaces is None:
            return None
        return workspace.parse_snapshot_ref(raw)

    def handle_workspace(self, cmd, ctype, body):
        """Run one verified workspace_materialize, _drop, _prune, _delta or _tool command (NODE-SPEC 3.4).

        Security: policy op WORKSPACE first: refused when the node is DISABLED or the origin is not served by its
        mode, as for run_inference, because a copy holds the same kind of user data as a prompt (NIST AC-3). A
        materialize downloads and a delta uploads, so they run in the background; drop and prune run at once, so a prune finishes before
        any later command of the same heartbeat. Errors carry fixed codes and texts only (CWE-209).
        """
        cid = str(cmd.get("command_id", ""))
        mode = self.cfg.get("mode", "PUBLIC")
        if mode == "DISABLED":
            self._result(cid, False, "permission_denied", "disabled")
            return
        allowed = sandbox.ORIGIN_ALLOWED.get(mode)
        if allowed is not None and (body.get("origin") or "public") not in allowed:
            self._result(cid, False, "permission_denied", "origin_denied")
            return

        def run(fn):
            try:
                res = fn()
            except workspace.WorkspaceError as e:
                self._result(cid, False, e.code, e.message)
            except Exception:
                log.exception("%s failed", ctype)
                self._result(cid, False, "internal", "workspace command failed")
            else:
                # The result fields go at the top level of the command result, next to command_id and ok, as the Go
                # node sends them and the Go gateway reads them (checkSyncResult). Fixed 2026-11-17: they were
                # nested under "result", so a real gateway refused every copy as manifest_mismatch.
                self._result(cid, True, **res)

        if ctype in ("workspace_materialize", "workspace_delta", "workspace_tool"):
            if self.stop.is_set():
                self._result(cid, False, "unavailable", "shutting down")
                return
            if ctype == "workspace_materialize":
                work = lambda: self.workspaces.materialize(body, self._fetch_file, self.stop)  # noqa: E731
            elif ctype == "workspace_delta":
                work = lambda: self.workspaces.delta(body, self._upload_file, self.stop)  # noqa: E731
            else:
                # A tool call may take up to call_timeout_s: in the background too, bounded by max_concurrent.
                work = lambda: toolhost.run_workspace_tool(self.tools, self.workspaces, body, self.stop)  # noqa: E731
            threading.Thread(target=run, args=(work,), name="workspace-sync", daemon=True).start()
        elif ctype == "workspace_drop":
            run(lambda: self.workspaces.drop(body))
        else:
            run(lambda: self.workspaces.prune(body))

    def _fetch_file(self, file_id, grant, size, timeout):
        """One granted file from the gateway's node listener: ``(status, data, retry_after)``.

        Security: the session token and the grant go in headers to the configured gateway only, never in a URL or a
        log; the read stops at ``size`` + 1 bytes (CWE-400). A 401 makes the node register again.
        """
        hdr = dict(self._auth_headers())
        hdr["X-P2P-Grant"] = grant
        try:
            status, data, wait = self.gw.download("/v1/node/files/" + file_id, hdr, size, timeout)
        except http.client.HTTPException as e:  # a broken answer counts as an unreachable gateway
            raise OSError("gateway answer unreadable") from e
        if status == 401:
            self.registered = False
        return status, data, wait

    def _upload_file(self, path, data, sha256, grant, timeout):
        """Send one changed file of a delta to the gateway's ``POST /v1/node/files``: ``(status, body, retry_after)``.

        Security: the session token and the grant go in headers to the configured gateway only, never in a URL or a
        log; the path is percent-encoded (it was validated as a portable relative path); the gateway hashes what it
        receives against ``X-Content-SHA256`` (CWE-345). A 401 makes the node register again.
        """
        hdr = dict(self._auth_headers())
        hdr["X-P2P-Grant"] = grant
        hdr["X-Content-SHA256"] = sha256
        hdr["X-P2P-Path"] = urllib.parse.quote(path, safe="")
        try:
            status, answer, wait = self.gw.upload("/v1/node/files", hdr, data, timeout)
        except http.client.HTTPException as e:  # a broken answer counts as an unreachable gateway
            raise OSError("gateway answer unreadable") from e
        if status == 401:
            self.registered = False
        return status, answer, wait

    def handle_cancel_run(self, env, cmd):
        """Forward a verified cancel_run to the runner in the background; reports {"cancelled": bool}.

        Accepted in every mode: stopping a job never starts work. Security: the runner decides which job stops from the
        signed envelope (CWE-345); deny by default without a runner (NIST CM-7).
        """
        cid = str(cmd.get("command_id", ""))
        if self.sandbox is None:
            self._result(cid, False, "permission_denied", "sandbox_disabled")
            return

        def work():
            try:
                cancelled = self.sandbox.cancel(env)
            except sandbox.SandboxError as e:
                self._result(cid, False, e.code, e.message)
            except Exception:
                log.exception("cancel_run forward failed")
                self._result(cid, False, "internal", "sandbox call failed")
            else:
                self._result(cid, True, result={"cancelled": cancelled})

        threading.Thread(target=work, name="cancel-run", daemon=True).start()

    def _result(self, command_id, ok, code=None, msg="", **extra):
        # SECURITY: the activity list keeps only ok and the code, never msg or the result body (CWE-200).
        self.act.end(command_id, ok, code)
        body = {"command_id": command_id, "ok": ok}
        if not ok:
            body["error"] = {"code": code, "message": msg}
        body.update(extra)
        try:
            self._send("/v1/node/command_result", body, True)
        except Exception as e:
            log.warning("command_result failed: %s", e)

    def handle_command(self, cmd):
        cid = str(cmd.get("command_id", ""))
        ctype = cmd.get("type", "")
        body = cmd.get(ctype) if isinstance(cmd.get(ctype), dict) else {}
        # SECURITY: embed and model_info are authorized exactly as run_inference (mode, origin, allow-list, loaded
        # model, limits), so neither is a way around a rule that blocks a chat (NIST AC-3).
        op = {"load_model": "LOAD_MODEL", "unload_model": "UNLOAD_MODEL", "run_inference": "RUN_INFERENCE",
              "embed": "RUN_INFERENCE", "model_info": "RUN_INFERENCE", "cancel_job": "CANCEL_JOB",
              "health_check": "HEALTH_CHECK"}.get(ctype, "")
        digest = (body.get("model") or {}).get("digest", "") if ctype == "load_model" else \
            body.get("digest", "") if ctype == "unload_model" else body.get("model_digest", "")
        extra = []
        if ctype == "load_model" and self.cfg["allow_pull"]:
            n = (body.get("model") or {}).get("name", "")
            if n in set(self.cfg["allowed_models"]) or (not self.cfg["allowed_models"] and n in {m["name"] for m in DEFAULT_CATALOG}):
                extra.append(digest)
        pcfg, tags = self._policy(extra)
        loaded = self._loaded()
        live = hardware.query_gpus() if self.hw["gpus"] else []
        # SECURITY: resource readings are taken here, by the node, never from the gateway (NODE-SPEC section 4).
        ram_pct, ram_avail = hardware.ram_status(self.hw["ram_gb"] * GB)
        state = {"loaded": [m["digest"] for m in loaded], "gpu_util_pct": max([g["util_pct"] for g in live] or [0.0]),
                 "cpu_util_pct": hardware.cpu_util_pct(), "temp_c": max([g["temp_c"] for g in live] or [0.0]),
                 "ram_util_pct": ram_pct, "mem_free_bytes": hardware.mem_free_bytes(ram_avail, self.hw["ram_gb"] * GB, live)}
        size = next((t.get("size", 0) for t in tags if t["digest"] == digest), 0) if ctype == "load_model" else 0
        ctx = (body.get("options") or {}).get("context_tokens", 0) or 0
        req = {"gateway_id": self.cfg["gateway_id"], "op": op, "model_digest": digest if isinstance(digest, str) else "",
               "context_tokens": int(ctx) if isinstance(ctx, (int, float)) else 0, "origin": body.get("origin", "public"),
               "model_size_bytes": size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else 0}
        verdict = pol.authorize(pcfg, req, state)
        if verdict != "ok" and ctype == "run_inference" and self._backend_down():
            # The backend is unreachable (breaker.py): say so at once, so the gateway fails over now.
            verdict = "backend unreachable"
        if verdict != "ok":
            code = "resource_exhausted" if verdict in ("too_many_models", "overloaded", "insufficient_memory") else \
                "invalid_argument" if verdict in ("bad_digest", "unknown_op", "context_too_large") else \
                "unavailable" if verdict == "backend unreachable" else "permission_denied"
            if ctype == "run_inference":
                self.executor.counters["jobs_rejected"] += 1
                self.post_event(str(body.get("job_id", "")), {"type": "error", "error": {"code": code, "message": verdict}})
            self._result(cid, False, code, verdict)
            return
        try:
            if ctype == "health_check":
                self._result(cid, True, capabilities=self.capabilities())
            elif ctype == "cancel_job":
                self.executor.cancel(str(body.get("job_id", "")))
                self._result(cid, True)
            elif ctype == "load_model":
                self._load(cid, body["model"], tags)
            elif ctype == "unload_model":
                name = next((m["name"] for m in loaded if m["digest"] == digest), None)
                with self.model_lock:
                    self.ollama.unload(name)
                self._result(cid, True)
            elif ctype == "run_inference":
                job_id = str(body.get("job_id", ""))
                name = next((m["name"] for m in loaded if m["digest"] == digest), None)
                if not job_id or not name:
                    self._result(cid, False, "invalid_argument", "bad job")
                    return
                # NODE-SPEC 11: once shutdown has begun no job starts, even from the last heartbeat's commands.
                err = "unavailable" if self.stop.is_set() else self.executor.admit(job_id)
                if err:
                    self.post_event(job_id, {"type": "error", "error": {"code": err, "message": "busy"}})
                    self._result(cid, False, err, "busy")
                    return
                joblog.accepted(job_id, body)  # NODE-SPEC 12: ties this job to the gateway's request id
                self.post_event(job_id, {"type": "queued"})
                self.pool.submit(self.executor.run, job_id, name, body)
                self._result(cid, True)
            elif ctype == "embed":
                name = next((m["name"] for m in loaded if m["digest"] == digest), None)
                self._embed(cid, body, name)
            elif ctype == "model_info":
                name = next((m["name"] for m in loaded if m["digest"] == digest), None)
                self._model_info(cid, body, name)
        except Exception as e:
            log.exception("command failed")
            self._result(cid, False, "internal", "command failed")

    def _embed(self, cid, body, name):
        """Start a policy-checked embed command (NODE-SPEC 3.2 "Embeddings") for the loaded model ``name``.

        Security: input bounds (``embed.parse``); the request takes a job slot, so ``max_concurrent_jobs``, the rate
        limit and shutdown apply and the idle detector sees it (CWE-770; NODE-SPEC 11); it runs off the heartbeat loop.
        """
        if not name:
            self._result(cid, False, "invalid_argument", "model not loaded")
            return
        try:
            rid, req = embed.parse(body)
        except embed.EmbedError as e:
            self._result(cid, False, e.code, str(e))
            return
        job_id = embed.JOB_PREFIX + rid
        # NODE-SPEC 11: no work starts once shutdown has begun; admit also applies max_concurrent_jobs and the rate.
        err = "unavailable" if self.stop.is_set() else self.executor.admit(job_id)
        if err:
            self._result(cid, False, err, "busy")
            return
        self.pool.submit(self._embed_run, cid, job_id, name, req)

    def _model_info(self, cid, body, name):
        """Start a policy-checked model_info command (NODE-SPEC 3.2 "Model metadata") for the loaded model ``name``.

        Security: request_id pattern; at most ``model_info.MAX_RUNNING`` at once and none after shutdown began
        (CWE-770); it runs off the heartbeat loop.
        """
        if not name:
            self._result(cid, False, "invalid_argument", "model not loaded")
            return
        if not model_info.valid_id(body):
            self._result(cid, False, "invalid_argument", "bad request_id")
            return
        if self.stop.is_set():
            self._result(cid, False, "unavailable", "shutting down")
            return
        if not self.model_info_slots.acquire(blocking=False):
            self._result(cid, False, "resource_exhausted", "busy")
            return
        # Its own short-lived thread, not the job pool, so a metadata ask never waits behind long chats.
        threading.Thread(target=self._model_info_run, args=(cid, name), daemon=True).start()

    def _model_info_run(self, cid, name):
        """Ask the backend for the metadata and send the reduced record; always frees the slot."""
        try:
            try:
                answer = self.ollama.show(name)
            except Exception:
                # SECURITY: the backend's error is not echoed (CWE-209).
                self._result(cid, False, "unavailable", "backend unavailable")
                return
            self._result(cid, True, model_info=model_info.reduce(answer))
        finally:
            self.model_info_slots.release()

    def _embed_run(self, cid, job_id, name, req):
        """Ask the backend for the vectors and send the result; always releases the job slot."""
        try:
            try:
                answer = self.ollama.embed(name, req)
            except Exception:
                # SECURITY: the backend's error is not echoed (CWE-209).
                self._result(cid, False, "unavailable", "backend unavailable")
                return
            try:
                out = embed.pack(answer, len(req["input"]))
            except embed.EmbedError as e:
                self._result(cid, False, e.code, str(e))
                return
            self._result(cid, True, embed=out)
        finally:
            self.executor.release(job_id)

    def _load(self, cid, model, tags):
        digest, name = model["digest"], model.get("name", "")
        with self.model_lock:
            local = next((t for t in tags if t["digest"] == digest), None)
            if not local:
                if not (self.cfg["allow_pull"] and name):
                    self._result(cid, False, "invalid_argument", "model not installed")
                    return
                verdict, after = self._pull(name, tags)
                if verdict == PULL_STOPPED:
                    self._result(cid, False, "unavailable", "shutting down")
                    return
                if verdict:
                    code, msg = pull_quota.RESULTS[verdict]
                    self._result(cid, False, code, msg)
                    return
                local = next((t for t in after if t["name"] == name), None)
                if not local or local["digest"] != digest:
                    # SECURITY: pulled content must match the signed digest (ADR-005, CWE-494)
                    self._result(cid, False, "invalid_argument", "digest mismatch")
                    return
            self.ollama.load(local["name"])
        self._result(cid, True, capabilities=self.capabilities())

    def _pull(self, name, tags):
        """Pull ``name`` within the model disk quota (NODE-SPEC section 4.1). Caller holds ``model_lock``.

        :param tags: ``/api/tags`` before the pull. Returns (verdict, tags after the pull); verdict "" means the pull
        finished inside the quota. Security: refuses without a quota, stops the download as soon as its announced
        layer sizes would cross the quota, and deletes a finished model that still leaves the disk above it (CWE-400,
        CWE-770).
        """
        q = pull_quota.PullQuota(pull_quota.quota_bytes(self.cfg["max_model_disk_gb"]), pull_quota.used_bytes(tags))
        verdict = q.start()
        if verdict:
            return verdict, tags
        stream = None
        try:
            stream = self.ollama.pull_stream(name)
            for ev in stream:
                if self.stop.is_set():
                    verdict = PULL_STOPPED  # NODE-SPEC 11: shutdown stops the download at its next progress line
                    break
                verdict = q.feed(ev)
                if verdict:
                    break  # closing the stream below cancels the download
        except Exception:
            log.warning("model pull failed")
            return pull_quota.FAILED, tags
        finally:
            if stream is not None:
                stream.close()
        if verdict:
            return verdict, tags
        try:
            after = self.ollama.tags()
        except Exception:
            return pull_quota.FAILED, tags
        verdict = q.finish(pull_quota.used_bytes(after))
        if verdict == pull_quota.EXCEEDED:
            try:
                self.ollama.delete(name)
            except Exception:
                log.warning("could not delete a pulled model that exceeds the disk quota")
        return verdict, after

    def reconcile(self):
        """Enforce the hard cap even if something outside the node loaded extra models."""
        cap = min(self.cfg["max_loaded_models"], HARD_MAX_MODELS)
        loaded = self._loaded()
        if len(loaded) > cap:
            # reconcile runs on the heartbeat loop: while a model command holds the lock (a pull can take minutes)
            # skip this round instead of waiting; a later cycle enforces the cap (NODE-SPEC 3.2, model commands).
            if not self.model_lock.acquire(blocking=False):
                return
            try:
                for m in sorted(loaded, key=lambda m: -m["size"])[: len(loaded) - cap]:
                    self.ollama.unload(m["name"])
            finally:
                self.model_lock.release()

    def auto_load(self):
        """Load one installed, allowed model when Ollama has none loaded (config ``auto_load``).

        The bridge only routes to models the node reports as *loaded* (``/api/ps``). After the
        provider's Ollama restarts nothing is loaded, so without this the node stayed online
        but unusable ("model not loaded on node", HTTP 503) until someone warmed it by hand.

        Picks the first entry of ``allowed_models`` that is installed (``/api/tags``), or the
        first installed recommended model when ``allowed_models`` is empty. Runs in a
        background thread so a slow load never delays heartbeats; at most one runs at a time.

        Security: never pulls (no network download, ``allow_pull`` is not consulted) and only
        loads a model the operator already allowed and installed, so a gateway cannot use it to
        make the node fetch or run anything new (deny by default, NIST SP 800-53 CM-7).
        Skipped when ``max_loaded_models`` is 0, so it never fights ``reconcile``.
        """
        if min(self.cfg["max_loaded_models"], HARD_MAX_MODELS) < 1:
            return
        if self._autoload_busy.is_set() or self._loaded():
            return
        try:
            installed = {t["name"] for t in self.ollama.tags()}
        except Exception:
            return
        candidates = list(self.cfg["allowed_models"]) or self.recommended()
        name = next((n for n in candidates if n in installed), None)
        if not name:
            return
        self._autoload_busy.set()

        def work():
            try:
                with self.model_lock:
                    self.ollama.load(name)
                log.info("auto-loaded %s", name)
            except Exception as e:  # logged, retried on a later heartbeat
                log.warning("auto-load of %s failed: %s", name, e)
            finally:
                self._autoload_busy.clear()

        threading.Thread(target=work, name="auto-load", daemon=True).start()

    # ---- loop ----
    def cycle(self, wait=0):
        """One round: housekeeping, a heartbeat, and the commands it brought.

        :param wait: with ``wait`` > 0 the heartbeat carries ``wait_ms`` (instant pickup, NODE-SPEC 4): a gateway that
            supports it answers as soon as a command is queued, or after ``wait`` ms, and says ``held: true``.
            Housekeeping then runs at most once per heartbeat interval. 0 (tests, ``--once``) is the plain heartbeat.
        :returns: ``(held, commands)``: whether the gateway held the request, and how many commands came back.

        Security: a held request is cut short when shutdown begins (a watcher aborts it), so a gateway cannot keep the
        node from stopping; the gateway client's own timeout still bounds it (CWE-400). The answer is size-capped and
        every command is verified by ``handle_envelope`` as before (at most 32 per heartbeat).
        """
        if not self.registered:
            self.register()
        if wait <= 0 or time.monotonic() - self._last_housekeeping >= float(self.cfg["heartbeat_interval_s"]):
            self.reconcile()
            if self.cfg["auto_load"]:
                self.auto_load()
            self.refresh_sandbox()
            self.refresh_tools()
            self._last_housekeeping = time.monotonic()
        body = {"status": self.worker_status()}
        if wait > 0:
            body["wait_ms"] = int(wait)
            resp = self._held_heartbeat(body, wait)
            if resp is None:  # shutdown cut the held request short
                return False, 0
        else:
            resp = self._authed("/v1/node/heartbeat", body)
        held = resp.get("held") is True
        cmds = (resp.get("commands") or [])[:32]
        for env in cmds:
            self.handle_envelope(env)
        return held, len(cmds)

    def _held_heartbeat(self, body, wait):
        """POST a heartbeat that the gateway may hold for ``wait`` ms; returns its answer, or None when shutdown
        began while it was held.

        Security: it uses the gateway client's connection settings (TLS verification, pin, client certificate) through
        ``AbortableStream``, whose reader looks at the abort flag every ``ABORT_POLL_S``, so a held request ends within
        that time on every platform once ``stop`` is set (Windows does not wake a blocked read on shutdown). A 401
        drops the session as ``_authed`` does (CWE-613).
        """
        stream = AbortableStream(self.gw, "POST", "/v1/node/heartbeat", body, self._auth_headers())
        finished = threading.Event()

        def watch():
            # Aborts the request when shutdown begins while it is held; ends with the request otherwise.
            while not finished.is_set():
                if self.stop.wait(0.05):
                    stream.abort()
                    return

        threading.Thread(target=watch, name="held-heartbeat", daemon=True).start()
        try:
            for resp in stream:  # one JSON object; an aborted stream simply ends
                return resp if isinstance(resp, dict) else {}
            return None if self.stop.is_set() else {}
        except HttpError as e:
            if e.status == 401:
                self.registered = False
            raise
        finally:
            finished.set()

    def run(self, once=False):
        if self.cfg["status_listen"]:
            self.start_status_server()
        interval = float(self.cfg["heartbeat_interval_s"])
        wait = 0 if once else wait_ms(interval)  # --once is one quick round: no hold
        while not self.stop.is_set():
            start = time.monotonic()
            try:
                held, got = self.cycle(wait)
                self.backoff = 1.0
                if once:
                    # as before the model worker existed, --once returns after the commands it received have ended
                    while self._model_busy.is_set() and not self.stop.wait(0.05):
                        pass
                    return 0
            except Exception as e:
                if self.stop.is_set():
                    break  # shutdown cut a held heartbeat short: not a failure to back off from
                log.warning("cycle failed: %s", e)
                if once:
                    return 1
                # NODE-SPEC 11: jittered exponential backoff, 1 s doubling to 60 s.
                self.stop.wait(lifecycle.jittered(self.backoff))
                self.backoff = lifecycle.next_backoff(self.backoff)
                continue
            if self.stop.is_set():
                break  # shutdown began during the cycle (a held heartbeat was cut short)
            # The gateway held the heartbeat (it did the waiting), so the next one goes out at once. A gateway that
            # claims a hold but answers early with no command is treated as not holding: the node sleeps the rest of
            # the interval, so a faulty or hostile gateway cannot make it spin (CWE-400, CWE-835).
            elapsed = time.monotonic() - start
            if held and (got > 0 or elapsed >= interval / 2):
                continue
            self.stop.wait(max(0.0, interval - elapsed))
        self.drained = self._drain()
        if self.reach is not None:
            self.reach.stop()  # no new relayed connections after shutdown
        return 0

    def shutdown(self):
        """Ask the node to stop (safe from a signal handler: it only sets an event). ``run`` then drains."""
        self.stop.set()

    def _drain(self):
        """NODE-SPEC 11 shutdown steps 1-3: close the status server, stop every job with ``unavailable`` and wait at
        most ``SHUTDOWN_GRACE_S`` for them to end. Returns True when no job is left running."""
        httpd = getattr(self, "httpd", None)
        if httpd is not None:
            httpd.shutdown()  # waits for serve_forever (at most its 0.5 s poll); run() is never the serving thread
            httpd.server_close()
        self.executor.shutdown()
        idle = self.executor.wait_idle(lifecycle.SHUTDOWN_GRACE_S)
        # A running pull stops at its next progress line and answers unavailable; same bound for the model worker.
        if self.tools is not None:
            self.tools.close()  # stops the toolkit child and removes its private folder
        if not self.wait_model_idle(lifecycle.SHUTDOWN_GRACE_S):
            log.warning("shutdown: a model load is still running, abandoning it")
        self.pool.shutdown(wait=False)
        # A running idle eval sees the stop flag within its 100 ms poll, closes its request and reports
        # aborted / shutdown; wait for that, bounded, so its result is sent before the process exits.
        ev = self.evals.thread
        if ev is not None:
            ev.join(lifecycle.SHUTDOWN_GRACE_S)
        if not idle:
            log.warning("shutdown: %d job(s) still waiting for Ollama, abandoning them", self.executor.active_jobs())
        log.info("stopped")
        return idle

    # ---- status server ----
    def status(self):
        ready, blocked, minutes = self.idle.snapshot()
        return {"peer_id": self.ident.peer_id, "mode": self.cfg["mode"], "registered": self.registered,
                "version": VERSION, "hardware": self.hw, "loaded": [m["name"] for m in self._loaded()],
                "counters": self.executor.counters, "active_jobs": self.executor.active_jobs(),
                # Operator view of the idle detector (loopback only): why the node is or is not idle right now.
                "self_training": {"enabled": self.cfg["self_training"]["enabled"], "idle_ready": ready,
                                  "idle_blocked_by": blocked, "minutes_used_today": minutes}}

    def start_status_server(self):
        host, _, port = self.cfg["status_listen"].rpartition(":")
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("status_listen must be loopback")  # SECURITY: no remote exposure (CWE-668)
        node = self

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                route, _, query = self.path.partition("?")
                if route == "/healthz":
                    body = b'{"ok":true}'
                elif route == "/status":
                    body = json.dumps(node.status()).encode()
                elif route == "/activity":
                    # GET /activity?limit=N (NODE-SPEC 9.1). SECURITY: loopback only, read-only, metadata only; the
                    # limit is a bounded integer (CWE-20, CWE-400).
                    data, total = node.act.list(activity.parse_limit(query))
                    body = json.dumps({"object": "list", "data": data, "total": total}).encode()
                elif route == "/changes":
                    # GET /changes[?workspace=<copy id>&limit=N] (NODE-SPEC 9.2, file_history.py). SECURITY: loopback
                    # only, read-only, metadata only; the id must match the copy pattern before any file is opened
                    # (CWE-22) and limit is a bounded integer (CWE-20, CWE-400).
                    wm = node.workspaces
                    ws = (urllib.parse.parse_qs(query, keep_blank_values=True).get("workspace") or [""])[0]
                    if wm is None:
                        body = json.dumps({"object": "list", "data": []}).encode()
                    elif ws == "":
                        body = json.dumps({"object": "list", "data": file_history.workspaces(wm.root)}).encode()
                    else:
                        try:
                            data = file_history.changes(wm.root, ws, activity.parse_limit(query, file_history.LIST_DEFAULT))
                        except (ValueError, OSError):
                            err = b'{"error":"invalid workspace id or unreadable history"}'
                            self.send_response(400)
                            self.send_header("Content-Type", "application/json")
                            self.send_header("Content-Length", str(len(err)))
                            self.end_headers()
                            self.wfile.write(err)
                            return
                        body = json.dumps({"object": "list", "workspace": ws, "data": data}).encode()
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _not_allowed(self):
                # NODE-SPEC 9: the status server has no mutation endpoints; any other method answers 405.
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_POST = do_PUT = do_PATCH = do_DELETE = _not_allowed

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer((host, int(port)), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
