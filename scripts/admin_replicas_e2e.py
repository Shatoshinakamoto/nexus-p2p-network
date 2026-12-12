#!/usr/bin/env python3
"""Admin GUI PC pass: two Go gateways on a real Redis, the admin allow-list on real binaries, and a phone-width
browser check (docs/commands/admin-replicas-e2e.md; checklist /mnt/project-files/batch/batch5-admin-activity-steps.md
sections B, C and D).

Purpose: the unit tests cover the shared audit trail, usage history and job list with miniredis and the allow-list
with in-process servers. This script runs what they cannot: the real gateway binaries built from this checkout, a
real Redis server, real loopback sockets, and (with --browser) a real Chromium at 390 px against the admin page.
It runs the same way on Linux and on Windows (Python standard library, Go, and either redis-server or Docker).

    B  two Go gateways (gw-a, gw-b) share one Redis; each has its own Go node on the test-only mock Ollama:
       change on A seen on B, denied call on B seen on A, usage history equal on both, job list across replicas,
       Redis key names fixed and every key with a TTL, Redis outage -> replica_only view without slowing requests,
       Redis back -> shared view, restart of A reloads its history file.
    C  GATEWAY_ADMIN_ALLOW_CIDRS on the Go binary: a foreign block refuses admin
       paths with 403 while /health and /admin answer; loopback listed -> 200; a bad entry stops start-up.
    D  (--browser) scripts/admin_phone_check.mjs at 390 px against gateway A (Replica column).

The Go gateway is the only gateway (ADR-031): the --rust and --python checks were removed with the Rust and Python
gateways when this script was merged with main (2026-11-17).

Inputs: the checkout; --redis auto|server|docker; --browser; --keep; --out DIR (logs, screenshots).
Outputs: PASS/FAIL/SKIP lines and a summary line; exit 0 when every check passed, 1 when one failed, 2 on a setup
error. With --out the work folder's logs are copied there after the admin key is scrubbed from them.
Trust boundaries: loopback only, ephemeral ports; Redis is bound to 127.0.0.1 (redis-server --bind, or Docker
-p 127.0.0.1:0:6379). The admin key, enroll token and signing key are made per run with a CSPRNG (CWE-338) and live
in a 0700 temp folder; the browser check gets the admin key through its environment, never argv (CWE-214). The script
checks that the key appears in no log or output it keeps (CWE-532).
Security notes: argument lists only, never a shell (CWE-78); children get an environment built from scratch
(selftrain_e2e.child_env, CWE-526); every child process and the Redis container this run made are removed in a
finally block (and nothing else). The Redis image is pinned by digest (SLSA, NIST SP 800-161); it is the same pin as
docker-compose.yml. Redis runs without a password on loopback only for this throwaway run: TEST ONLY.
Dependencies: Python 3.9+ standard library, Go, redis-server or Docker; Node.js with Playwright for --browser.
The build helpers come from scripts/selftrain_e2e.py.
"""
from __future__ import annotations

import argparse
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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from selftrain_e2e import EXE, ROOT, Checks, build, child_env, free_port, http, node_command, wait_for  # noqa: E402

# Container engine: docker or podman, from P2P_CONTAINER_ENGINE (docs/features/container-engines.md).
# SECURITY: container_engine.choose() returns one of two fixed command names, never text from the environment
# (CWE-78, CWE-88).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import container_engine  # noqa: E402


def ctr() -> str:
    """The container engine command to run ("docker" or "podman"); Docker when neither is installed."""
    return container_engine.choose(fallback="docker")


MODEL = "mock-model:1b"
PREFIX = "p2pci"
# SECURITY: the same digest-pinned image as docker-compose.yml (supply chain, SLSA / NIST SP 800-161).
REDIS_IMAGE = "docker.io/library/redis:7-alpine@sha256:8da19c7399dca900c6822a1cf30f9d2285585e2c4b457ff4095b0f4500054d3f"
FOREIGN_BLOCK = "203.0.113.0/24"  # TEST-NET-3 (RFC 5737): never a real client of this machine


class Resp:
    """A tiny RESP client for the few read-only commands this check needs (KEYS, TTL, PING).

    SECURITY: talks only to the loopback port of the Redis this run started; command words are fixed strings and
    the only argument is the fixed key prefix or a key name Redis itself returned (no injection surface).
    """

    def __init__(self, port: int):
        self.port = port

    def call(self, *args: str):
        with socket.create_connection(("127.0.0.1", self.port), timeout=3) as s:
            out = b"*%d\r\n" % len(args) + b"".join(b"$%d\r\n%s\r\n" % (len(a.encode()), a.encode()) for a in args)
            s.sendall(out)
            f = s.makefile("rb")
            return self._read(f)

    def _read(self, f):
        line = f.readline().rstrip(b"\r\n")
        kind, rest = line[:1], line[1:]
        if kind in (b"+", b"-"):
            return rest.decode()
        if kind == b":":
            return int(rest)
        if kind == b"$":
            n = int(rest)
            if n < 0:
                return None
            data = f.read(n + 2)[:-2]
            return data.decode(errors="replace")
        if kind == b"*":
            return [self._read(f) for _ in range(int(rest))]
        raise ValueError("unexpected Redis reply")


class Redis:
    """Start, stop and restart one throwaway Redis on a loopback port (redis-server, or Docker)."""

    def __init__(self, how: str, work: Path):
        self.how, self.work = how, work
        self.port = free_port()
        self.proc: subprocess.Popen | None = None
        self.name = "p2p-ci-redis-" + secrets.token_hex(4)
        self.made_container = False

    def start(self) -> bool:
        if self.how == "server":
            log = open(self.work / "redis.log", "ab")
            # SECURITY: loopback bind, protected mode, no persistence (a throwaway test server).
            self.proc = subprocess.Popen(["redis-server", "--port", str(self.port), "--bind", "127.0.0.1",
                                          "--protected-mode", "yes", "--save", "", "--appendonly", "no"],
                                         stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        elif not self.made_container:
            # SECURITY: runs as the image's redis user (uid 999, gid 1000) from the start, so the entrypoint needs no
            # setuid step and every capability can be dropped (with --cap-drop ALL alone the entrypoint's setpriv
            # fails: PC run 2026-11-17). Published on 127.0.0.1 only (CIS Docker 5.13).
            r = subprocess.run([ctr(), "run", "-d", "--name", self.name, "-p", f"127.0.0.1:{self.port}:6379",
                                "--user", "999:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", REDIS_IMAGE,
                                "redis-server", "--save", "", "--appendonly", "no"],
                               capture_output=True, text=True)
            if r.returncode != 0:
                print(r.stderr[-1500:], file=sys.stderr)
                return False
            self.made_container = True
        else:
            subprocess.run([ctr(), "start", self.name], capture_output=True)
        ok = bool(wait_for("Redis PING", lambda: self.ping(), 60))
        if not ok and self.made_container:
            # Why it did not answer (the container's own log; no secret is in it).
            r = subprocess.run([ctr(), "logs", "--tail", "20", self.name], capture_output=True, text=True)
            print((r.stdout + r.stderr)[-2000:], file=sys.stderr)
        return ok

    def ping(self) -> bool:
        try:
            return Resp(self.port).call("PING") == "PONG"
        except (OSError, ValueError):
            return False

    def stop(self) -> None:
        if self.how == "server" and self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
        elif self.made_container:
            subprocess.run([ctr(), "stop", "-t", "2", self.name], capture_output=True)

    def remove(self) -> None:
        self.stop()
        if self.made_container:
            # SECURITY: removes only the container this run created, by its random name.
            subprocess.run([ctr(), "rm", "-f", self.name], capture_output=True)


def pw_browsers() -> str:
    """Where Playwright keeps its browsers: $PLAYWRIGHT_BROWSERS_PATH, else the per-user default folder."""
    if os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        return os.environ["PLAYWRIGHT_BROWSERS_PATH"]
    if os.name == "nt":
        return str(Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "ms-playwright")
    if sys.platform == "darwin":
        return str(Path.home() / "Library" / "Caches" / "ms-playwright")
    return str(Path.home() / ".cache" / "ms-playwright")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--redis", choices=("auto", "server", "docker"), default="auto",
                    help="redis-server on PATH, a Docker container, or auto (server when found, else Docker)")
    ap.add_argument("--browser", action="store_true", help="run scripts/admin_phone_check.mjs at 390 px (Playwright)")
    ap.add_argument("--sections", default="bc", help="which of sections b and c to run (default bc); d runs with --browser")
    ap.add_argument("--keep", action="store_true", help="keep the work folder and print its path")
    ap.add_argument("--out", help="copy logs and screenshots here (the admin key is scrubbed)")
    args = ap.parse_args()
    how = args.redis
    if how == "auto":
        how = "server" if shutil.which("redis-server") else "docker"
    if how == "docker" and shutil.which(ctr()) is None or how == "server" and shutil.which("redis-server") is None:
        print(f"--redis {how}: the tool is not on PATH", file=sys.stderr)
        return 2

    c = Checks()
    work = Path(tempfile.mkdtemp(prefix="admin-replicas-"))  # SECURITY: mkdtemp is 0700 (CWE-377)
    procs: list[subprocess.Popen] = []
    logs = []
    admin, enroll, signing = (secrets.token_hex(24) for _ in range(3))
    redis = Redis(how, work)
    try:
        built = build("go", None, work)
        if built is None:
            return 2
        gw_bin, node_bin = built

        def start(name: str, argv: list[str], env: dict) -> subprocess.Popen:
            log = open(work / f"{name}.log", "ab")
            logs.append(log)
            p = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
            procs.append(p)
            return p

        def stop(p: subprocess.Popen) -> None:
            p.terminate()
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                p.kill()

        if not redis.start():
            print("Redis did not start", file=sys.stderr)
            return 2
        ol_port = free_port()
        start("mock-ollama", [sys.executable, str(ROOT / "deploy" / "mock_ollama.py")],
              child_env(work, {"PYTHONPATH": str(ROOT / "P2P-AI-Nodes" / "Python"), "MOCK_OLLAMA_MODELS": MODEL,
                               "MOCK_OLLAMA_PORT": str(ol_port), "MOCK_OLLAMA_HOST": "127.0.0.1"}))
        ol_url = f"http://127.0.0.1:{ol_port}"
        if not wait_for("mock Ollama", lambda: http(ol_url + "/api/version")[0] == 200, 30):
            return 2

        gws: dict[str, dict] = {}

        def gw_env(gid: str, port: int, node_port: int, extra: dict) -> dict:
            env = {"GATEWAY_LISTEN": f"127.0.0.1:{port}", "GATEWAY_ID": gid, "GATEWAY_ADMIN_KEY": admin,
                   "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_SIGNING_KEY": signing,
                   "GATEWAY_NODE_LISTEN": f"127.0.0.1:{node_port}",
                   "GATEWAY_NODE_KEY_FILE": str(work / f"{gid}-node.key"),
                   "GATEWAY_NODE_PUBKEY_FILE": str(work / f"{gid}-pub"),
                   "GATEWAY_ATTACHMENT_DIR": str(work / f"{gid}-att"), "GATEWAY_WORKSPACE_DIR": str(work / f"{gid}-ws"),
                   # A short maintenance tick so the usage history reaches Redis within seconds (default 15 s).
                   "GATEWAY_REBALANCE_INTERVAL_SEC": "2"}
            env.update(extra)
            return child_env(work, env)

        def start_gw(gid: str, redis_on: bool = True, extra: dict | None = None) -> bool:
            g = gws.setdefault(gid, {"port": free_port(), "node_port": free_port()})
            more = {"GATEWAY_ADMIN_HISTORY_FILE": str(work / f"hist-{gid}.json")}
            if redis_on:
                # SECURITY: plaintext redis:// to loopback only (TEST ONLY; production uses rediss://).
                more |= {"GATEWAY_REDIS_URL": f"redis://127.0.0.1:{redis.port}/0", "GATEWAY_REDIS_PREFIX": PREFIX}
                # Replicas of one deployment share one node signing key (shared_nodes.go refuses a replica whose key
                # differs from the deployment's; PC run 2026-12-12 exited 2 with one key per gateway). The file is
                # created by the first replica (0600, inside the run's private work folder) and read by the others.
                more |= {"GATEWAY_NODE_KEY_FILE": str(work / "deployment-node.key")}
            more |= extra or {}
            g["proc"] = start(gid, [str(gw_bin)], gw_env(gid, g["port"], g["node_port"], more))
            g["url"] = f"http://127.0.0.1:{g['port']}"
            ok = wait_for(f"{gid} health", lambda: http(g["url"] + "/health")[0] == 200 or g["proc"].poll() is not None, 60)
            return bool(ok) and g["proc"].poll() is None

        def start_node(gid: str) -> None:
            g = gws[gid]
            pub = wait_for(f"{gid} public key", lambda: (work / f"{gid}-pub").exists() and (work / f"{gid}-pub").read_text().strip(), 15)
            tok = work / "enroll.token"
            tok.write_text(enroll)
            cfg = {"node_name": f"node-{gid}", "gateway_url": f"http://127.0.0.1:{g['node_port']}", "gateway_id": gid,
                   "gateway_public_key_hex": pub or "", "identity_key_file": str(work / f"node-{gid}.key"),
                   "enroll_token_file": str(tok), "ollama_url": ol_url, "heartbeat_interval_s": 1,
                   "status_listen": f"127.0.0.1:{free_port()}", "max_cpu_util_pct": 100, "max_ram_util_pct": 100,
                   "hardware": {"cpu_cores": 4, "ram_gb": 16}, "allowed_models": [MODEL]}
            p = work / f"node-{gid}.json"
            p.write_text(json.dumps(cfg))
            argv, env = node_command("go", node_bin, work, p)
            g["node"] = start(f"node-{gid}", argv, env)

        def node_online(gid: str) -> bool:
            _, st = http(gws[gid]["url"] + "/v1/status", key=admin)
            return any(n.get("online") and MODEL in (n.get("models") or []) for n in (st or {}).get("nodes") or [])

        def api(gid: str, method: str, path: str, key: str = "", body: dict | None = None, timeout: float = 10):
            return http(gws[gid]["url"] + path, method=method, key=key if key else admin, body=body, timeout=timeout)

        chat = {"model": MODEL, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 8}

        # ---------------- B. two Go gateways on a real Redis ----------------
        if "b" in args.sections:
            print(f"== B: two Go gateways on Redis ({how})", flush=True)
            if not (start_gw("gw-a") and start_gw("gw-b")):
                print("a gateway did not start; see the logs with --keep", file=sys.stderr)
                return 2
            start_node("gw-a")
            start_node("gw-b")
            c.check(bool(wait_for("nodes online", lambda: node_online("gw-a") and node_online("gw-b"), 60)),
                    "each gateway has its own Go node online with the mock model")

            st, _ = api("gw-a", "POST", "/v1/admin/rebalance", body={})
            c.check(st == 200, f"POST /v1/admin/rebalance on A ({st})")
            st, _ = http(gws["gw-b"]["url"] + "/v1/admin/keys", key="wrong-key-" + secrets.token_hex(8))
            c.check(st == 401, f"wrong-key GET /v1/admin/keys on B is refused ({st})")

            def audit_has(gid: str, *needles: str):
                st, body = api(gid, "GET", "/v1/admin/audit")
                text = json.dumps(body or {}, separators=(",", ":"))
                return st == 200 and all(n in text for n in needles) and text

            t = wait_for("A's change in B's trail", lambda: audit_has("gw-b", '"path":"/v1/admin/rebalance"', '"replica":"gw-a"'), 10)
            c.check(bool(t) and '"replica_only":false' in t, "B's audit trail shows A's rebalance with replica gw-a, replica_only false")
            t = wait_for("B's denial in A's trail", lambda: audit_has("gw-a", '"kind":"denied"', '"replica":"gw-b"'), 10)
            c.check(bool(t), "A's audit trail shows B's denied call (kind denied, replica gw-b)")

            st, k = api("gw-a", "POST", "/v1/admin/keys", body={"name": "admin-replicas-e2e", "monthly_token_cap": 1000000})
            user = (k or {}).get("key", "")
            c.check(st in (200, 201) and bool(user), f"user key created on A ({st})")
            # The first job runs on B only, so a job in A's list can only have come from B through Redis.
            sb, _ = http(gws["gw-b"]["url"] + "/v1/chat/completions", "POST", user, 30, chat)
            st, jobs_a = api("gw-a", "GET", "/v1/admin/jobs")
            n_a = len((jobs_a or {}).get("jobs") or [])
            c.check(sb == 200 and st == 200 and (jobs_a or {}).get("replica_only") is False and n_a >= 1,
                    f"A's job list shows the job started on B before A ran any ({n_a} jobs, replica_only {(jobs_a or {}).get('replica_only')})")
            sa, _ = http(gws["gw-a"]["url"] + "/v1/chat/completions", "POST", user, 30, chat)
            c.check(sa == 200 and sb == 200, f"a chat on B and one on A with the key made on A ({sb}, {sa})")

            def hist(gid: str):
                st, body = api(gid, "GET", "/v1/admin/usage/history?hours=2")
                if st != 200 or not body:
                    return None
                return body.get("replica_only"), sum(int(b.get("requests", 0)) for b in body.get("buckets") or [])

            both = wait_for("usage history on both", lambda: (hist("gw-a"), hist("gw-b")) if (hist("gw-a") or (0, 0))[1] >= 2
                            and hist("gw-a") == hist("gw-b") else None, 20)
            c.check(bool(both) and both[0][0] is False, f"usage history agrees on A and B after a maintenance tick ({both})")

            rk = Resp(redis.port).call("KEYS", PREFIX + ":*") or []
            kinds = {name for name in ("audit", "usagehist", "jobs") if any(f":{name}" in x for x in rk)}
            c.check(kinds == {"audit", "usagehist", "jobs"}, f"Redis has audit, usagehist and jobs keys ({sorted(kinds)}, {len(rk)} keys)")
            admin_keys = [x for x in rk if any(f":{n}" in x for n in ("audit", "usagehist", "jobs"))]
            no_ttl = [x for x in admin_keys if Resp(redis.port).call("TTL", x) in (-1, -2)]
            c.check(admin_keys != [] and no_ttl == [], f"every audit/usagehist/jobs key has a TTL ({len(no_ttl)} without)")
            key_id = (k or {}).get("id", "") or (k or {}).get("key_id", "")
            leaky = [x for x in rk if "127.0.0.1" in x or (key_id and key_id in x) or user and user in x]
            c.check(leaky == [], f"no Redis key name holds a key id, key or IP in clear ({len(leaky)})")

            print("== B: Redis outage", flush=True)
            redis.stop()
            t0 = time.monotonic()
            st, body = api("gw-a", "GET", "/v1/admin/audit", timeout=20)
            took = time.monotonic() - t0
            c.check(st == 200 and (body or {}).get("replica_only") is True, f"with Redis down A's audit answers 200, replica_only true ({st})")
            t0 = time.monotonic()
            st, _ = http(gws["gw-a"]["url"] + "/health")
            c.check(st == 200 and time.monotonic() - t0 < 2.0, f"requests are not slowed with Redis down (/health {st}, audit took {took:.2f} s)")
            time.sleep(3)
            gwlog = (work / "gw-a.log").read_text(errors="replace")
            c.check("admin page shows this replica only" in gwlog, "A's log says the admin page shows this replica only")
            if not redis.start():
                c.check(False, "Redis started again")
            else:
                t = wait_for("shared view back", lambda: audit_has("gw-a", '"replica_only":false'), 30)
                c.check(bool(t), "Redis back: A's audit trail is the shared view again (replica_only false)")

            print("== B: restart of A reloads its history file", flush=True)
            time.sleep(3)  # one more maintenance tick writes the history file
            stop(gws["gw-a"]["proc"])
            hist_file = work / "hist-gw-a.json"
            c.check(hist_file.is_file() and hist_file.stat().st_size > 0, "A wrote its admin history file on shutdown")
            if os.name != "nt":
                c.check((hist_file.stat().st_mode & 0o077) == 0, "the history file is owner-only (mode bits)")
            else:
                c.skip("owner-only mode bits on the history file (Windows: NTFS ACLs of the run folder protect it)")
            # Without Redis, so the trail can only come from the reloaded file.
            if start_gw("gw-a", redis_on=False):
                t = wait_for("A's local trail", lambda: audit_has("gw-a", '"path":"/v1/admin/rebalance"', '"replica_only":true'), 10)
                c.check(bool(t), "after a restart (no Redis) A's audit trail still has its earlier rebalance from the file")
            else:
                c.check(False, "gateway A restarted")
            for gid in ("gw-a", "gw-b"):
                for key in ("node", "proc"):
                    if gws[gid].get(key) is not None and gws[gid][key].poll() is None:
                        stop(gws[gid][key])

        # ---------------- C. allow-list on the real binary ----------------
        def allow_list(label: str, argv: list[str], extra_env: dict) -> None:
            print(f"== C: admin allow-list ({label})", flush=True)

            def run(cidrs: str, name: str):
                port = free_port()
                env = child_env(work, {"GATEWAY_LISTEN": f"127.0.0.1:{port}", "GATEWAY_ID": "allow-" + name,
                                       "GATEWAY_ADMIN_KEY": admin, "GATEWAY_ADMIN_ALLOW_CIDRS": cidrs} | extra_env)
                p = start(f"{label}-{name}", argv, env)
                url = f"http://127.0.0.1:{port}"
                wait_for(f"{label} {name}", lambda: http(url + "/health")[0] == 200 or p.poll() is not None, 120)
                return p, url

            p, url = run(FOREIGN_BLOCK, "foreign")
            raw = b""
            try:
                import urllib.request
                req = urllib.request.Request(url + "/v1/admin/keys", headers={"Authorization": "Bearer " + admin})
                try:
                    urllib.request.urlopen(req, timeout=5)  # noqa: S310 - loopback URL built above
                    st = 200
                except urllib.error.HTTPError as e:
                    st, raw = e.code, e.read(4096)
            except OSError:
                st = 0
            c.check(st == 403 and b"not allowed from this address" in raw,
                    f"{label}: admin key from 127.0.0.1 with only {FOREIGN_BLOCK} allowed -> 403 ({st})")
            c.check(http(url + "/health")[0] == 200, f"{label}: /health still 200")
            c.check(http(url + "/admin")[0] == 200, f"{label}: the /admin page still 200")
            stop(p)
            p, url = run(FOREIGN_BLOCK + ",127.0.0.1", "loopback")
            c.check(http(url + "/v1/admin/keys", key=admin)[0] == 200, f"{label}: with 127.0.0.1 listed -> 200")
            stop(p)
            port = free_port()
            env = child_env(work, {"GATEWAY_LISTEN": f"127.0.0.1:{port}", "GATEWAY_ID": "allow-bad",
                                   "GATEWAY_ADMIN_KEY": admin, "GATEWAY_ADMIN_ALLOW_CIDRS": "10.0.0.0/33"} | extra_env)
            try:
                r = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True, timeout=60)
                out, rc = r.stdout + r.stderr, r.returncode
            except subprocess.TimeoutExpired:
                out, rc = "", None
            (work / f"{label}-bad.log").write_text(out)
            c.check(rc not in (0, None) and "GATEWAY_ADMIN_ALLOW_CIDRS" in out,
                    f"{label}: a bad entry (10.0.0.0/33) stops start-up with a clear message (exit {rc})")

        if "c" in args.sections:
            allow_list("go", [str(gw_bin)], {})

        # ---------------- D. phone width in a real browser ----------------
        if args.browser:
            print("== D: admin page at 390 px", flush=True)
            shots = work / "shots"
            shots.mkdir()
            if not (start_gw("gw-a") and start_gw("gw-b")):
                c.check(False, "gateways for the browser check started")
            else:
                start_node("gw-a")
                wait_for("node A", lambda: node_online("gw-a"), 60)
                api("gw-a", "POST", "/v1/admin/rebalance", body={})
                k2 = (api("gw-a", "POST", "/v1/admin/keys", body={"name": "phone-check", "monthly_token_cap": 100000})[1] or {}).get("key", "")
                if k2:
                    http(gws["gw-a"]["url"] + "/v1/projects", "POST", k2, 10, {"name": "phone check project"})
                    http(gws["gw-a"]["url"] + "/v1/chat/completions", "POST", k2, 30, chat)
                time.sleep(3)
                targets = [("go", gws["gw-a"]["url"], "1")]
                for label, url, replica in targets:
                    env = child_env(work, {"ADMIN_URL": url, "ADMIN_KEY": admin, "ADMIN_SHOTS": str(shots),
                                           "ADMIN_LABEL": label, "ADMIN_EXPECT_REPLICA": replica,
                                           "NODE_PATH": os.environ.get("NODE_PATH", ""),
                                           # HOME/LOCALAPPDATA point at the work folder, so name Playwright's
                                           # browser folder explicitly (a path, not a secret).
                                           "PLAYWRIGHT_BROWSERS_PATH": pw_browsers(),
                                           "ADMIN_BROWSER_CHANNEL": os.environ.get("ADMIN_BROWSER_CHANNEL", "")})
                    if os.name == "nt":
                        # An installed Edge does not start with the minimal child environment (PC runs 2026-11-17:
                        # first not found through LOCALAPPDATA, then closed at launch). On Windows the browser check
                        # gets the caller's environment instead, minus every variable whose name looks like a
                        # credential, plus this run's ADMIN_* values.
                        # SECURITY: the browser only loads the loopback admin page; secrets of the caller's shell
                        # are filtered by name (CWE-526); the admin key still travels only in ADMIN_KEY.
                        base = {k: v for k, v in os.environ.items()
                                if not re.search(r"KEY|TOKEN|SECRET|PASS|CRED|AUTH|COOKIE|SESSION", k, re.I)}
                        env = base | {k: v for k, v in env.items() if k.startswith(("ADMIN_", "NODE_PATH", "PLAYWRIGHT_"))}
                        if not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
                            env.pop("PLAYWRIGHT_BROWSERS_PATH", None)  # Playwright's own default folder then
                    r = subprocess.run(["node", str(ROOT / "scripts" / "admin_phone_check.mjs")], env=env,
                                       capture_output=True, text=True, timeout=300)
                    (work / f"phone-{label}.log").write_text(r.stdout + r.stderr)
                    for line in r.stdout.splitlines():
                        if line.startswith(("PASS: ", "FAIL: ")):
                            c.check(line.startswith("PASS: "), f"{label}: {line[6:]}")
                    if r.returncode not in (0, 1) or "PASS: " not in r.stdout and "FAIL: " not in r.stdout:
                        c.check(False, f"{label}: the browser check ran (exit {r.returncode}; see phone-{label}.log)")
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        for f in logs:
            f.close()
        redis.remove()
        # SECURITY: the admin and user keys must not appear in anything kept (CWE-532).
        leaked = []
        for f in work.rglob("*.log"):
            text = f.read_text(errors="replace")
            if admin in text or enroll in text or signing in text:
                leaked.append(f.name)
                f.write_text(text.replace(admin, "[REDACTED:admin-key]").replace(enroll, "[REDACTED:token]")
                             .replace(signing, "[REDACTED:key]"))
        if leaked:
            c.check(False, f"no secret in any log (scrubbed: {leaked})")
        if args.out:
            out = Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            for f in list(work.glob("*.log")) + list((work / "shots").glob("*.png") if (work / "shots").is_dir() else []):
                shutil.copy2(f, out / f.name)
        if args.keep:
            print(f"kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    print(f"summary: {c.passed} passed, {c.failed} failed, {c.skipped} skipped")
    return 0 if c.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
