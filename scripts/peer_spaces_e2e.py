#!/usr/bin/env python3
"""End-to-end check of workspaces on a provider's machine (docs/features/peer-spaces.md, docs/commands/peer-spaces-e2e.md).

Purpose: start a real gateway, a real node and a real compose broker, then act as a caller who knows only the gateway:
open a workspace, upload a project, run it, look at it through the preview address, save it, start again from the saved
copy, join a second workspace, and close everything. With --vm-image it also boots a kernel in a virtual machine.

Inputs: command-line options; Docker images named there (pulled by the broker when missing).
Outputs: one line per check, exit code 0 when all passed, 1 when one failed, 2 when it could not run.
Trust boundaries: everything runs on this machine; listeners are on 127.0.0.1 only.

SECURITY: keys are random per run, kept in an owner-only folder and never printed (CWE-532, CWE-377); commands are
argument lists, never a shell string (CWE-78); only containers and images that this run made are removed.

Dependencies: Python standard library, the Go toolchain (or --bin-dir), Docker with a Linux engine.
"""
from __future__ import annotations

import argparse
import http.client
import io
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
GATEWAY_ID = "spaces-e2e"
SERVER_JS = """const http = require('http');
http.createServer((q, s) => { s.setHeader('Content-Type', 'text/html'); s.setHeader('Set-Cookie', 'seen=1; Path=/');
  s.end('<h1>Hello from ' + q.url + '</h1>'); }).listen(3000);
"""


def free_port() -> int:
    """Return a free loopback TCP port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port: int, method: str, path: str, key: str = "", body=None, headers: dict | None = None, timeout: float = 120):
    """Send one request to 127.0.0.1:port. body is bytes or a JSON value. Returns (status, headers, bytes)."""
    h = dict(headers or {})
    if key:
        h["Authorization"] = "Bearer " + key
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body).encode()
        h["Content-Type"] = "application/json"
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        return r.status, r.headers, r.read()
    except OSError:
        return 0, {}, b""
    finally:
        c.close()


def wait_for(fn, seconds: float, every: float = 0.1):
    """Call fn until it returns something true or the time is up."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        v = fn()
        if v:
            return v
        time.sleep(every)
    return None


class Run:
    """The checks of one run and the API calls they use."""

    def __init__(self, port: int, key: str):
        self.port, self.key, self.failed, self.n = port, key, 0, 0

    def check(self, good, name: str, detail: str = "") -> None:
        """Print one check."""
        self.n += 1
        if not good:
            self.failed += 1
        print(("ok   " if good else "FAIL ") + name + ("" if good or not detail else ": " + detail[:400]), flush=True)

    def api(self, method: str, path: str, body=None, **kw):
        """Call the gateway; returns (status, parsed JSON or None)."""
        st, _, b = call(self.port, method, path, self.key, body, **kw)
        try:
            return st, json.loads(b)
        except ValueError:
            return st, None

    def open(self, **body) -> str:
        """Open a space and wait until it runs; returns its id ("" when it failed)."""
        t0 = time.monotonic()
        st, m = self.api("POST", "/v1/spaces", body)
        if st != 202:
            self.check(False, "open " + body.get("title", ""), f"{st} {m}")
            return ""
        path = "/v1/spaces/" + m["id"]
        got = wait_for(lambda: (lambda s: s if s and s.get("state") != "starting" else None)(self.api("GET", path)[1]), 300)
        self.check(got and got.get("state") == "open", f"{body.get('title', 'space')} is open after {time.monotonic() - t0:.1f} s", str(got))
        return m["id"]

    def sh(self, sid: str, line: str, **kw) -> dict:
        """Run one shell line in a space."""
        st, m = self.api("POST", f"/v1/spaces/{sid}/exec", {"command": line, **kw}, timeout=kw.get("timeout_s", 60) + 60)
        return m if st == 200 else {"exit_code": -1, "output": f"{st} {m}"}


def scenario(r: Run, pv_port: int, args) -> None:
    """The caller's story."""
    st, offers = r.api("GET", "/v1/spaces/offers")
    r.check(st == 200 and len(offers["data"]) == 1 and offers["data"][0]["network"] == "none", "a provider offers workspaces", str(offers))
    sid = r.open(title="web project", image=args.image, private=True, ttl_s=1800)
    if not sid:
        return
    base = "/v1/spaces/" + sid
    # Upload a project as one archive.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, text in {"site/server.js": SERVER_JS, "site/README": "hello"}.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(text)
            t.addfile(ti, io.BytesIO(text.encode()))
    st, m = r.api("PUT", base + "/archive?path=.", buf.getvalue())
    r.check(st == 200, "a project arrives as one archive", f"{st} {m}")
    st, m = r.api("GET", base + "/files?path=site")
    r.check(st == 200 and [e["name"] for e in m["data"]] == ["README", "server.js"], "its files are listed", str(m))
    got = r.sh(sid, "id -u; cat site/README")
    r.check(got.get("output") == "1000\nhello", "a command runs in it, not as root", str(got))
    got = r.sh(sid, "(wget -T 3 -q -O- http://1.1.1.1/ && echo REACHED; ls /var/run/docker.sock && echo REACHED; touch /etc/x && echo REACHED) 2>/dev/null; echo done")
    r.check(got["output"] == "done\n", "no internet, no engine socket, no write outside", str(got))
    got = r.sh(sid, "node site/server.js", background="web")
    r.check(got.get("started") is True, "a server starts in the background", str(got))

    # The preview, as a browser would open it.
    st, p = r.api("POST", base + "/preview", {"port": 3000})
    r.check(st == 200, "a preview address is made", f"{st} {p}")
    if st == 200:
        u = urlsplit(p["url"])
        st, h, _ = call(pv_port, "GET", u.path + "?" + u.query, headers={"Host": u.netloc})
        ck = h.get("Set-Cookie", "").split(";")[0] if st == 303 else ""
        page = wait_for(lambda: (lambda x: x if x[0] == 200 else None)(call(pv_port, "GET", "/a?b=1", headers={"Host": u.netloc, "Cookie": ck})), 15, 0.5)
        r.check(page and page[2] == b"<h1>Hello from /a?b=1</h1>", "the page shows through the preview", str(page))
        t0 = time.monotonic()
        for _ in range(10):
            call(pv_port, "GET", "/", headers={"Host": u.netloc, "Cookie": ck})
        print(f"     one previewed page takes {(time.monotonic() - t0) * 100:.0f} ms on average of 10")
        r.check(call(pv_port, "GET", "/", headers={"Host": u.netloc})[0] == 403, "without the ticket's cookie it does not")

    # Files both ways, larger than one piece.
    blob = secrets.token_bytes(5 << 20)
    st, _ = r.api("PUT", base + "/file?path=blob.bin", blob)
    st2, _, back = call(r.port, "GET", base + "/file?path=blob.bin", r.key)
    r.check(st == 200 and st2 == 200 and back == blob, "5 MB go in and come out unchanged", f"{st} {st2} {len(back)}")
    st, _, back = call(r.port, "GET", base + "/archive?path=site", r.key)
    names = sorted(tarfile.open(fileobj=io.BytesIO(back)).getnames()) if st == 200 else []
    r.check("./server.js" in names, "a folder comes out as an archive", f"{st} {names}")

    # A second space on the same private network reaches the first by name, and nothing else.
    two = r.open(title="joined checker", image="alpine:3", join=sid, name="checker")
    if two:
        got = r.sh(two, f"wget -T 5 -q -O- http://space-{sid[3:11]}:3000/from-checker")
        r.check("Hello from /from-checker" in got.get("output", ""), "a joined space reaches the first one", str(got))
        got = r.sh(two, "wget -T 3 -q -O- http://1.1.1.1/")
        r.check(got["exit_code"] != 0, "and still has no way out", str(got))

    # Pause, wake by use, save, start again from the saved copy.
    st, m = r.api("POST", base + "/pause")
    r.check(st == 200 and m["activity"] == "paused", "it pauses", f"{st} {m}")
    got = r.sh(sid, "echo awake")
    r.check(got.get("output") == "awake\n", "a command wakes it", str(got))
    st, snap = r.api("POST", base + "/snapshot", {"title": "after upload"})
    r.check(st == 200, "it is saved", f"{st} {snap}")
    st, _ = r.api("DELETE", base)
    r.check(st == 200, "it closes")
    r.check(r.api("GET", "/v1/spaces/" + two)[0] == 404, "what joined it closes too")
    if snap and snap.get("id"):
        again = r.open(title="from the saved copy", snapshot=snap["id"])
        r.check(bool(again) and r.sh(again, "cat site/README").get("output") == "hello", "the saved files are there")
        r.api("DELETE", "/v1/spaces/" + again)
        r.check(r.api("DELETE", "/v1/spaces/snapshots/" + snap["id"])[0] == 200, "the saved copy is removed")

    st = r.open(title="compose stack", kind="compose", main="app", cpus=2,
                compose="services:\n  app:\n    image: alpine:3\n    command: sleep 600\n    ports: ['80:80']\n    volumes: ['/:/host']\n  web:\n    image: busybox:1.37\n    command: sh -c 'mkdir -p /tmp/w; echo stack > /tmp/w/index.html; httpd -f -p 8000 -h /tmp/w'\n")
    if st:
        got = r.sh(st, "sleep 1; wget -T 5 -q -O- http://web:8000/; ls /host")
        r.check("stack" in got.get("output", "") and got["exit_code"] != 0, "compose services reach each other, and the host's disk is not there", str(got))
        r.api("DELETE", "/v1/spaces/" + st)
    if args.vm_image:
        vm = r.open(title="virtual machine", kind="vm")
        if vm:
            got = r.sh(vm, "uname -r; echo in-the-guest", vm={}, timeout_s=300)
            r.check(got.get("vm", {}).get("result") == "exit" and "in-the-guest" in got.get("output", ""), "a kernel boots and runs a command", str(got))
            print("     the guest: " + got.get("output", "").strip().replace("\n", " | ")[:160])
            r.api("DELETE", "/v1/spaces/" + vm)


def main() -> int:
    """Parse options, start the three programs, run the scenario, clean up."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--image", default="node:22-alpine", help="image with Node.js for the web project (default %(default)s)")
    ap.add_argument("--vm-image", default="", help="local image built from deploy/vm; empty: no VM check")
    ap.add_argument("--isolation", choices=("container", "gvisor", "vm"), default="container", help="run all workspaces under this isolation; gvisor needs the runtime runsc in the engine, registered with --overlay2=none (default %(default)s)")
    ap.add_argument("--bin-dir", type=Path, help="folder with gateway, p2pnode and p2pcompose (default: build them)")
    ap.add_argument("--docker-socket", type=Path, default=Path("/var/run/docker.sock"), help="the engine's socket (default %(default)s)")
    ap.add_argument("--web", action="store_true", help="also open the web app's Workspaces page in a browser (npm ci and npm run build in P2P-AI-Web/TypeScript first)")
    ap.add_argument("--keep", action="store_true", help="keep the work folder with the logs and print its path")
    args = ap.parse_args()
    if shutil.which("docker") is None or not args.docker_socket.is_socket():
        print("a Docker engine is required", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="peer-spaces-e2e-"))  # SECURITY: 0700, unique
    tag = "p2p-spaces-e2e:" + secrets.token_hex(6)
    broker = "p2p-spaces-e2e-" + secrets.token_hex(6)
    procs: list[subprocess.Popen] = []
    run: Run | None = None
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(work), "TMPDIR": str(work)}

    def start(name: str, argv: list[str], extra: dict) -> subprocess.Popen:
        """Start one program with a clean environment and its own log file."""
        with open(work / f"{name}.log", "wb") as log:
            p = subprocess.Popen(argv, cwd=work, env=env | extra, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        procs.append(p)
        return p

    try:
        ctx = work / "image"
        ctx.mkdir()
        bins = args.bin_dir
        if bins is None:
            bins = work / "bin"
            for mod, cmd in (("P2P-AI-Gateways/Go", "gateway"), ("P2P-AI-Nodes/Go", "p2pnode"), ("P2P-AI-Nodes/Go", "p2pcompose")):
                subprocess.run(["go", "build", "-o", str(bins / cmd), "./cmd/" + cmd], cwd=ROOT / mod, check=True,
                               env=os.environ | {"CGO_ENABLED": "0"})
        # The broker's image, as deploy/Dockerfile.compose-broker makes it, from the program built above.
        shutil.copy(bins / "p2pcompose", ctx / "p2pcompose")
        (ctx / "Dockerfile").write_text('FROM scratch\nCOPY p2pcompose /p2pcompose\nUSER 10007:10007\nENTRYPOINT ["/p2pcompose"]\n')
        subprocess.run(["docker", "build", "-q", "-t", tag, str(ctx)], check=True, stdout=subprocess.DEVNULL)

        admin, enroll, signing = (secrets.token_hex(24) for _ in range(3))
        gw_port, node_port, pv_port = free_port(), free_port(), free_port()
        (work / "enroll.token").write_text(enroll)
        (work / "enroll.token").chmod(0o600)
        gw = start("gateway", [str(bins / "gateway")], {
            "GATEWAY_LISTEN": f"127.0.0.1:{gw_port}", "GATEWAY_ID": GATEWAY_ID, "GATEWAY_ADMIN_KEY": admin, "GATEWAY_ENROLL_TOKEN": enroll,
            "GATEWAY_SIGNING_KEY": signing, "GATEWAY_NODE_LISTEN": f"127.0.0.1:{node_port}", "GATEWAY_NODE_KEY_FILE": str(work / "node.key"),
            "GATEWAY_NODE_PUBKEY_FILE": str(work / "gateway_public_key_hex"), "GATEWAY_ATTACHMENT_DIR": str(work / "attachments"),
            "GATEWAY_WORKSPACE_DIR": str(work / "workspaces"), "GATEWAY_SPACES": "all",
            "GATEWAY_SPACES_PER_KEY": "4", "GATEWAY_SPACES_FILE": str(work / "spaces.json"), "GATEWAY_KEY_RATE_RPS": "100", "GATEWAY_KEY_RATE_BURST": "200",
            "GATEWAY_SPACES_PREVIEW_LISTEN": f"127.0.0.1:{pv_port}", "GATEWAY_SPACES_PREVIEW_ORIGIN": f"http://localhost:{pv_port}"})
        if not wait_for(lambda: gw.poll() is not None or call(gw_port, "GET", "/health")[0] == 200, 30) or gw.poll() is not None:
            print((work / "gateway.log").read_text()[-1500:], file=sys.stderr)
            return 2
        pub = work / "pub"  # the only folder the broker sees besides its own
        pub.mkdir()
        shutil.copy(work / "gateway_public_key_hex", pub / "key")
        pub.chmod(0o755)
        (pub / "key").chmod(0o644)
        sock = Path(tempfile.mkdtemp(prefix="psb-"))  # short: a socket path has at most 107 characters
        uid = os.getuid() or 10007
        if os.getuid() == 0:
            os.chown(sock, uid, uid)
        # SECURITY: as in deploy/volunteer/compose.docker-tests.yml: no network, no capability, read-only, not root.
        subprocess.run(["docker", "run", "-d", "--name", broker, "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                        "--read-only", "--user", f"{uid}:{uid}", "--group-add", str(args.docker_socket.stat().st_gid), "--memory", "256m", "--pids-limit", "128",
                        "-v", f"{sock}:/run/p2p-compose", "-v", f"{pub}:/keys:ro", "-v", f"{args.docker_socket}:/var/run/docker.sock",
                        "-e", "P2P_COMPOSE_GATEWAY_ID=" + GATEWAY_ID, "-e", "P2P_COMPOSE_GATEWAY_PUBKEY_FILE=/keys/key", "-e", "P2P_COMPOSE_SPACES=4",
                        "-e", "P2P_COMPOSE_KEEP_IMAGES=1", "-e", "P2P_COMPOSE_SPACES_RELAY_IMAGE=" + tag, "-e", "P2P_COMPOSE_SPACES_VM_IMAGE=" + args.vm_image,
                        "-e", "P2P_COMPOSE_SPACES_ISOLATION=" + args.isolation, tag],
                       check=True, stdout=subprocess.DEVNULL)
        cfg = {"node_name": "provider", "gateway_url": f"http://127.0.0.1:{node_port}", "gateway_id": GATEWAY_ID,
               "gateway_public_key_hex": (pub / "key").read_text().strip(), "identity_key_file": str(work / "provider.key"),
               "enroll_token_file": str(work / "enroll.token"), "heartbeat_interval_s": 1, "status_listen": f"127.0.0.1:{free_port()}",
               "compose_socket": str(sock / "compose.sock"), "hardware": {"cpu_cores": 4, "ram_gb": 16}}
        (work / "node.json").write_text(json.dumps(cfg))
        (work / "node.json").chmod(0o600)
        if not wait_for(lambda: (sock / "compose.sock").exists(), 20):
            print("the broker did not start:\n" + subprocess.run(["docker", "logs", broker], capture_output=True, text=True).stderr[-1500:], file=sys.stderr)
            return 2
        start("node", [str(bins / "p2pnode"), "--config", str(work / "node.json")], {"P2P_NODE_CONFIG": str(work / "node.json")})
        st, _, b = call(gw_port, "POST", "/v1/admin/keys", admin, {"name": "spaces-e2e"})
        if st not in (200, 201):
            print(f"no API key ({st})", file=sys.stderr)
            return 2
        run = Run(gw_port, json.loads(b)["key"])
        if not wait_for(lambda: (run.api("GET", "/v1/spaces/offers")[1] or {}).get("data"), 60, 0.5):
            print("no provider offers workspaces:\n" + (work / "node.log").read_text()[-1500:] + (work / "gateway.log").read_text()[-1500:], file=sys.stderr)
            return 2
        scenario(run, pv_port, args)
        if args.web:
            # The page as a signed-in person uses it; the web app issues that person's own gateway key.
            # SECURITY: the throwaway admin key goes through the environment, never on a command line (CWE-214).
            web = subprocess.run(["npx", "--no-install", "playwright", "test", "--trace", "off", "tests/live/spaces.spec.ts"],
                                 cwd=ROOT / "P2P-AI-Web/TypeScript", stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, check=False,
                                 env=os.environ | {"E2E_GATEWAY_URL": f"http://127.0.0.1:{gw_port}", "E2E_GATEWAY_ADMIN_KEY": admin, "E2E_SPACES_IMAGE": args.image})
            run.check(web.returncode == 0, "the Workspaces page works in a browser", (web.stdout + web.stderr)[-3000:])

        def left() -> str:
            """What the engine still holds with the label of a space."""
            out = ""
            for kind in (["ps", "-aq"], ["network", "ls", "-q"], ["volume", "ls", "-q"]):
                out += subprocess.run(["docker", *kind, "--filter", "label=io.p2p-ai.space"], capture_output=True, text=True, check=True).stdout
            return out
        r_left = wait_for(lambda: left() == "", 60, 1)
        run.check(bool(r_left), "nothing is left on the provider's engine", left())
        log = (work / "gateway.log").read_text()
        run.check("site/README" not in log and admin not in log, "the gateway's log holds no command and no key")
        print(f"{run.n - run.failed} of {run.n} checks passed")
        return 1 if run.failed else 0
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        if args.keep or (run and run.failed):
            with open(work / "broker.log", "wb") as f:
                subprocess.run(["docker", "logs", broker], stdout=f, stderr=subprocess.STDOUT, check=False)
            print(f"logs: {work}", file=sys.stderr)
        subprocess.run(["docker", "rm", "-f", broker], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        subprocess.run(["docker", "rmi", "-f", tag], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        if not args.keep and not (run and run.failed):
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
