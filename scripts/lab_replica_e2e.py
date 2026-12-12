#!/usr/bin/env python3
"""End-to-end check of the recorded-capture replica (B5, 2026-12-12; docs/commands/lab-replica-e2e.md).

Purpose
    Prove, with a real browser, that a web app recorded once can be tested later with no network at all:
      1. a small local test app (this script, 127.0.0.1 only) sets a session cookie with a random value, sends a CSP,
         and its page loads a script that fetches a JSON list;
      2. Chromium (pre-installed Playwright, scripts/lab_replica_e2e_browser.mjs) opens it and saves a HAR file;
      3. the app is stopped;
      4. inside a fresh network namespace (`unshare -rn`, only a loopback device, brought up here), `p2plab replica`
         serves the HAR and Chromium opens the replica: the same title and list must render, the CSP must be replayed,
         the session cookie must arrive as REDACTED, an unknown path must get the replica's 404, and the recorded
         cookie value must not appear anywhere in what the browser received;
      5. inside that namespace, a connection to an outside address must fail (the namespace really has no network);
      6. `p2plab replica --summary` must list the endpoints without the cookie value.

Security
    Standard library only (plus the Node Playwright helper); -I safe. The test app binds 127.0.0.1 only; the cookie
    value is random per run and fake (CWE-798); temp files are removed unless --keep. Run code only from this repo.

Usage
    python3 -I scripts/lab_replica_e2e.py [--keep] [--p2plab PATH]
    (internal) python3 -I scripts/lab_replica_e2e.py --inner --p2plab PATH --har PATH --out PATH
Exit codes: 0 all checks passed, 1 a check failed, 2 setup/usage error.
"""
from __future__ import annotations

import argparse
import fcntl
import http.server
import json
import os
import pathlib
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
NODES = ROOT / "P2P-AI-Nodes" / "Go"
BROWSER = ROOT / "scripts" / "lab_replica_e2e_browser.mjs"

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Replica demo</title></head>
<body><h1>Orders</h1><ul id="items"></ul><script src="/app.js"></script></body></html>"""
APP_JS = """fetch('/api/items?limit=5').then(function (r) { return r.json(); }).then(function (list) {
  var ul = document.getElementById('items');
  list.forEach(function (it) { var li = document.createElement('li'); li.textContent = it.name; ul.appendChild(li); });
});"""
ITEMS = json.dumps([{"id": 1, "name": "apples"}, {"id": 2, "name": "pears"}])


def make_app(cookie: str) -> type[http.server.BaseHTTPRequestHandler]:
    """The local test app: three routes, a CSP and a session cookie (value = `cookie`)."""

    class App(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_a):  # keep the test output clean
            pass

        def send(self, status: int, ctype: str, body: str, extra: list[tuple[str, str]] = ()) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in extra:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802 (http.server API)
            if self.path == "/":
                self.send(200, "text/html; charset=utf-8", PAGE, [
                    ("Content-Security-Policy", "default-src 'self'"), ("X-Frame-Options", "DENY"),
                    ("Set-Cookie", f"sid={cookie}; Path=/; HttpOnly; SameSite=Lax")])
            elif self.path == "/app.js":
                self.send(200, "text/javascript", APP_JS)
            elif self.path == "/api/items?limit=5":
                self.send(200, "application/json", ITEMS)
            else:
                self.send(404, "text/plain", "no")

    return App


def loopback_up() -> None:
    """Bring up `lo` in this (new) network namespace with SIOCSIFFLAGS; needs the namespace's CAP_NET_ADMIN."""
    siocgifflags, siocsifflags, iff_up = 0x8913, 0x8914, 0x1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        ifr = struct.pack("16sh22x", b"lo", 0)
        flags = struct.unpack("16sh22x", fcntl.ioctl(s, siocgifflags, ifr))[1]
        fcntl.ioctl(s, siocsifflags, struct.pack("16sh22x", b"lo", flags | iff_up))


def outside_blocked() -> bool:
    """True when a TCP connection to an outside address fails at once (no route), as in the lab."""
    try:
        with socket.create_connection(("192.0.2.1", 80), timeout=3):  # TEST-NET-1, never a real host
            return False
    except OSError:
        return True


def inner(p2plab: str, har: str, out: str) -> int:
    """Runs inside `unshare -rn`: loopback up, replica on, browser replay, results to `out`."""
    loopback_up()
    res: dict = {"outside_blocked": outside_blocked()}
    proc = subprocess.Popen([p2plab, "replica", "--har", har, "--max-wall-s", "120"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = proc.stdout.readline()
        hello = json.loads(line)
        base = hello["listening"] + "/"
        res["hello"] = hello
        r = subprocess.run(["node", str(BROWSER), "replay", base, out + ".browser.json"],
                           capture_output=True, text=True, timeout=120)
        res["browser_exit"] = r.returncode
        res["browser_stderr"] = r.stderr[-2000:]
        if r.returncode == 0:
            res["browser"] = json.loads(pathlib.Path(out + ".browser.json").read_text())
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    pathlib.Path(out).write_text(json.dumps(res, indent=2))
    return 0


def build(tmp: pathlib.Path) -> pathlib.Path:
    out = tmp / "p2plab"
    subprocess.run(["go", "build", "-o", str(out), "./cmd/p2plab"], cwd=NODES, check=True, timeout=600)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="keep the temp working dir")
    ap.add_argument("--p2plab", default="", help="use this p2plab binary instead of building one")
    ap.add_argument("--inner", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--har", default="", help=argparse.SUPPRESS)
    ap.add_argument("--out", default="", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.inner:
        return inner(args.p2plab, args.har, args.out)

    unshare = shutil.which("unshare")
    if not unshare or not sys.platform.startswith("linux") or not shutil.which("node"):
        print("needs Linux with unshare (util-linux) and node with Playwright", file=sys.stderr)
        return 2
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=".lab-replica-e2e-", dir=str(ROOT)))
    fails: list[str] = []
    try:
        p2plab = pathlib.Path(args.p2plab) if args.p2plab else build(tmp)
        cookie = "sess-" + secrets.token_hex(16)  # random, fake, per run (CWE-798)

        # 1-3: record the live app, then stop it.
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_app(cookie))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}/"
        har = tmp / "app.har"
        r = subprocess.run(["node", str(BROWSER), "record", base, str(har)], capture_output=True, text=True, timeout=120)
        srv.shutdown()
        srv.server_close()
        if r.returncode != 0 or not har.is_file():
            print("recording failed:", r.stderr[-2000:], file=sys.stderr)
            return 1
        har_text = har.read_text()
        if cookie not in har_text:
            fails.append("the recorded HAR does not hold the session cookie (the test would prove nothing)")
        print(f"recorded {har.stat().st_size} bytes of HAR from the live app; app stopped")

        # 4-5: replay with no network.
        out = tmp / "inner.json"
        r = subprocess.run([unshare, "-rn", sys.executable, "-I", str(pathlib.Path(__file__).resolve()), "--inner",
                            "--p2plab", str(p2plab.resolve()), "--har", str(har), "--out", str(out)],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0 or not out.is_file():
            print("offline replay failed:", r.stderr[-2000:], file=sys.stderr)
            return 1
        res = json.loads(out.read_text())
        b = res.get("browser") or {}
        checks = {
            "no route outside the namespace": res.get("outside_blocked") is True,
            "browser replay ran": res.get("browser_exit") == 0,
            "page status 200 from the replica": b.get("status") == 200 and b.get("replica_header") == "1",
            "same title": b.get("title") == "Replica demo",
            "same list (script + JSON fetch replayed)": b.get("items") == ["apples", "pears"],
            "CSP replayed": b.get("csp") == "default-src 'self'",
            "session cookie arrives as REDACTED": any(c.get("name") == "sid" and c.get("value") == "REDACTED"
                                                      for c in b.get("cookies", [])),
            "unknown path gets the replica 404": b.get("missing_status") == 404
                                                and b.get("missing_body") == "not in the recorded capture\n",
            "no failed requests": b.get("failed") == [],
            "recorded cookie value nowhere in the replay": cookie not in json.dumps(res),
        }
        # 6: summary.
        r = subprocess.run([str(p2plab), "replica", "--har", str(har), "--summary"], capture_output=True, text=True,
                           timeout=60)
        summ = json.loads(r.stdout) if r.returncode == 0 else {}
        paths = sorted(e["path"] for e in summ.get("endpoints", []))
        checks["summary lists /, /app.js, /api/items"] = all(p in paths for p in ["/", "/app.js", "/api/items"])
        checks["summary has no cookie value"] = cookie not in r.stdout
        for name, ok in checks.items():
            print(("ok   " if ok else "FAIL ") + name)
            if not ok:
                fails.append(name)
        print("summary endpoints:", paths, "cookies_redacted:", summ.get("cookies_redacted"))
    finally:
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print("kept", tmp)
    if fails:
        print(f"FAIL: {len(fails)} check(s)")
        return 1
    print("PASS: recorded with a real browser, replayed with no network; cookie redacted, CSP kept, 404 for the rest")
    return 0


if __name__ == "__main__":
    sys.exit(main())
