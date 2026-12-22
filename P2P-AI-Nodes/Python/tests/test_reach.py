"""Tests for the Python node's own relay dial (p2pnode/reach.py, ADR-026 phase 2b part 1).

What is checked:
  1. Relay URL and relay name allow-lists (https only, no userinfo/path/query, public addresses unless allowed, never
     the metadata address or a relay name) and the ``reach`` config rules (only for a relay-name gateway_url, not with
     gateway_dial or discovery auto, strict types).
  2. Against a fake relay (TLS, real certificate made with the openssl CLI): the DIAL line, ``OK`` followed at once by
     data (no byte is lost), ``ERR <code>`` with the code allow-listed, a relay with a wrong certificate refused, a
     second relay tried when the first refuses, and the inner TLS staying end to end (the relay never sees clear text).
  3. Interop with the real Go agent (skipped unless ``P2PREACH_BIN`` names a built ``p2preach``): ``p2preach relay``
     and ``p2preach serve`` in front of a TLS gateway, and the node's Http client reaching it with no p2preach on the
     node side.
Security: CWE-918, CWE-295, CWE-319, CWE-441, CWE-117. Throw-away keys and certificates in a temporary folder.
Run: python3 -m pytest -q tests/test_reach.py   (P2PREACH_BIN=/path/to/p2preach for part 3)
"""
import hashlib
import http.server
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).parents[1]))
from p2pnode import config, httpx, reach  # noqa: E402

import pytest  # noqa: E402

GID = "a" * 40
RELAY_HOST = GID + reach.REACH_SUFFIX
BASE = {"node_name": "n", "gateway_url": f"https://{RELAY_HOST}:8090", "gateway_id": "g",
        "gateway_public_key_hex": "a" * 64}


# --- 1. allow-lists and config ------------------------------------------------------------------------------------

@pytest.mark.parametrize("url,allow,want", [
    ("https://relay.example.org/", False, ("relay.example.org", 443)),
    ("https://Relay.Example.org:8443", False, ("relay.example.org", 8443)),
    ("https://8.8.8.8:443/", False, ("8.8.8.8", 443)),
    ("https://127.0.0.1:8443", True, ("127.0.0.1", 8443)),
])
def test_relay_url_ok(url, allow, want):
    assert reach.parse_relay_url(url, allow) == want


@pytest.mark.parametrize("url,allow", [
    ("http://relay.example.org/", False),          # plain text
    ("https://u:p@relay.example.org/", False),     # userinfo
    ("https://relay.example.org/x", False),        # path
    ("https://relay.example.org/?a=1", False),     # query
    ("https://relay.example.org/#f", False),       # fragment
    ("https://127.0.0.1:8443", False),             # loopback without allow
    ("https://10.0.0.1/", False),                  # private without allow
    ("https://169.254.169.254/", True),            # metadata, never
    ("https://0.0.0.0/", True),                    # unspecified, never
    ("https://[ff02::1]/", True),                  # multicast, never
    ("https://" + RELAY_HOST + "/", False),        # a relay name as a relay
    ("https://relay.example.org:0/", False),
    ("https://relay.example.org:99999/", False),
    (5, False),
])
def test_relay_url_refused(url, allow):
    with pytest.raises(reach.ReachError):
        reach.parse_relay_url(url, allow)


def test_relay_name():
    assert reach.parse_relay_name(RELAY_HOST) == GID
    assert reach.parse_relay_name(RELAY_HOST.upper() + ".") == GID
    for bad in ("x" + RELAY_HOST, "a" * 39 + reach.REACH_SUFFIX, "example.org", "", None):
        assert reach.parse_relay_name(bad) is None
    assert reach.gateway_target(f"https://{RELAY_HOST}:8090/") == (GID, 8090)
    assert reach.gateway_target(f"https://{RELAY_HOST}") == (GID, 443)
    assert reach.gateway_target(f"http://{RELAY_HOST}:8090") == (None, None)
    assert reach.gateway_target("https://gw.example.org:8090") == (None, None)


def test_config_rules():
    ok = config.parse(json.dumps(dict(BASE, reach={"relays": ["https://relay.example.org/"]})))
    assert ok["reach"]["relays"] == ["https://relay.example.org/"]
    assert config.parse(json.dumps(BASE))["reach"]["relays"] == []  # default: off
    # The Go node's switch: this node says that it cannot keep it, with relays and without, and takes only a real off.
    assert config.parse(json.dumps(dict(BASE, reach={"require_post_quantum": False})))["reach"]["relays"] == []
    for value in (True, "off", "false", 0, None):
        for relays in ([], ["https://r.example.org/"]):
            with pytest.raises(config.ConfigError, match="Go node only"):
                config.parse(json.dumps(dict(BASE, reach={"relays": relays, "require_post_quantum": value})))
    for bad, why in [
        (dict(BASE, gateway_url="https://gw.example.org:8090", reach={"relays": ["https://r.example.org/"]}), "relay"),
        (dict(BASE, gateway_dial="127.0.0.1:1", reach={"relays": ["https://r.example.org/"]}), "not both"),
        (dict(BASE, reach={"relays": ["https://r.example.org/"] * 2}), "duplicate"),
        (dict(BASE, reach={"relays": [f"https://r{i}.example.org/" for i in range(5)]}), "at most 4"),
        (dict(BASE, reach={"relays": ["https://r.example.org/"], "allow_private_relay": "false"}), "true or false"),
        (dict(BASE, reach={"relays": ["https://10.1.1.1/"]}), "not allowed"),
        (dict(BASE, reach="https://r.example.org/"), "object"),
    ]:
        with pytest.raises(config.ConfigError, match=why):
            config.parse(json.dumps(bad))


# --- 2. against a fake relay --------------------------------------------------------------------------------------

def _cert(d, name, san):
    key, crt = d / f"{name}.key", d / f"{name}.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(key), "-out", str(crt), "-days", "1", "-subj", f"/CN={name}",
                    "-addext", f"subjectAltName={san}"], check=True, capture_output=True)
    return str(crt), str(key)


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl CLI not installed")
    d = tmp_path_factory.mktemp("reach")
    return {"relay": _cert(d, "relay", "IP:127.0.0.1"), "gw": _cert(d, "gw", f"DNS:{RELAY_HOST}"),
            "other": _cert(d, "other", "IP:127.0.0.1"), "dir": d}


class FakeRelay:
    """A TLS relay that reads the DIAL line and answers ``answer``; on OK it carries bytes to a TLS gateway that
    answers HTTP. ``seen`` records the DIAL lines and every byte it forwarded."""

    def __init__(self, cert, gw_cert, answer=b"OK\n"):
        self.answer, self.seen, self.lines = answer, [], []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*cert)
        self.ln = ctx.wrap_socket(socket.create_server(("127.0.0.1", 0)), server_side=True)
        self.port = self.ln.getsockname()[1]
        self.gw = _gateway(gw_cert)
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.ln.accept()
            except ssl.SSLError:
                continue  # a client that refused our certificate
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        line = b""
        while not line.endswith(b"\n") and len(line) < 300:
            b = c.recv(1)
            if not b:
                return
            line += b
        self.lines.append(line.decode())
        if not self.answer.startswith(b"OK"):
            c.sendall(self.answer)
            c.close()
            return
        up = socket.create_connection(("127.0.0.1", self.gw.server_address[1]))

        def pipe(a, b, record):
            try:
                while True:
                    data = a.recv(65536)
                    if not data:
                        break
                    if record:
                        self.seen.append(data)
                    b.sendall(data)
            except OSError:
                pass
            finally:
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        c.sendall(self.answer)
        threading.Thread(target=pipe, args=(c, up, True), daemon=True).start()
        threading.Thread(target=pipe, args=(up, c, False), daemon=True).start()

    def close(self):
        self.ln.close()
        self.gw.shutdown()


def _gateway(cert):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"host": self.headers.get("Host"), "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*cert)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _pin(crt):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path(crt).read_text())).hexdigest()


def _client(fwd_addr, certs):
    gw_crt = certs["gw"][0]
    return httpx.Http(f"https://{RELAY_HOST}:8090", tls={"ca_file": gw_crt, "pin_sha256": _pin(gw_crt)}, timeout=5,
                      dial=fwd_addr)


def test_forwarder_reaches_the_gateway_with_tls_end_to_end(certs):
    relay = FakeRelay(certs["relay"], certs["gw"])
    fwd = reach.RelayForwarder(GID, 8090, [("127.0.0.1", relay.port)], reach.relay_context(certs["relay"][0]))
    try:
        addr = fwd.start()
        assert addr[0] == "127.0.0.1"  # loopback only (CWE-441)
        assert _client(addr, certs).json("GET", "/v1/x") == {"host": f"{RELAY_HOST}:8090", "path": "/v1/x"}
        assert relay.lines == [f"DIAL {GID} 8090\n"]
        # The relay carried TLS records only: the request never crossed it in clear text (CWE-319).
        assert relay.seen and not any(b"GET /v1/x" in chunk for chunk in relay.seen)
        time.sleep(0.2)
        assert fwd.stats["ok"] == 1
    finally:
        fwd.stop()
        relay.close()


def test_ok_with_data_in_the_same_packet_loses_nothing():
    """The answer line is read byte by byte, so data the relay sends right after OK reaches the caller."""
    a, b = socket.socketpair()
    b.sendall(b"OK\nhello")
    assert reach._read_line(a) == "OK"
    assert a.recv(5) == b"hello"
    b.sendall(b"x" * 300)
    with pytest.raises(OSError, match="too long"):
        reach._read_line(a)  # bounded line (CWE-400)
    a.close()
    b.close()


def test_refusal_codes_are_allow_listed(certs):
    for answer, want in [(b"ERR no_gateway\n", "no_gateway"), (b"ERR <script>\n", "unknown"), (b"HELLO\n", "unknown")]:
        relay = FakeRelay(certs["relay"], certs["gw"], answer=answer)
        try:
            with pytest.raises(reach.RelayRefused) as e:
                reach.dial_via(("127.0.0.1", relay.port), reach.relay_context(certs["relay"][0]), GID, 8090, 3)
            assert e.value.code == want  # CWE-117: nothing else from the relay reaches a log line
        finally:
            relay.close()


def test_relay_with_an_untrusted_certificate_is_refused(certs):
    relay = FakeRelay(certs["other"], certs["gw"])  # the client trusts only certs["relay"]
    try:
        with pytest.raises(ssl.SSLError):
            reach.dial_via(("127.0.0.1", relay.port), reach.relay_context(certs["relay"][0]), GID, 8090, 3)
        assert relay.lines == []  # nothing was sent to it (CWE-295)
    finally:
        relay.close()


def test_second_relay_is_tried_and_a_refusal_closes_the_local_connection(certs):
    bad = FakeRelay(certs["relay"], certs["gw"], answer=b"ERR busy\n")
    good = FakeRelay(certs["relay"], certs["gw"])
    ctx = reach.relay_context(certs["relay"][0])
    fwd = reach.RelayForwarder(GID, 8090, [("127.0.0.1", bad.port), ("127.0.0.1", good.port)], ctx)
    only_bad = reach.RelayForwarder(GID, 8090, [("127.0.0.1", bad.port)], ctx)
    try:
        assert _client(fwd.start(), certs).json("GET", "/y")["path"] == "/y"
        addr = only_bad.start()
        s = socket.create_connection(addr, timeout=5)
        assert s.recv(1) == b""  # fail closed: the local connection is closed, nothing else is tried
        s.close()
    finally:
        fwd.stop()
        only_bad.stop()
        bad.close()
        good.close()


def test_forwarder_refuses_bad_arguments():
    for args in [("x" * 40, 1, [("h", 1)]), (GID, 0, [("h", 1)]), (GID, 1, []), (GID, 1, [("h", 1)] * 5)]:
        with pytest.raises(ValueError):
            reach.RelayForwarder(*args, ctx=None)
    assert reach.RelayForwarder.from_config(BASE["gateway_url"], reach.DEFAULTS) is None


# --- 3. interop with the real Go agent ----------------------------------------------------------------------------

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(not os.environ.get("P2PREACH_BIN"), reason="set P2PREACH_BIN to a built p2preach")
def test_interop_with_go_relay_and_gateway_agent(tmp_path):
    binp = os.environ["P2PREACH_BIN"]
    env = dict(os.environ, P2P_REACH_TEST_ALLOW_ROOT="1")  # TEST ONLY: the cloud test runner is root
    # The gateway agent's key gives the gateway id; the gateway certificate names that id's relay name.
    out = subprocess.run([binp, "keygen", "--out", str(tmp_path / "gw.seed")], capture_output=True, text=True,
                         env=env, check=True).stdout.split()
    gid = next(w for w in out if len(w) == 40 and all(c in "0123456789abcdef" for c in w))
    rname = gid + reach.REACH_SUFFIX
    rcrt, rkey = _cert(tmp_path, "relay", "IP:127.0.0.1")
    gcrt, gkey = _cert(tmp_path, "gw", f"DNS:{rname}")
    gw = _gateway((gcrt, gkey))
    rport = _free_port()
    procs = []
    try:
        procs.append(subprocess.Popen([binp, "relay", "--listen", f"127.0.0.1:{rport}", "--name", "127.0.0.1",
                                       "--cert", rcrt, "--key", rkey, "--stun=false"], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True))
        time.sleep(0.5)
        procs.append(subprocess.Popen([binp, "serve", "--relay", f"https://127.0.0.1:{rport}/", "--key-file",
                                       str(tmp_path / "gw.seed"), "--forward", f"8090=127.0.0.1:{gw.server_address[1]}",
                                       "--ca", rcrt, "--allow-private-relay", "--punch=false"], env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True))
        cfg = config.parse(json.dumps(dict(BASE, gateway_url=f"https://{rname}:8090", reach={
            "relays": [f"https://127.0.0.1:{rport}/"], "ca_file": rcrt, "allow_private_relay": True})))
        fwd = reach.RelayForwarder.from_config(cfg["gateway_url"], cfg["reach"])
        addr = fwd.start()
        h = httpx.Http(cfg["gateway_url"], tls={"ca_file": gcrt, "pin_sha256": _pin(gcrt)}, timeout=5, dial=addr)
        got, deadline = None, time.monotonic() + 15
        while got is None:
            try:
                got = h.json("GET", "/v1/hello")
            except (OSError, ssl.SSLError, httpx.HttpError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.5)  # the gateway agent is still registering at the relay
        assert got == {"host": f"{rname}:8090", "path": "/v1/hello"}
        fwd.stop()
    finally:
        for p in procs:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        gw.shutdown()
