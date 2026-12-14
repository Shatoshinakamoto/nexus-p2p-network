#!/usr/bin/env python3
"""Single PC pass: PRC-C-01 (Go gateway native TLS) and PRC-C-04 (node against a TLS gateway with CA file and pin).

Starts the real gateway with a throw-away certificate, the mock Ollama and the real Go node; checks good and bad trust.
Everything is loopback with per-run random keys in a temp folder that is deleted. SECURITY: argv lists only (CWE-78);
no check ever turns certificate verification off; keys and tokens are never printed (CWE-532).
"""
import hashlib, json, secrets, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request
from pathlib import Path
ROOT = Path(r"A:\nexus-tests\p2pai\P2P-AI"); BIN = Path(r"A:\nexus-tests\p2pai\bin"); sys.path.insert(0, str(ROOT / "scripts"))
from selftrain_e2e import Checks, child_env, free_port, http, wait_for
OSSL = shutil.which("openssl"); M = "mock-model:1b"; GID = "tls-e2e"; c = Checks(); procs = []; logs = []
w = Path(tempfile.mkdtemp(prefix="tls-e2e-", dir=r"A:\nexus-tests\pcpass-e79c9bb\tmp"))

def ossl(*a): subprocess.run([OSSL, *a], check=True, capture_output=True, cwd=w)
def ca(n): ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", n + ".key", "-out", n + ".pem", "-days", "2", "-subj", "/CN=" + n, "-addext", "keyUsage=critical,keyCertSign,cRLSign")
def leaf(n, issuer, san):
    (w / (n + ".ext")).write_text(f"subjectAltName={san}\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    ossl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", n + ".key", "-out", n + ".csr", "-subj", "/CN=" + n)
    ossl("x509", "-req", "-in", n + ".csr", "-CA", issuer + ".pem", "-CAkey", issuer + ".key", "-CAcreateserial", "-out", n + ".pem", "-days", "2", "-extfile", n + ".ext")
def pin(n): return hashlib.sha256(ssl.PEM_cert_to_DER_cert((w / (n + ".pem")).read_text())).hexdigest()
def start(name, argv, env):
    log = open(w / (name + ".log"), "wb"); logs.append(log)
    p = subprocess.Popen(argv, cwd=w, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT); procs.append(p); return p
ctx = None
def https(url, method="GET", key="", body=None):
    r = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json"})
    if key: r.add_header("Authorization", "Bearer " + key)
    try:
        with urllib.request.urlopen(r, timeout=30, context=ctx) as a: return a.status, json.loads(a.read() or b"null")
    except urllib.error.HTTPError as e: return e.code, None
    except OSError as e: return 0, str(e)
def peer(port, cx):
    with socket.create_connection(("127.0.0.1", port), 5) as s, cx.wrap_socket(s, server_hostname="127.0.0.1") as t: return t.version(), hashlib.sha256(t.getpeercert(True)).hexdigest()
try:
    ca("ca1"); ca("ca2"); leaf("gw", "ca1", "IP:127.0.0.1"); leaf("gw2", "ca1", "IP:127.0.0.1")
    shutil.copy(w / "gw.pem", w / "live.pem"); shutil.copy(w / "gw.key", w / "live.key")
    ctx = ssl.create_default_context(cafile=str(w / "ca1.pem")); admin, enroll, sign = (secrets.token_hex(24) for _ in range(3)); (w / "enroll.token").write_text(enroll)
    gp, np, op = free_port(), free_port(), free_port()
    start("ollama", [sys.executable, str(ROOT / "deploy" / "mock_ollama.py")], child_env(w, {"PYTHONPATH": str(ROOT / "P2P-AI-Nodes" / "Python"), "PYTHONDONTWRITEBYTECODE": "1", "MOCK_OLLAMA_MODELS": M, "MOCK_OLLAMA_PORT": str(op), "MOCK_OLLAMA_HOST": "127.0.0.1"}))
    wait_for("mock", lambda: http(f"http://127.0.0.1:{op}/api/version")[0] == 200, 20)
    start("gateway", [str(BIN / "gateway.exe")], child_env(w, {"GATEWAY_LISTEN": f"127.0.0.1:{gp}", "GATEWAY_ID": GID, "GATEWAY_ADMIN_KEY": admin, "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_SIGNING_KEY": sign,
        "GATEWAY_NODE_LISTEN": f"127.0.0.1:{np}", "GATEWAY_NODE_KEY_FILE": str(w / "gateway-node.key"), "GATEWAY_NODE_PUBKEY_FILE": str(w / "pub"), "GATEWAY_ATTACHMENT_DIR": str(w / "att"), "GATEWAY_WORKSPACE_DIR": str(w / "ws"),
        "GATEWAY_HEARTBEAT_TIMEOUT_SEC": "6", "GATEWAY_TLS_CERT": str(w / "live.pem"), "GATEWAY_TLS_KEY": str(w / "live.key")}))
    g = f"https://127.0.0.1:{gp}"
    c.check(bool(wait_for("gateway", lambda: https(g + "/health")[0] == 200, 30)), "PRC-C-01 gateway answers https with a verified certificate")
    v, fp = peer(gp, ctx); c.check(v == "TLSv1.3" and fp == pin("gw"), f"PRC-C-01 negotiated {v} with the expected certificate")
    for ver in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_1):
        x = ssl.create_default_context(cafile=str(w / "ca1.pem")); x.minimum_version = ssl.TLSVersion.TLSv1; x.maximum_version = ver; x.set_ciphers("DEFAULT:@SECLEVEL=0")
        try: got = peer(gp, x)[0]
        except OSError as e: got = "refused: " + (getattr(e, "reason", None) or type(e).__name__)
        c.check(got == "TLSv1.2" if ver == ssl.TLSVersion.TLSv1_2 else got.startswith("refused"), f"PRC-C-01 client limited to {ver.name}: {got}")
    try: peer(gp, ssl.create_default_context(cafile=str(w / "ca2.pem"))); bad = False
    except ssl.SSLCertVerificationError: bad = True
    c.check(bad, "PRC-C-01 a client that trusts another CA refuses the gateway")
    try: s = http(f"http://127.0.0.1:{gp}/health")[0]
    except Exception as e: s = type(e).__name__
    c.check(s != 200, f"PRC-C-01 plain http on the TLS port is not served ({s})")
    pub = wait_for("pub", lambda: (w / "pub").exists() and (w / "pub").read_text().strip(), 10)
    def node(name, tls):
        d = w / name; d.mkdir(); cfg = {"node_name": name, "gateway_url": f"https://127.0.0.1:{np}", "gateway_id": GID, "gateway_public_key_hex": pub, "identity_key_file": str(d / "node.key"), "enroll_token_file": str(w / "enroll.token"),
            "ollama_url": f"http://127.0.0.1:{op}", "heartbeat_interval_s": 1, "status_listen": f"127.0.0.1:{free_port()}", "max_cpu_util_pct": 100, "max_ram_util_pct": 100, "hardware": {"cpu_cores": 4, "ram_gb": 16}, "allowed_models": [M], "tls": tls}
        (d / "node.json").write_text(json.dumps(cfg)); return start(name, [str(BIN / "p2pnode.exe"), "--config", str(d / "node.json")], child_env(w, {}))
    def online(name): return any(n.get("online") and str(n.get("name", "")).startswith(name) for n in ((https(g + "/v1/status", key=admin)[1] or {}).get("nodes") or []))
    A = str(w / "ca1.pem")
    glog = lambda: (w / "gateway.log").read_text(errors="replace").splitlines()
    for name, tls, want in (("wrongca", {"ca_file": str(w / "ca2.pem")}, False), ("noca", {}, False), ("wrongpin", {"ca_file": A, "pin_sha256": "ab" * 32}, False), ("good", {"ca_file": A, "pin_sha256": pin("gw") + "," + pin("gw2")}, True)):
        seen = len(glog()); p = node(name, tls); on = bool(wait_for(f"{name} online", lambda: online(name), 20 if want else 10))
        c.check(on == want, f"PRC-C-04 node '{name}' {'attaches' if want else 'is refused'}")
        tail = [l for l in (w / (name + ".log")).read_text(errors="replace").splitlines() if "tls" in l.lower() or "x509" in l.lower() or "pin" in l.lower()][:1]
        lines = (w / (name + ".log")).read_text(errors="replace").splitlines(); print("   alive:", p.poll() is None, "log:", [l.replace(str(w), "WORK")[:260] for l in lines[-2:]]); import re; print("   gateway saw:", sorted({re.sub(r".*(TLS handshake error).*?: ", r"\1: ", l)[:200] for l in glog()[seen:] if "TLS" in l}) or "no TLS error")
        st = http(f"http://{json.loads((w / name / 'node.json').read_text())['status_listen']}/status") if p.poll() is None else (0, None); print("   node status:", json.dumps({k: v for k, v in (st[1] or {}).items() if "err" in k.lower() or "gateway" in k.lower() or "connected" in k.lower() or k == "online"})[:300])
        if not want: p.kill(); p.wait()
    k = (https(g + "/v1/admin/keys", "POST", admin, {"name": "tls", "monthly_token_cap": 100000})[1] or {}); key = k.get("key") or k.get("api_key") or k.get("secret") or ""
    chat = lambda: https(g + "/v1/chat/completions", "POST", key, {"model": M, "messages": [{"role": "user", "content": "hi"}]})
    s, j = chat(); c.check(s == 200 and bool(j["choices"][0]["message"]["content"]), f"PRC-C-04 a chat over https is answered through the pinned node ({s})")
    time.sleep(11); shutil.copy(w / "gw2.key", w / "live.key"); shutil.copy(w / "gw2.pem", w / "live.pem")
    new = wait_for("renewal", lambda: peer(gp, ctx)[1] == pin("gw2"), 30); c.check(bool(new), "PRC-C-01 a renewed certificate is served without a restart")
    time.sleep(8); s, _ = chat(); c.check(online("good") and s == 200, f"PRC-C-04 the node stays attached on its backup pin after the renewal ({s})")
finally:
    for p in procs[::-1]:
        if p.poll() is None: p.kill(); p.wait()
    for l in logs: l.close()
    shutil.rmtree(w, ignore_errors=True)
print(f"tls-e2e: {c.passed} passed, {c.failed} failed"); sys.exit(1 if c.failed else 0)



