#!/usr/bin/env python3
"""Smoke test of the real p2p-accounts binary (ADR-030 phase A1).

Purpose: build cmd/p2p-accounts, start it on loopback, and walk the whole sign-in path a desktop
app uses (sign-in page, CSRF form, PKCE code, token exchange, account API, a gateway token, refresh
rotation and replay, disable, restart). Each check prints PASS or FAIL; the exit code is the number
of failures (0 = all passed). Docs: docs/commands/account-service-smoke.md.

Inputs: none from the network; it talks only to the service it starts on 127.0.0.1.
Outputs: lines on standard output; a temporary data directory that is deleted at the end.
Security notes:
  - SECURITY-WARNING: the service runs with ACCOUNTS_ALLOW_INSECURE_HTTP=on on 127.0.0.1 only
    (INSECURE — DEV ONLY); the service itself refuses that on any other address.
  - The admin key is random per run and lives in a 0600 file in a 0700 temporary directory; it is
    never printed or passed on a command line (CWE-214, CWE-532).
  - The access token signature is checked independently with the `cryptography` package
    (Ed25519), so the test does not trust the service's own verifier.
Dependencies: Go toolchain; Python 3.10+; `cryptography` (optional: the signature check is
skipped with a note when it is missing).
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GO_DIR = os.path.join(REPO, "P2P-AI-Gateways", "Go")
FAILS = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    """Record one check."""
    global FAILS
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f"  ({detail})"))
    if not ok:
        FAILS += 1


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Client:
    """Minimal HTTP client that never follows redirects and keeps cookies for one host."""

    def __init__(self, port: int):
        self.port = port
        self.cookies: dict[str, str] = {}

    def req(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = dict(headers or {})
        if self.cookies:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        for k, v in r.getheaders():
            if k.lower() == "set-cookie":
                name, _, rest = v.partition("=")
                val = rest.split(";", 1)[0]
                if val:
                    self.cookies[name] = val
                else:
                    self.cookies.pop(name, None)
        c.close()
        return r.status, dict((k.lower(), v) for k, v in r.getheaders()), data

    def form(self, path: str, fields: dict):
        return self.req("POST", path, urllib.parse.urlencode(fields).encode(), {"Content-Type": "application/x-www-form-urlencoded"})

    def json(self, method: str, path: str, token: str = "", body: dict | None = None):
        h = {"Authorization": "Bearer " + token} if token else {}
        b = None
        if body is not None:
            h["Content-Type"] = "application/json"
            b = json.dumps(body).encode()
        st, hd, data = self.req(method, path, b, h)
        try:
            return st, json.loads(data or b"{}")
        except ValueError:
            return st, {}


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def start(binary: str, env: dict) -> subprocess.Popen:
    p = subprocess.Popen([binary], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    listen = env.get("ACCOUNTS_LISTEN") or env["GATEWAY_LISTEN"]  # also used by gateway_accounts_e2e.py
    port = int(listen.rsplit(":", 1)[1])
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return p
        except OSError:
            time.sleep(0.1)
    p.kill()
    raise SystemExit("the service did not start: " + (p.stdout.read() if p.stdout else ""))


def stop(p: subprocess.Popen) -> str:
    p.terminate()
    try:
        out, _ = p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
    return out or ""


def main() -> int:
    work = tempfile.mkdtemp(prefix="acct-smoke-")
    os.chmod(work, 0o700)
    try:
        binary = os.path.join(work, "p2p-accounts")
        subprocess.run(["go", "build", "-trimpath", "-o", binary, "./cmd/p2p-accounts"], cwd=GO_DIR, check=True)
        data = os.path.join(work, "data")
        keyfile = os.path.join(work, "admin.key")
        admin = secrets.token_urlsafe(32)
        fd = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, (admin + "\n").encode())
        os.close(fd)
        port = free_port()
        issuer = f"http://127.0.0.1:{port}"
        env = {"PATH": os.environ.get("PATH", ""), "ACCOUNTS_LISTEN": f"127.0.0.1:{port}", "ACCOUNTS_ISSUER": issuer,
               "ACCOUNTS_DATA_DIR": data, "ACCOUNTS_ADMIN_KEY_FILE": keyfile, "ACCOUNTS_ALLOW_INSECURE_HTTP": "on"}

        # A setting the service must refuse: plain HTTP on a non-loopback address.
        bad = dict(env, ACCOUNTS_LISTEN=f"0.0.0.0:{port}")
        r = subprocess.run([binary], env=bad, capture_output=True, text=True, timeout=10)
        check("refuses plain HTTP off loopback", r.returncode == 2 and "TLS" in r.stderr, r.stderr.strip())

        proc = start(binary, env)
        c = Client(port)
        st, meta = c.json("GET", "/.well-known/oauth-authorization-server")
        check("metadata", st == 200 and meta.get("code_challenge_methods_supported") == ["S256"] and meta.get("issuer") == issuer)
        st, out = c.json("POST", "/v1/admin/accounts", admin, {"email": "smoke@example.org", "name": "Smoke"})
        check("admin creates an account", st == 201 and out.get("one_time_password"))
        acct, otp = out.get("account", {}).get("id", ""), out.get("one_time_password", "")
        st, _ = c.json("GET", "/v1/admin/accounts", "wrong-" + admin)
        check("wrong admin key refused", st == 401)

        verifier = b64u(secrets.token_bytes(48))
        chal = b64u(hashlib.sha256(verifier.encode()).digest())
        redirect = "http://127.0.0.1:53999/callback"
        q = {"response_type": "code", "client_id": "p2p-ai-ide", "redirect_uri": redirect, "state": "s1",
             "code_challenge": chal, "code_challenge_method": "S256"}
        st, hd, page = c.req("GET", "/authorize?" + urllib.parse.urlencode(q))
        m = re.search(rb'name="csrf" value="([^"]+)"', page)
        check("sign-in page with CSRF field and CSP", st == 200 and m is not None and "frame-ancestors 'none'" in hd.get("content-security-policy", ""))
        st, hd, page = c.req("GET", "/authorize?" + urllib.parse.urlencode(dict(q, redirect_uri="http://evil.example:80/cb")))
        check("open redirect refused (no Location)", st == 400 and "location" not in hd)
        st, hd, _ = c.form("/authorize", dict(q, csrf=m.group(1).decode() if m else "", email="smoke@example.org", password=otp, device="smoke"))
        loc = urllib.parse.urlparse(hd.get("location", ""))
        lq = urllib.parse.parse_qs(loc.query)
        check("sign-in redirects to the loopback app with code, state and iss", st == 303 and loc.netloc == "127.0.0.1:53999" and lq.get("state") == ["s1"] and lq.get("iss") == [issuer])
        code = lq.get("code", [""])[0]
        tok = {"grant_type": "authorization_code", "code": code, "client_id": "p2p-ai-ide", "redirect_uri": redirect, "code_verifier": verifier, "resource": issuer}
        st, _, body = c.form("/token", tok)
        out = json.loads(body or b"{}")
        check("code exchange", st == 200 and out.get("refresh_token", "").startswith("p2prt_") and out.get("password_change_required") is True)
        rt, at = out.get("refresh_token", ""), out.get("access_token", "")
        st, _, _ = c.form("/token", tok)
        check("code is single use", st == 400)
        st, me = c.json("GET", "/v1/me", at)
        check("account API", st == 200 and me.get("id") == acct and me.get("must_change") is True)
        st, _ = c.json("POST", "/v1/me/password", at, {"current": otp, "new": "smoke test passphrase"})
        check("password change", st == 200)

        st, _, body = c.form("/token", {"grant_type": "refresh_token", "refresh_token": rt, "client_id": "p2p-ai-ide", "resource": "gw-smoke"})
        out = json.loads(body or b"{}")
        check("gateway token", st == 200 and out.get("audience") == "gw-smoke")
        gw, rt2 = out.get("access_token", ""), out.get("refresh_token", "")
        parts = gw.split(".")
        claims = json.loads(unb64u(parts[1])) if len(parts) == 3 else {}
        check("claims: audience, pairwise subject, 5 minutes, no account scope",
              claims.get("aud") == "gw-smoke" and claims.get("sub", "").startswith("u_") and claims.get("sub") != acct
              and claims.get("exp", 0) - claims.get("iat", 0) == 300 and "account" not in claims.get("scope", "").split())
        st, keys = c.json("GET", "/v1/keys")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            k = keys["keys"][0]
            Ed25519PublicKey.from_public_bytes(unb64u(k["x"])).verify(unb64u(parts[2]), (parts[0] + "." + parts[1]).encode())
            check("Ed25519 signature verifies with an independent library", True)
        except ImportError:
            print("NOTE signature check skipped: python package 'cryptography' not installed")
        except Exception as e:  # noqa: BLE001 - any failure is a test failure
            check("Ed25519 signature verifies with an independent library", False, type(e).__name__)
        st, _, _ = c.form("/token", {"grant_type": "refresh_token", "refresh_token": rt, "client_id": "p2p-ai-ide", "resource": "gw-smoke"})
        check("replayed refresh token refused", st == 400)
        st, _, _ = c.form("/token", {"grant_type": "refresh_token", "refresh_token": rt2, "client_id": "p2p-ai-ide", "resource": "gw-smoke"})
        check("the replay ended the whole session", st == 400)

        out1 = stop(proc)
        for name in ("accounts.json", "signing.key", "pairwise.key"):
            mode = stat.S_IMODE(os.stat(os.path.join(data, name)).st_mode)
            check(f"{name} is 0600", mode == 0o600, oct(mode))
        check("data dir is 0700", stat.S_IMODE(os.stat(data).st_mode) == 0o700)
        raw = open(os.path.join(data, "accounts.json"), encoding="utf-8").read()
        check("no token or password in the state file", rt not in raw and rt2 not in raw and otp not in raw)
        check("audit log has events and no email or secret",
              "refresh_reuse_detected" in out1 and "smoke@example.org" not in out1 and otp not in out1 and admin not in out1)

        proc = start(binary, env)
        st, lst = c.json("GET", "/v1/admin/accounts", admin)
        check("accounts survive a restart", st == 200 and [a.get("id") for a in lst.get("accounts", [])] == [acct])
        st, _ = c.json("POST", f"/v1/admin/accounts/{acct}/disable", admin)
        check("disable", st == 200)
        c.cookies.clear()
        st, hd, page = c.req("GET", "/authorize?" + urllib.parse.urlencode(q))
        m = re.search(rb'name="csrf" value="([^"]+)"', page)
        st, hd, page = c.form("/authorize", dict(q, csrf=m.group(1).decode() if m else "", email="smoke@example.org", password="smoke test passphrase"))
        check("disabled account cannot sign in (same answer)", st == 401 and b"wrong email or password" in page)
        stop(proc)

        # Email verification (internal/accounts/email.go), opt-in: a half-configured mail setup stops start-up,
        # then mails go to an owner-only folder (ACCOUNTS_MAIL_DIR) and the link confirms the address.
        r = subprocess.run([binary], env=dict(env, ACCOUNTS_EMAIL_VERIFY="on"), capture_output=True, text=True, timeout=10)
        check("email verification without a mail transport refused at start-up", r.returncode == 2 and "ACCOUNTS_MAIL_DIR" in r.stderr, r.stderr.strip())
        mail_dir = os.path.join(work, "mail")
        proc = start(binary, dict(env, ACCOUNTS_EMAIL_VERIFY="on", ACCOUNTS_MAIL_DIR=mail_dir, ACCOUNTS_MAIL_FROM="accounts@example.org"))
        st, cfg = c.json("GET", "/v1/config")
        check("config shows email_verify on", st == 200 and cfg.get("email_verify") == "on")
        st, out = c.json("POST", "/v1/admin/accounts", admin, {"email": "mail@example.org", "name": "Mail"})
        otp2 = out.get("one_time_password", "")
        c.cookies.clear()
        st, hd, page = c.req("GET", "/authorize?" + urllib.parse.urlencode(q))
        m = re.search(rb'name="csrf" value="([^"]+)"', page)
        st, hd, _ = c.form("/authorize", dict(q, csrf=m.group(1).decode() if m else "", email="mail@example.org", password=otp2, device="smoke"))
        code = urllib.parse.parse_qs(urllib.parse.urlparse(hd.get("location", "")).query).get("code", [""])[0]
        st, _, body = c.form("/token", dict(tok, code=code))
        at2 = json.loads(body or b"{}").get("access_token", "")
        st, out = c.json("POST", "/v1/me/email/verify", at2)
        check("verification mail sent", st == 200 and out.get("sent") is True, str(out))
        files = sorted(f for f in os.listdir(mail_dir) if f.endswith(".eml")) if os.path.isdir(mail_dir) else []
        mail = open(os.path.join(mail_dir, files[-1]), encoding="utf-8").read() if files else ""
        check("mail folder 0700 and mail file 0600", bool(files) and stat.S_IMODE(os.stat(mail_dir).st_mode) == 0o700
              and stat.S_IMODE(os.stat(os.path.join(mail_dir, files[-1])).st_mode) == 0o600)
        lm = re.search(r"/verify-email\?t=(ev1_[A-Za-z0-9_-]+)", mail)
        link_tok = lm.group(1) if lm else ""
        check("mail has To, Subject and the link", "To: mail@example.org" in mail and "Subject: Confirm" in mail and bool(link_tok))
        st, hd, page = c.req("GET", "/verify-email?" + urllib.parse.urlencode({"t": link_tok}))
        st2, me = c.json("GET", "/v1/me", at2)
        check("GET shows the button and changes nothing", st == 200 and b"Confirm my email address" in page and me.get("email_verified") is False)
        st, _, _ = c.req("POST", "/verify-email", urllib.parse.urlencode({"t": link_tok}).encode(),
                         {"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://evil.example"})
        check("foreign Origin refused", st == 400)
        st, _, page = c.req("POST", "/verify-email", urllib.parse.urlencode({"t": link_tok}).encode(),
                            {"Content-Type": "application/x-www-form-urlencoded", "Origin": issuer})
        st2, me = c.json("GET", "/v1/me", at2)
        check("link confirms the address", st == 200 and b"confirmed" in page and me.get("email_verified") is True)
        st, _, _ = c.req("POST", "/verify-email", urllib.parse.urlencode({"t": link_tok}).encode(),
                         {"Content-Type": "application/x-www-form-urlencoded", "Origin": issuer})
        check("link is single use", st == 400)
        out3 = stop(proc)
        check("audit has email events and no link token", "email_verify_sent" in out3 and "email_verified" in out3 and link_tok not in out3)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"{FAILS} failed")
    return FAILS


if __name__ == "__main__":
    sys.exit(main())
