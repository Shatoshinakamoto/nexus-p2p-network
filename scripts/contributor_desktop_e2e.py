#!/usr/bin/env python3
"""End-to-end check: the desktop contributor screen's node path with real processes (PRC-B-31..33).

Purpose: the desktop app's "Contribute this computer" panel signs in with scope contribute and hands the
gateway token to `p2pnode --config node.json --contributor bind|status|unbind` on stdin. This script does
the same with real binaries: it builds cmd/p2p-accounts, cmd/gateway and cmd/p2pnode, starts the account
service and a gateway with GATEWAY_CONTRIBUTOR_ACCOUNTS=on on loopback, makes an account, turns on TOTP,
signs in with password + authenticator code asking for "chat contribute", gets a gateway token with scope
contribute, and runs the node command. Refusals are checked too: password-only sign-in for contribute,
a token without the contribute scope, a token on argv-free bad input, a missing identity key.
Each check prints PASS or FAIL; the exit code is the number of failures.
Docs: docs/features/contributor-accounts.md ("Desktop app").

Inputs: none from the network; everything runs on 127.0.0.1.
Outputs: PASS/FAIL lines; a temporary folder (mode 0700), deleted at the end.
Security notes:
  - SECURITY-WARNING: the services run plain HTTP on 127.0.0.1 only (INSECURE — DEV ONLY).
  - Every secret (admin keys, TOTP secret, account token) is random per run, goes to children through
    the environment or stdin only (never argv, CWE-214), and is never printed (CWE-532).
  - TOTP here is RFC 6238 as the account service implements it (HMAC-SHA1, 6 digits, 30 s): SHA-1 is the
    algorithm the RFC and authenticator apps use for HOTP, not a hashing choice of this project.
Dependencies: Go toolchain (go.mod toolchain), Python 3.10+; reuses scripts/account_service_smoke.py helpers.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import account_service_smoke as smoke  # noqa: E402  (helpers: Client, b64u, free_port, start, stop)

GW_DIR = smoke.GO_DIR
NODE_DIR = os.path.join(os.path.dirname(GW_DIR), "..", "P2P-AI-Nodes", "Go")
GATEWAY_ID = "gw-contrib-e2e"
FAILS = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    """Print one PASS/FAIL line; details are cut to 300 chars and never hold secrets."""
    global FAILS
    print(("PASS " if ok else "FAIL ") + name + ("" if ok or not detail else f"  ({detail[:300]})"))
    if not ok:
        FAILS += 1


def totp(secret_b32: str, at: float | None = None) -> str:
    """RFC 6238 code (HMAC-SHA1, 6 digits, 30 s) for a base32 secret, as authenticator apps compute it."""
    pad = "=" * (-len(secret_b32) % 8)
    key = base64.b32decode(secret_b32.upper() + pad)
    step = int((at if at is not None else time.time()) // 30)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def secret_file(path: str, value: str) -> None:
    """Write a secret with mode 0600, refusing to overwrite (CWE-732, CWE-367)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, (value + "\n").encode())
    os.close(fd)


def sign_in(c: smoke.Client, issuer: str, email: str, pw: str, scope: str, code: str = "") -> tuple[int, str, str]:
    """Sign in through /authorize (CSRF + PKCE); returns (status, refresh token, access token for the account
    service or the page text on refusal)."""
    verifier = smoke.b64u(secrets.token_bytes(48))
    redirect = "http://127.0.0.1:53997/cb"
    q = {"response_type": "code", "client_id": "p2p-desktop", "redirect_uri": redirect, "state": "e2e", "scope": scope,
         "code_challenge": smoke.b64u(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"}
    _, _, page = c.req("GET", "/authorize?" + urllib.parse.urlencode(q))
    m = re.search(rb'name="csrf" value="([^"]+)"', page)
    form = dict(q, csrf=m.group(1).decode() if m else "", email=email, password=pw, device="e2e")
    if code:
        form["code"] = code
    st, hd, body = c.form("/authorize", form)
    got = urllib.parse.parse_qs(urllib.parse.urlparse(hd.get("location", "")).query).get("code", [""])[0]
    if st != 303 or not got:
        return st, "", (body or b"").decode(errors="replace")
    st, _, body = c.form("/token", {"grant_type": "authorization_code", "code": got, "client_id": "p2p-desktop",
                                    "redirect_uri": redirect, "code_verifier": verifier, "resource": issuer})
    o = json.loads(body or b"{}")
    return st, o.get("refresh_token", ""), o.get("access_token", "")


def node(bin_: str, cfg: str, action: str, token: str, peer: str = "") -> tuple[int, dict]:
    """Run p2pnode --contributor ACTION with the token on stdin; returns (exit code, parsed JSON line)."""
    args = [bin_, "--config", cfg, "--contributor", action] + (["--contributor-peer", peer] if peer else [])
    r = subprocess.run(args, input=token + "\n", capture_output=True, text=True, timeout=90,
                       env={"PATH": os.environ.get("PATH", "")})
    try:
        return r.returncode, json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return r.returncode, {"stderr": r.stderr.strip()[-200:]}


def main() -> int:
    work = tempfile.mkdtemp(prefix="contrib-e2e-")
    os.chmod(work, 0o700)
    procs = []
    try:
        acc_bin, gw_bin, node_bin = (os.path.join(work, n) for n in ("p2p-accounts", "gateway", "p2pnode"))
        subprocess.run(["go", "build", "-trimpath", "-o", acc_bin, "./cmd/p2p-accounts"], cwd=GW_DIR, check=True)
        subprocess.run(["go", "build", "-trimpath", "-o", gw_bin, "./cmd/gateway"], cwd=GW_DIR, check=True)
        subprocess.run(["go", "build", "-trimpath", "-o", node_bin, "./cmd/p2pnode"], cwd=os.path.normpath(NODE_DIR), check=True)

        # ---- account service ----
        a_port = smoke.free_port()
        issuer = f"http://127.0.0.1:{a_port}"
        a_admin = secrets.token_urlsafe(32)
        secret_file(os.path.join(work, "acct-admin.key"), a_admin)
        procs.append(smoke.start(acc_bin, {"PATH": os.environ.get("PATH", ""), "ACCOUNTS_LISTEN": f"127.0.0.1:{a_port}",
                                           "ACCOUNTS_ISSUER": issuer, "ACCOUNTS_DATA_DIR": os.path.join(work, "acct-data"),
                                           "ACCOUNTS_ADMIN_KEY_FILE": os.path.join(work, "acct-admin.key"),
                                           "ACCOUNTS_ALLOW_INSECURE_HTTP": "on"}))
        c = smoke.Client(a_port)
        st, keys = c.json("GET", "/v1/keys")
        home_key = keys["keys"][0]["x"] if st == 200 else ""
        check("account service up", st == 200 and len(home_key) == 43)

        # ---- gateway with contributor accounts on ----
        g_port, n_port, g_admin = smoke.free_port(), smoke.free_port(), secrets.token_urlsafe(24)
        secret_file(os.path.join(work, "gw-accounts.key"), secrets.token_urlsafe(32))
        procs.append(smoke.start(gw_bin, {
            "PATH": os.environ.get("PATH", ""), "GATEWAY_LISTEN": f"127.0.0.1:{g_port}", "GATEWAY_ID": GATEWAY_ID,
            "GATEWAY_ADMIN_KEY": g_admin, "GATEWAY_ENROLL_TOKEN": secrets.token_urlsafe(24),
            "GATEWAY_SIGNING_KEY": secrets.token_hex(32), "GATEWAY_ATTACHMENT_DIR": os.path.join(work, "att"),
            "GATEWAY_WORKSPACE_DIR": os.path.join(work, "ws"), "GATEWAY_ACCOUNTS_ACCEPT": "on",
            "GATEWAY_ACCOUNTS_HOMES": f"{issuer}|{home_key}", "GATEWAY_ACCOUNTS_KEY_FILE": os.path.join(work, "gw-accounts.key"),
            "GATEWAY_NODE_REQUIRE_APPROVAL": "true", "GATEWAY_CONTRIBUTOR_ACCOUNTS": "on",
            "GATEWAY_NODE_LISTEN": f"127.0.0.1:{n_port}", "GATEWAY_NODE_KEY_FILE": os.path.join(work, "gw-node.key"),
            "GATEWAY_NODE_PUBKEY_FILE": os.path.join(work, "gw-node.pub")}))
        g = smoke.Client(g_port)
        st, _ = g.json("GET", "/health")
        check("gateway up with contributor accounts on", st == 200, str(st))

        # ---- the node the desktop's built-in engine would have: node.json + existing identity key ----
        nd = os.path.join(work, "builtin")
        os.mkdir(nd, 0o700)
        secret_file(os.path.join(nd, "node-go.key"), secrets.token_hex(32))
        with open(os.path.join(work, "gw-node.pub"), encoding="utf-8") as f:
            gw_pub = f.read().strip()
        check("gateway node key published", len(gw_pub) == 64, str(len(gw_pub)))
        cfg = os.path.join(nd, "node.json")
        with open(cfg, "w", encoding="utf-8") as f:
            json.dump({"node_name": "e2e", "gateway_url": f"http://127.0.0.1:{n_port}", "gateway_id": GATEWAY_ID,
                       "gateway_public_key_hex": gw_pub, "identity_key_file": "node-go.key"}, f)

        # ---- a person: account, password change, TOTP on ----
        email = "contrib-e2e@example.org"
        st, out = c.json("POST", "/v1/admin/accounts", a_admin, {"email": email})
        otp = out.get("one_time_password", "")
        st, rt, at = sign_in(c, issuer, email, otp, "chat account")
        check("first sign-in with the one-time password", rt != "", f"{st} {at[:160]}")
        pw = "contributor end to end passphrase"
        st, _ = c.json("POST", "/v1/me/password", at, {"current": otp, "new": pw})
        check("password changed", st == 200, str(st))
        # The password change ends other sessions; sign in again with the new password for TOTP setup.
        st, rt, at = sign_in(c, issuer, email, pw, "chat account")
        st, setup = c.json("POST", "/v1/me/totp/setup", at, {})
        sec = setup.get("secret", "")
        enabled_step = int(time.time() // 30)
        st, _ = c.json("POST", "/v1/me/totp/enable", at, {"code": totp(sec)})
        check("TOTP turned on", st == 200, str(st))

        # ---- refusals before MFA ----
        st, _, page = sign_in(c, issuer, email, pw, "chat contribute")
        check("password-only sign-in asking for contribute is refused", st == 403 or "authenticator" in page, str(st))

        # ---- password + TOTP sign-in with contribute (what the desktop panel's begin() asks for) ----
        # SECURITY: the service refuses a TOTP code twice (replay, CWE-294), so wait for the next 30 s step.
        while int(time.time() // 30) <= enabled_step:
            time.sleep(0.5)
        st, rt, page = sign_in(c, issuer, email, pw, "chat contribute", totp(sec))
        check("password + TOTP sign-in with contribute", st == 200 and rt != "", f"{st} {page[:120]}")

        def gw_token(scope: str) -> str:
            nonlocal rt
            st, _, body = c.form("/token", {"grant_type": "refresh_token", "refresh_token": rt, "client_id": "p2p-desktop",
                                            "resource": GATEWAY_ID, "scope": scope})
            o = json.loads(body or b"{}")
            rt = o.get("refresh_token", rt)
            return o.get("access_token", "")

        tok = gw_token("contribute")
        check("gateway token with scope contribute issued", tok.count(".") == 2)

        # ---- the node command, as the desktop runs it ----
        rc, out = node(node_bin, cfg, "status", tok)
        check("status before bind: no nodes", rc == 0 and out.get("ok") and out["summary"].get("node_count") == 0, json.dumps(out))
        rc, out = node(node_bin, cfg, "bind", tok)
        peer = out.get("peer_id", "")
        check("bind this node", rc == 0 and out.get("ok") and re.fullmatch(r"[0-9a-f]{40}", peer or ""), json.dumps(out))
        rc, out = node(node_bin, cfg, "status", tok)
        nodes = out.get("summary", {}).get("nodes", [])
        check("status shows the bound node", rc == 0 and any(n.get("peer_id") == peer for n in nodes), json.dumps(out))
        st, adm = g.json("GET", "/v1/admin/contributors", g_admin)
        check("gateway admin view lists the binding", st == 200 and bool(peer) and peer in json.dumps(adm), str(st))
        rc, out = node(node_bin, cfg, "bind", tok)
        check("binding again is accepted (same account, idempotent) or refused cleanly", rc in (0, 1) and "ok" in out, json.dumps(out))

        # ---- refusals ----
        chat_only = gw_token("chat")
        rc, out = node(node_bin, cfg, "bind", chat_only)
        check("token without contribute refused by the gateway", rc == 1 and out.get("status") in (401, 403), json.dumps(out))
        rc, out = node(node_bin, cfg, "status", "not a token!")
        check("malformed token refused before any network call (exit 2)", rc == 2, json.dumps(out))
        rc, out = node(node_bin, cfg, "unbind", tok, "zz")
        check("bad peer id refused", rc != 0, json.dumps(out))
        nokey = os.path.join(nd, "nokey.json")
        with open(nokey, "w", encoding="utf-8") as f:
            json.dump({"node_name": "e2e", "gateway_url": f"http://127.0.0.1:{n_port}", "gateway_id": GATEWAY_ID,
                       "gateway_public_key_hex": gw_pub, "identity_key_file": "missing.key"}, f)
        rc, out = node(node_bin, nokey, "bind", tok)
        check("no identity key: refused, no key created", rc == 1 and not os.path.exists(os.path.join(nd, "missing.key")), json.dumps(out))
        other = os.path.join(nd, "other.json")
        with open(other, "w", encoding="utf-8") as f:
            json.dump({"node_name": "e2e", "gateway_url": f"http://127.0.0.1:{n_port}", "gateway_id": "gw-someone-else",
                       "gateway_public_key_hex": gw_pub, "identity_key_file": "node-go.key"}, f)
        rc, out = node(node_bin, other, "bind", tok)
        check("token for this gateway refused when node.json names another gateway", rc == 1, json.dumps(out))

        # ---- unbind ----
        rc, out = node(node_bin, cfg, "unbind", tok)
        check("unbind this node", rc == 0 and out.get("ok"), json.dumps(out))
        rc, out = node(node_bin, cfg, "status", tok)
        check("status after unbind: no nodes", rc == 0 and out["summary"].get("node_count") == 0, json.dumps(out))
        logs = smoke.stop(procs.pop())
        check("no token or TOTP secret in the gateway log", tok not in logs and sec not in logs)
        logs = smoke.stop(procs.pop())
        check("no token or TOTP secret in the account service log", tok not in logs and sec not in logs and pw not in logs)
    finally:
        for p in procs:
            smoke.stop(p)
        shutil.rmtree(work, ignore_errors=True)
    print(f"{FAILS} failed")
    return FAILS


if __name__ == "__main__":
    sys.exit(main())
