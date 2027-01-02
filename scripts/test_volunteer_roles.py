#!/usr/bin/env python3
"""Tests for deploy/volunteer/setup.sh --role both|node|gateway (restructure step 2: one setup for every role).

Purpose: run the real setup.sh, in a throw-away copy of deploy/volunteer, with stub `docker`, `curl` and
`nvidia-smi` programs (no Docker daemon, no network, no GPU) and --no-start, and check the .env it writes:
  * both (default without --gateway-url): profile gateway and one node (P2P_NODE_SCALE=1); node port on loopback, approval off;
  * node (default with --gateway-url): one node, no gateway, the remote overlay;
  * gateway: profile gateway only and P2P_NODE_SCALE=0 (no node, no Ollama, no Linux sandbox), node port on all addresses with
    approval on and an approvals file, no Ollama detection at all, --public-host required;
  * gateway + --dev-tools: runs for admin keys go to the nodes that join (GATEWAY_EXEC=admin);
  * refusals: node-only options with --role gateway, --role node without --gateway-url, --gateway-url with
    another role, an unknown role.
Trust boundaries exercised: operator options (CWE-20); deny by default for a gateway-only machine (NIST CM-7).
Security: setup runs in a temporary folder; the token file holds a random test value, never a real secret.
Run: python3 -I scripts/test_volunteer_roles.py   (standard library only)
"""
import os
import secrets
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SETUP_DIR = ROOT / "deploy" / "volunteer"

# Stub docker: answers setup's questions; for the certificate tool it creates the files gencert would write in the
# mounted folder (empty placeholders, no keys); logs every call so a test can see what ran.
DOCKER = r"""#!/bin/sh
echo "docker $*" >> "$STUBLOG"
case "$*" in
  "compose version --short") echo "2.29.1"; exit 0 ;;
  "info --format {{.OperatingSystem}}") echo "Docker Desktop"; exit 0 ;;
  "version --format {{.Server.Os}} {{.Server.Version}}") echo "linux 29.0.0"; exit 0 ;;
  "version --format {{.Server.Os}}") echo "linux"; exit 0 ;;
  *--socket-gid) echo "0"; exit 0 ;;
esac
case "$*" in
  *gencert*)
    for a in "$@"; do case "$a" in type=bind,source=*) src="${a#type=bind,source=}"; src="${src%%,target=*}" ;; esac; done
    mkdir -p "$src/ca" "$src/server" && : > "$src/ca/ca.pem" && : > "$src/server/tls.crt" && : > "$src/server/tls.key" ;;
esac
exit 0
"""
CURL = r"""#!/bin/sh
echo "curl $*" >> "$STUBLOG"
exit 7
"""
NVIDIA = "#!/bin/sh\nexit 9\n"


class Roles(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="volunteer-roles-"))
        self.dir = self.tmp / "deploy" / "volunteer"
        shutil.copytree(SETUP_DIR, self.dir, ignore=shutil.ignore_patterns(".env", "secrets", "gateway", "tls"))
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name, body in (("docker", DOCKER), ("curl", CURL), ("nvidia-smi", NVIDIA)):
            f = self.bin / name
            f.write_text(body)
            f.chmod(f.stat().st_mode | stat.S_IXUSR)
        self.log = self.tmp / "stub.log"
        self.log.write_text("")
        self.token = self.tmp / "token"
        self.token.write_text(secrets.token_hex(24))
        self.token.chmod(0o600)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_setup(self, *args: str) -> subprocess.CompletedProcess:
        env = {"PATH": f"{self.bin}:{os.environ.get('PATH', '/usr/bin:/bin')}", "HOME": str(self.tmp),
               "STUBLOG": str(self.log)}
        cmd = ["bash", str(self.dir / "setup.sh"), "--no-start", "--no-build", "--no-probe", *args]
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60, cwd=self.tmp)

    def remote(self) -> list:
        return ["--gateway-url", "https://gw.example.org:8090", "--gateway-id", "gw1", "--pubkey", "a" * 64,
                "--token-file", str(self.token)]

    def settings(self) -> dict:
        out = {}
        for line in (self.dir / ".env").read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out[k] = v
        return out

    def profiles(self) -> set:
        return set(filter(None, self.settings()["COMPOSE_PROFILES"].split(",")))

    def ok(self, r: subprocess.CompletedProcess) -> None:
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # ---- the three roles ------------------------------------------------------------------------
    def test_both_is_default(self) -> None:
        r = self.run_setup("--ollama", "bundled")
        self.ok(r)
        self.assertIn("role both", r.stdout)
        self.assertTrue({"gateway", "ollama", "linux"} <= self.profiles())
        s = self.settings()
        self.assertEqual(s["P2P_NODE_SCALE"], "1")
        self.assertEqual(s["GATEWAY_NODE_BIND"], "127.0.0.1")
        self.assertEqual(s["GATEWAY_NODE_REQUIRE_APPROVAL"], "false")

    def test_node_is_default_with_gateway_url(self) -> None:
        r = self.run_setup(*self.remote(), "--ollama", "bundled")
        self.ok(r)
        self.assertIn("role node", r.stdout)
        self.assertEqual(self.settings()["P2P_NODE_SCALE"], "1")
        self.assertNotIn("gateway", self.profiles())
        self.assertIn("compose.remote-gateway.yml", self.settings()["COMPOSE_FILE"])

    def test_gateway_only(self) -> None:
        r = self.run_setup("--role", "gateway", "--public-host", "gw.example.org")
        self.ok(r)
        self.assertIn("role gateway", r.stdout)
        self.assertEqual(self.profiles(), {"gateway"})
        s = self.settings()
        self.assertEqual(s["P2P_NODE_SCALE"], "0")
        self.assertEqual(s["GATEWAY_NODE_BIND"], "0.0.0.0")
        self.assertEqual(s["GATEWAY_NODE_REQUIRE_APPROVAL"], "true")
        self.assertEqual(s["GATEWAY_NODE_APPROVALS_FILE"], "/data/node-approvals.json")
        self.assertEqual(s["P2P_NODE_OLLAMA_URL"], "")
        self.assertEqual(s["GATEWAY_EXEC"], "off")
        # No Ollama or GPU detection on a gateway-only machine.
        self.assertNotIn("api/version", self.log.read_text())
        self.assertIn("gw.example.org", " ".join(l for l in self.log.read_text().splitlines() if "gencert" in l))
        self.assertTrue((self.dir / "gateway" / "ca.pem").is_file())

    def test_gateway_only_dev_tools(self) -> None:
        r = self.run_setup("--role", "gateway", "--public-host", "203.0.113.7", "--dev-tools")
        self.ok(r)
        self.assertEqual(self.settings()["GATEWAY_EXEC"], "admin")
        self.assertEqual(self.settings()["GATEWAY_WORKSPACE_SYNC"], "true")

    # ---- workspaces (setup.sh --spaces, --serve-spaces; docs/features/peer-spaces.md: opt-in) --------
    def test_spaces_off_by_default(self) -> None:
        self.ok(self.run_setup("--ollama", "bundled"))
        s = self.settings()
        self.assertNotIn("compose.spaces.yml", s["COMPOSE_FILE"])
        self.assertNotIn("P2P_COMPOSE_SPACES", s)

    def test_serve_spaces_is_the_gateway_half_only(self) -> None:
        self.ok(self.run_setup("--role", "gateway", "--public-host", "gw.example.org", "--serve-spaces"))
        s = self.settings()
        self.assertIn("compose.spaces.yml", s["COMPOSE_FILE"].split(":"))
        self.assertNotIn("compose.docker-tests.yml", s["COMPOSE_FILE"], "no engine socket on a gateway")

    # SECURITY: the way out for packages exists only when the provider asks for it (NIST CM-7).
    def test_spaces_packages_is_a_switch_of_its_own(self) -> None:
        self.ok(self.run_setup("--ollama", "bundled", "--spaces", "1"))
        self.assertNotIn("compose.spaces-packages.yml", self.settings()["COMPOSE_FILE"])
        self.ok(self.run_setup("--ollama", "bundled", "--spaces", "1", "--spaces-packages", "--force"))
        self.assertIn("compose.spaces-packages.yml", self.settings()["COMPOSE_FILE"].split(":"))

    def test_spaces_refusals(self) -> None:
        self.assert_refused(2, "--spaces", "33")
        self.assert_refused(2, "--spaces", "-1")
        self.assert_refused(2, "--spaces", "2;id")
        self.assert_refused(1, "--spaces-vm")
        self.assert_refused(1, "--spaces-packages")
        self.assert_refused(1, "--node-role", "models", "--spaces", "1")

    # ---- the website (setup.sh --website; Pheonix's choice 2026-11-17: opt-in, this computer only) ---
    def test_website_overlay_and_secrets(self) -> None:
        r = self.run_setup("--role", "gateway", "--public-host", "gw.example.org", "--website",
                           "--website-admin-email", "admin@example.org")
        self.ok(r)
        s = self.settings()
        self.assertIn("compose.website.yml", s["COMPOSE_FILE"].split(":"))
        self.assertEqual(s["WEBSITE_ADMIN_EMAIL"], "admin@example.org")
        key = (self.dir / "secrets" / "website_data_key").read_text()
        pw = (self.dir / "secrets" / "website_admin_password").read_text()
        self.assertRegex(key, r"^[A-Za-z0-9_-]{43}$")  # 32 CSPRNG bytes, URL-safe base64
        self.assertRegex(pw, r"^[A-Za-z0-9_-]{43}$")
        self.assertNotIn(pw, r.stdout + r.stderr, "the password is never printed")
        self.assertIn("secrets/website_admin_password", r.stdout)
        # --force keeps both, so the website's stored keys and first admin still match.
        r = self.run_setup("--role", "gateway", "--public-host", "gw.example.org", "--website",
                           "--website-admin-email", "admin@example.org", "--force")
        self.ok(r)
        self.assertEqual((self.dir / "secrets" / "website_data_key").read_text(), key)
        self.assertEqual((self.dir / "secrets" / "website_admin_password").read_text(), pw)

    def test_website_off_by_default(self) -> None:
        self.ok(self.run_setup("--ollama", "bundled"))
        self.assertNotIn("compose.website.yml", self.settings()["COMPOSE_FILE"])
        self.assertFalse((self.dir / "secrets" / "website_data_key").exists())

    def test_website_refusals(self) -> None:
        self.assert_refused(1, "--website")
        self.assert_refused(1, "--website-admin-email", "a@example.org")
        self.assert_refused(2, "--website", "--website-admin-email", "not-an-email")
        self.assert_refused(2, "--website", "--website-admin-email", "a@example.org\nX=1")
        self.assert_refused(1, *self.remote(), "--website", "--website-admin-email", "a@example.org")

    # ---- request tracing (setup.sh --tracing, 2026-11-17: opt-in, viewer on this computer only) ----
    def test_tracing_overlay(self) -> None:
        for role in (("--ollama", "bundled"), ("--role", "gateway", "--public-host", "gw.example.org")):
            self.ok(self.run_setup(*role, "--tracing", "--force"))
            self.assertIn("compose.tracing.yml", self.settings()["COMPOSE_FILE"].split(":"), role)

    # ---- universal sandbox (setup.sh --universal, ADR-035 U2b: opt-in, roles both and node) ----
    def test_universal_overlay(self) -> None:
        self.ok(self.run_setup("--ollama", "bundled", "--universal", "--force"))
        self.assertIn("compose.universal.yml", self.settings()["COMPOSE_FILE"].split(":"))
        self.assertIn("universal", self.profiles())

    def test_universal_off_by_default(self) -> None:
        self.ok(self.run_setup("--ollama", "bundled", "--force"))
        self.assertNotIn("compose.universal.yml", self.settings()["COMPOSE_FILE"].split(":"))
        self.assertNotIn("universal", self.profiles())

    # ---- universal account sign-in (setup.sh --accounts-homes, ADR-030 A3: opt-in, own gateway only) ----
    HOME_KEY = "A" * 42 + "Q"  # 43 base64url characters, the length of an Ed25519 public key

    def test_accounts_overlay_and_key(self) -> None:
        homes = f"https://accounts.example.org|{self.HOME_KEY},https://id.example.net:8443/p2p|{self.HOME_KEY}"
        r = self.run_setup("--ollama", "bundled", "--gateway-id", "gw-own-1", "--accounts-homes", homes)
        self.ok(r)
        s = self.settings()
        self.assertIn("compose.accounts.yml", s["COMPOSE_FILE"].split(":"))
        self.assertEqual(s["P2P_ACCOUNTS_HOMES"], homes)
        key = (self.dir / "secrets" / "accounts_key").read_text()
        self.assertRegex(key, r"^[A-Za-z0-9_-]{43}$")  # 32 CSPRNG bytes, URL-safe base64
        self.assertNotIn(key, r.stdout + r.stderr + (self.dir / ".env").read_text(), "the key is never printed or in .env")
        # --force keeps the key, so every account keeps its user key on this gateway.
        self.ok(self.run_setup("--ollama", "bundled", "--gateway-id", "gw-own-1", "--accounts-homes", homes, "--force"))
        self.assertEqual((self.dir / "secrets" / "accounts_key").read_text(), key)

    def test_accounts_off_by_default(self) -> None:
        self.ok(self.run_setup("--ollama", "bundled"))
        s = self.settings()
        self.assertNotIn("compose.accounts.yml", s["COMPOSE_FILE"])
        self.assertEqual(s["P2P_ACCOUNTS_HOMES"], "")
        self.assertFalse((self.dir / "secrets" / "accounts_key").exists())

    def test_accounts_refusals(self) -> None:
        ok = f"https://accounts.example.org|{self.HOME_KEY}"
        # The shared default gateway id: a token for one volunteer's gateway would be good on all of them.
        self.assert_refused(1, "--ollama", "bundled", "--accounts-homes", ok)
        # A node for someone else's gateway has no gateway of its own to set.
        self.assert_refused(1, *self.remote(), "--accounts-homes", ok)
        for bad in ("http://accounts.example.org|" + self.HOME_KEY,      # plain http (CWE-319)
                    "https://accounts.example.org",                        # no key
                    "https://accounts.example.org|" + "A" * 42,            # key too short
                    "https://a.example.org|" + self.HOME_KEY + "\nX=1",   # .env injection (CWE-93)
                    "https://user@a.example.org|" + self.HOME_KEY,         # credentials in the URL
                    ",".join([ok] * 9)):                                   # more than 8
            self.assert_refused(2, "--ollama", "bundled", "--gateway-id", "gw-own-1", "--accounts-homes", bad)

    # ---- NEXUS Engine (setup.sh --nexus, ADR-038 E1b: opt-in, roles both and node, node role both or models) ----
    def test_nexus_overlay_token_and_ref(self) -> None:
        r = self.run_setup("--ollama", "bundled", "--nexus")
        self.ok(r)
        s = self.settings()
        self.assertIn("compose.nexus.yml", s["COMPOSE_FILE"].split(":"))
        self.assertRegex(s["P2P_NEXUS_REF"], r"^[0-9a-f]{40}$")  # a full commit id, never a branch
        tok = (self.dir / "secrets" / "nexus_token").read_text()
        self.assertRegex(tok, r"^[A-Za-z0-9_-]{43}$")  # 32 CSPRNG bytes, URL-safe base64
        self.assertNotIn(tok, r.stdout + r.stderr + (self.dir / ".env").read_text(), "the token is never printed or in .env")
        # A second setup keeps the token, so a proxy and a node that were not recreated still agree.
        self.ok(self.run_setup("--ollama", "bundled", "--nexus", "--force"))
        self.assertEqual((self.dir / "secrets" / "nexus_token").read_text(), tok)
        for extra in (("--node-role", "models"), tuple(self.remote())):
            self.ok(self.run_setup("--ollama", "bundled", "--nexus", "--force", *extra))
            self.assertIn("compose.nexus.yml", self.settings()["COMPOSE_FILE"].split(":"), extra)

    def test_nexus_bad_kept_token_is_replaced(self) -> None:
        (self.dir / "secrets").mkdir(mode=0o700, exist_ok=True)
        (self.dir / "secrets" / "nexus_token").write_text("short")
        self.ok(self.run_setup("--ollama", "bundled", "--nexus", "--force"))
        self.assertRegex((self.dir / "secrets" / "nexus_token").read_text(), r"^[A-Za-z0-9_-]{43}$")

    def test_nexus_off_by_default(self) -> None:
        self.ok(self.run_setup("--ollama", "bundled"))
        s = self.settings()
        self.assertNotIn("compose.nexus.yml", s["COMPOSE_FILE"])
        self.assertEqual(s["P2P_NEXUS_REF"], "")
        self.assertFalse((self.dir / "secrets" / "nexus_token").exists())

    def test_nexus_refusals(self) -> None:
        self.assert_refused(1, "--role", "gateway", "--public-host", "gw.example.org", "--nexus")
        self.assert_refused(1, "--node-role", "tools", "--nexus")

    def test_tracing_off_by_default(self) -> None:
        self.ok(self.run_setup("--ollama", "bundled"))
        self.assertNotIn("compose.tracing.yml", self.settings()["COMPOSE_FILE"])

    def test_tracing_refused_for_role_node(self) -> None:
        self.assert_refused(1, *self.remote(), "--tracing")

    # ---- Windows toolkits (2026-11-17) -----------------------------------------------------------
    def test_windows_toolkits_need_windows(self) -> None:
        for flag in ("--windows-git", "--windows-python", "--windows-node", "--windows-pwsh"):
            self.assert_refused(1, "--ollama", "bundled", flag)

    def test_fetch_toolkits_refuses_bad_lists(self) -> None:
        """fetch-toolkits.sh: allow-listed names only, each once, and only names in the lock (CWE-20)."""
        script = self.dir / "windows" / "fetch-toolkits.sh"
        lock = self.dir / "windows" / "toolkits.lock"
        for i, lst in enumerate(["git;id", "git,git", "ruby", "git,python,node,pwsh,git", "GIT", " git"]):
            r = subprocess.run(["sh", str(script), lst, str(lock), str(self.tmp / f"o{i}")],
                               capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 2, lst + r.stdout + r.stderr)
        # The output's parent folder may not exist yet, as /out in the image build (PC run dk17).
        r = subprocess.run(["sh", str(script), "", str(lock), str(self.tmp / "out" / "toolkits")], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((self.tmp / "out" / "toolkits" / "toolkits.lock").read_text(), "")
        bad = self.tmp / "bad.lock"
        bad.write_text("git 2.56.1 Git.exe c330 http://example.org/Git.exe\n")
        r = subprocess.run(["sh", str(script), "git", str(bad), str(self.tmp / "b")], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_toolkits_lock_shape(self) -> None:
        """Every lock line: a known name, a file name, 64 hex and an https URL whose last part is the file."""
        import re
        names = set()
        for line in (self.dir / "windows" / "toolkits.lock").read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            name, ver, file, sha, url = line.split(" ")
            self.assertIn(name, {"git", "python", "node", "pwsh"})
            self.assertRegex(sha, r"^[0-9a-f]{64}$")
            self.assertTrue(url.startswith("https://") and url.endswith("/" + file), url)
            self.assertIn(ver, file)
            names.add(name)
        self.assertEqual(names, {"git", "python", "node", "pwsh"})

    # ---- refusals -------------------------------------------------------------------------------
    def assert_refused(self, code: int, *args: str) -> None:
        r = self.run_setup(*args)
        self.assertEqual(r.returncode, code, r.stdout + r.stderr)
        self.assertFalse((self.dir / ".env").exists(), "nothing may be written when setup refuses")

    def test_gateway_needs_public_host(self) -> None:
        self.assert_refused(1, "--role", "gateway")

    def test_gateway_refuses_node_options(self) -> None:
        gw = ["--role", "gateway", "--public-host", "gw.example.org"]
        for extra in (["--linux", "base"], ["--web", "docs"], ["--docker-tests"], ["--spaces", "2"], ["--universal"], ["--windows"],
                      ["--ollama", "host"], ["--mock-ollama"]):
            with self.subTest(extra=extra):
                self.assert_refused(1, *gw, *extra)

    def test_gateway_accepts_linux_off(self) -> None:
        self.ok(self.run_setup("--role", "gateway", "--public-host", "gw.example.org", "--linux", "off"))

    def test_node_needs_gateway_url(self) -> None:
        self.assert_refused(1, "--role", "node")

    def test_gateway_url_needs_role_node(self) -> None:
        self.assert_refused(1, "--role", "both", *self.remote())
        self.assert_refused(1, "--role", "gateway", "--public-host", "gw.example.org", *self.remote())

    def test_unknown_role(self) -> None:
        self.assert_refused(2, "--role", "relay")


if __name__ == "__main__":
    unittest.main(verbosity=2)
