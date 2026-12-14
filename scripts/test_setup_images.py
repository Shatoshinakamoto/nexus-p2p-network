#!/usr/bin/env python3
"""Tests for how deploy/everything/setup.sh and deploy/peer-node/setup.sh use release image data.

Purpose: run the real scripts with stub `docker` and `python3` programs (no Docker, no network) and
check that (1) RELEASE-IMAGES.env lines are copied into deploy/.env only in the exact digest-pinned
form, never over an existing value, and the ingress image is used for gencert without a build,
(2) a sandbox image pinned by digest gives P2P_SANDBOX_IMAGE_DIGEST in the peer node's .env, and
(3) the peer node's setup.sh takes its node and runner images from a release archive's
RELEASE-IMAGES.env only when they are digest-pinned, with explicit options winning, for any language, and
(4) the peer node's --web option writes the web runner settings and the profile only for an allow-listed
mode and the Go node, and leaves them commented out without it (deny by default, NIST CM-7).
Security: CWE-93 / CWE-454 (injected settings), SLSA digest pinning. Standard library only.
Run: python3 -I scripts/test_setup_images.py
"""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
D = "b" * 64


def stubs(d: Path) -> Path:
    """Stub docker (logs its arguments, fakes gencert output) and python3 (writes a minimal deploy/.env)."""
    b = d / "bin"
    b.mkdir()
    (b / "docker").write_text('#!/bin/sh\necho "DOCKER $*" >> "$STUBLOG"\n'
                              'case "$1" in run) mkdir -p .local-tls/server .local-tls/ca; : > .local-tls/server/tls.key;; esac\n')
    (b / "python3").write_text("#!/bin/sh\nprintf 'SECRET=x\\nP2P_WEB_IMAGE=keep\\n' > deploy/.env\n")
    for f in b.iterdir():
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return b


@unittest.skipUnless(shutil.which("sh"), "needs a POSIX sh (the PowerShell twin is checked by rm-ps.ps1)")
class EverythingSetup(unittest.TestCase):
    def run_setup(self, release_env: str | None):
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            b = stubs(d)
            work = d / "w"
            (work / "deploy").mkdir(parents=True)
            (work / "docker-compose.yml").write_text("")
            (work / "deploy/generate_env.py").write_text("")
            if release_env is not None:
                (work / "RELEASE-IMAGES.env").write_text(release_env)
            log = d / "log"
            env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "STUBLOG": str(log)}
            r = subprocess.run(["sh", str(ROOT / "deploy/everything/setup.sh")], cwd=work, env=env,
                               capture_output=True, text=True)
            return r, (work / "deploy/.env").read_text(), log.read_text() if log.exists() else ""

    def test_release_images_are_used(self):
        env_in = (f"# c\nP2P_GATEWAY_IMAGE=ghcr.io/x/gw@sha256:{D}\nP2P_WEB_IMAGE=ghcr.io/x/web@sha256:{D}\n"
                  f"P2P_INGRESS_IMAGE=ghcr.io/x/ing@sha256:{D}\nP2P_BAD_IMAGE=x; rm -rf /\nEVIL=1\n"
                  f"P2P_TAG_IMAGE=ghcr.io/x/t:latest\n")
        r, env, log = self.run_setup(env_in)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"P2P_GATEWAY_IMAGE=ghcr.io/x/gw@sha256:{D}", env)
        self.assertIn("P2P_WEB_IMAGE=keep", env)          # an existing value is not overwritten
        self.assertNotIn("ghcr.io/x/web", env)
        for bad in ("EVIL", "rm -rf", "P2P_TAG_IMAGE", "P2P_BAD_IMAGE"):
            self.assertNotIn(bad, env)
        self.assertIn(f"ghcr.io/x/ing@sha256:{D} gencert", log)
        self.assertNotIn("build", log)                    # nothing is built in a release archive

    def test_without_release_file_it_builds(self):
        r, _, log = self.run_setup(None)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("build ingress", log)
        self.assertIn("p2p-ai/ingress:dev gencert", log)


class DeprecatedNodeLanguages(unittest.TestCase):
    """ADR-034 (2026-11-23): setups offer the Go node only; the other languages are refused unless our own tests
    opt in with P2P_ALLOW_DEPRECATED_NODE=1."""

    def test_non_go_language_is_refused_by_default(self):
        for lang in ("python", "rust", "typescript", "cpp"):
            r, env = PeerNodeSetup.run_peer(self, ["--lang", lang], allow_deprecated=False)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("deprecated (ADR-034", r.stderr)
            self.assertEqual(env, "")


class PeerNodeSetup(unittest.TestCase):
    def run_peer(self, args: list[str], release_env: str | None = None,
                 allow_deprecated: bool = True) -> tuple[subprocess.CompletedProcess, str]:
        """Run deploy/peer-node/setup.sh --no-start from a copy laid out like a release archive.

        The copy sits at <tmp>/deploy/peer-node, so <tmp>/RELEASE-IMAGES.env is where the archive puts it.
        Returns the result and the written .env ("" when none was written).
        """
        with tempfile.TemporaryDirectory() as t:
            d = Path(t)
            pn = d / "deploy" / "peer-node"
            shutil.copytree(ROOT / "deploy/peer-node", pn)
            (pn / "pk").write_text("1".rjust(64, "0"))
            (pn / "tok").write_text("tok-test-123456789012")
            if release_env is not None:
                (d / "RELEASE-IMAGES.env").write_text(release_env)
            r = subprocess.run(
                ["bash", "setup.sh", *args, "--gateway-url", "https://gw.example:8443", "--gateway-id", "g1",
                 "--pubkey-file", "pk", "--token-file", "tok", "--no-start", "--no-gateway-check", "-y", "--force"],
                cwd=pn, capture_output=True, text=True,
                # ADR-034: the deprecated node languages are still tested here, so they are allowed explicitly.
                env={**{k: v for k, v in os.environ.items() if k != "P2P_ALLOW_DEPRECATED_NODE"},
                     **({"P2P_ALLOW_DEPRECATED_NODE": "1"} if allow_deprecated else {})})
            if r.returncode == 3:  # the host check (docker and its Compose plugin) failed
                self.skipTest("setup.sh needs docker with the Compose plugin: " + r.stderr[-200:])
            env = (pn / ".env").read_text() if (pn / ".env").exists() else ""
            return r, env

    # A release archive's RELEASE-IMAGES.env, with lines that must be ignored: a tag (not pinned), a shell
    # injection attempt and an unknown key.
    RELEASE = (f"# P2P-AI v1.2.3: peer-node images\n"
               f"P2P_NODE_IMAGE_GO=ghcr.io/o/p2p-ai-node-go@sha256:{D}\n"
               f"P2P_NODE_IMAGE_PYTHON=ghcr.io/o/p2p-ai-node-python@sha256:{'c' * 64}\n"
               f"P2P_NODE_IMAGE_RUST=ghcr.io/o/p2p-ai-node-rust:latest\n"
               f"P2P_NODE_IMAGE_CPP=x; touch /tmp/p2p-pwned\n"
               f"P2P_SANDBOX_IMAGE_BASE=ghcr.io/o/p2p-ai-sandbox@sha256:{'d' * 64}\n"
               f"P2P_SANDBOX_IMAGE_DEV_CORE_DEBIAN12=ghcr.io/o/p2p-ai-sandbox-dev-core-debian12@sha256:{'e' * 64}\n"
               f"P2P_SANDBOX_IMAGE_DEV_CORE_UBI9=ghcr.io/o/p2p-ai-sandbox-dev-core-ubi9@sha256:{'f' * 64}\n")

    def test_toolkit_presets_pick_one_toolkit_image(self):
        # PRC-B-24: --preset dev-web / dev-systems / dev-data name one fixed toolkit image; an explicit --sandbox wins.
        for preset, image in (("dev-web", "dev-web-debian12"), ("dev-systems", "dev-systems-debian12"),
                              ("dev-data", "dev-data-debian12")):
            r, env = self.run_peer(["--lang", "go", "--preset", preset])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(image, env)
        r, env = self.run_peer(["--lang", "go", "--preset", "dev-web", "--sandbox", "dev-core-ubi9"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("dev-web-debian12", env)
        r, _ = self.run_peer(["--lang", "go", "--preset", "dev-web2"])
        self.assertEqual(r.returncode, 2)

    def test_release_images_are_used_for_any_language(self):
        r, env = self.run_peer(["--lang", "python", "--sandbox", "dev-core-debian12"], self.RELEASE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"P2P_NODE_IMAGE=ghcr.io/o/p2p-ai-node-python@sha256:{'c' * 64}", env)
        self.assertIn(f"P2P_SANDBOX_IMAGE=ghcr.io/o/p2p-ai-sandbox-dev-core-debian12@sha256:{'e' * 64}", env)
        self.assertIn(f"P2P_SANDBOX_IMAGE_DIGEST=sha256:{'e' * 64}", env)
        self.assertIn("P2P_NODE_SANDBOX_SOCKET=/run/p2p-sandbox/sandbox.sock", env)

    def test_explicit_images_win_over_the_release(self):
        r, env = self.run_peer(["--lang", "go", "--image", f"my/node@sha256:{'1' * 64}", "--sandbox", "base",
                                "--sandbox-image", f"my/sbx@sha256:{'2' * 64}"], self.RELEASE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"P2P_NODE_IMAGE=my/node@sha256:{'1' * 64}", env)
        self.assertIn(f"P2P_SANDBOX_IMAGE=my/sbx@sha256:{'2' * 64}", env)
        self.assertNotIn("ghcr.io/o/", env)

    def test_unpinned_or_hostile_release_values_are_ignored(self):
        for lang in ("rust", "cpp"):
            r, env = self.run_peer(["--lang", lang], self.RELEASE)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(f"P2P_NODE_IMAGE=p2p-ai/node:{lang}", env)  # the default, as without a release
            self.assertNotIn("latest", env)
            self.assertNotIn("touch", env)
        self.assertFalse(Path("/tmp/p2p-pwned").exists())

    def test_release_without_the_runner_image_needs_sandbox_image(self):
        r, _ = self.run_peer(["--lang", "go", "--sandbox", "dev-data-debian12"], self.RELEASE)
        self.assertEqual(r.returncode, 1)
        self.assertIn("--sandbox-image", r.stderr)

    def test_extra_os_runners_get_their_own_image_and_digest(self):
        r, env = self.run_peer(["--lang", "go", "--sandbox", "dev-core-debian12,dev-core-ubi9,dev-core-ubuntu2604"],
                               self.RELEASE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"P2P_SANDBOX_IMAGE_UBI9=ghcr.io/o/p2p-ai-sandbox-dev-core-ubi9@sha256:{'f' * 64}", env)
        self.assertIn(f"P2P_SANDBOX_IMAGE_DIGEST_UBI9=sha256:{'f' * 64}", env)
        self.assertNotIn("P2P_SANDBOX_IMAGE_UBUNTU2604", env)  # not in this release: built or local as before
        self.assertIn(f"P2P_SANDBOX_IMAGE_DIGEST=sha256:{'e' * 64}", env)

    def test_without_release_file_nothing_changes(self):
        r, env = self.run_peer(["--lang", "typescript", "--sandbox", "base"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("P2P_NODE_IMAGE=p2p-ai/node:typescript", env)
        self.assertIn("P2P_SANDBOX_IMAGE=p2p-ai/sandbox:dev", env)
        self.assertNotIn("P2P_SANDBOX_IMAGE_DIGEST", env)

    def sandbox_env(self, ref: str) -> str:
        r, env = self.run_peer(["--lang", "go", "--image", f"p2p-ai/node@sha256:{D}", "--sandbox", "base",
                                "--sandbox-image", ref])
        # A failure is a failure, not a skip: a skip here hid that setup.sh stopped before writing .env.
        self.assertEqual(r.returncode, 0, r.stderr)
        return env

    def test_digest_pinned_sandbox_image_sets_digest(self):
        env = self.sandbox_env(f"p2p-ai/sandbox@sha256:{D}")
        self.assertIn(f"P2P_SANDBOX_IMAGE_DIGEST=sha256:{D}", env)

    def test_tag_only_sandbox_image_sets_no_digest(self):
        self.assertNotIn("P2P_SANDBOX_IMAGE_DIGEST", self.sandbox_env("p2p-ai/sandbox:dev"))


    # --web (docs/features/web-fetch.md): the web runner and its egress proxy, Go node only.
    @staticmethod
    def active(env: str, key: str) -> list[str]:
        """The values of the uncommented KEY=... lines of a .env text."""
        return [ln.split("=", 1)[1] for ln in env.splitlines() if ln.startswith(key + "=")]

    def test_web_writes_the_runner_settings_and_profile(self):
        r, env = self.run_peer(["--lang", "go", "--web", "docs"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.active(env, "COMPOSE_PROFILES"), ["web"])
        self.assertEqual(self.active(env, "P2P_NODE_WEB_SOCKET"), ["/run/p2p-web/web.sock"])
        self.assertEqual(self.active(env, "P2P_EGRESS_MODE"), ["docs"])
        self.assertEqual(self.active(env, "P2P_EGRESS_RATE_PER_MIN"), ["60"])
        self.assertEqual(self.active(env, "P2P_EGRESS_MAX_MB_PER_DAY"), ["500"])
        self.assertEqual(self.active(env, "P2P_NODE_SANDBOX_SOCKET"), [])

    def test_web_and_sandbox_share_one_profiles_line(self):
        r, env = self.run_peer(["--lang", "go", "--sandbox", "base", "--web", "open"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.active(env, "COMPOSE_PROFILES"), ["sandbox,web"])
        self.assertEqual(self.active(env, "P2P_EGRESS_MODE"), ["open"])
        self.assertEqual(self.active(env, "P2P_NODE_SANDBOX_SOCKET"), ["/run/p2p-sandbox/sandbox.sock"])

    def test_sandbox_alone_keeps_its_profile(self):
        r, env = self.run_peer(["--lang", "go", "--sandbox", "base"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.active(env, "COMPOSE_PROFILES"), ["sandbox"])
        self.assertEqual(self.active(env, "P2P_NODE_WEB_SOCKET"), [])

    def test_without_options_nothing_optional_is_on(self):
        r, env = self.run_peer(["--lang", "go"])
        self.assertEqual(r.returncode, 0, r.stderr)
        for key in ("COMPOSE_PROFILES", "P2P_NODE_WEB_SOCKET", "P2P_EGRESS_MODE", "P2P_NODE_SANDBOX_SOCKET"):
            self.assertEqual(self.active(env, key), [], key)

    def test_web_refuses_unknown_modes_and_other_node_languages(self):
        # SECURITY: allow-listed values only (CWE-20); a refusal writes no .env at all.
        for args in (["--lang", "go", "--web", "all"], ["--lang", "go", "--web", "docs;id"],
                     ["--lang", "go", "--web", "DOCS"], ["--lang", "python", "--web", "docs"],
                     ["--lang", "rust", "--web", "open"]):
            r, env = self.run_peer(args)
            self.assertEqual(r.returncode, 2, (args, r.stderr))
            self.assertEqual(env, "", args)
            self.assertIn("--web", r.stderr)


if __name__ == "__main__":
    unittest.main()
