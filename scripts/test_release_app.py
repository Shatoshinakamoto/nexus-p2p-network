#!/usr/bin/env python3
"""Unit tests for scripts/release_app.py and scripts/third_party_notices.py (no Docker, cargo or key).

Covers the licence allow-list (deny by default, SPDX AND/OR handling, NIST SP 800-161 SR-3), the
notices builder (one copy per distinct licence text, control characters stripped, CWE-116), the npm
package-name check that keeps lockfile data out of paths (CWE-22), and release_app.py's input
checks: version, thumbprint and timestamp URL allow-lists (CWE-20, CWE-88), the clean-tree/tag rule
(NIST CM-2), the space-free installer names that SHA256SUMS accepts, and the draft-only upload.
Run: python3 -I scripts/test_release_app.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release
import release_app as A
import third_party_notices as N


class LicencePolicy(unittest.TestCase):
    def test_allowed(self):
        for ok in ("MIT", "MIT OR Apache-2.0", "MIT/Apache-2.0", "(MIT OR Apache-2.0) AND Unicode-3.0",
                   "Apache-2.0 AND ISC", "MPL-2.0", "(MPL-2.0 OR Apache-2.0)", "Unlicense OR MIT",
                   "CDLA-Permissive-2.0", "MIT OR GPL-3.0-or-later"):
            self.assertTrue(N.licence_ok(ok), ok)

    def test_denied(self):
        for bad in ("", "  ", "GPL-3.0", "AGPL-3.0-only", "LGPL-3.0-or-later", "SSPL-1.0", "BUSL-1.1",
                    "MIT AND GPL-2.0", "Apache-2.0 AND LGPL-3.0-or-later", "SEE LICENSE IN LICENSE.txt",
                    "Proprietary", "CC-BY-NC-4.0"):
            self.assertFalse(N.licence_ok(bad), bad)


class Notices(unittest.TestCase):
    def _pkg(self, root: Path, name: str, text: str, lic: str = "MIT") -> dict:
        d = root / name
        d.mkdir()
        (d / "LICENSE").write_text(text, encoding="utf-8")
        return {"eco": "crate", "name": name, "version": "1.0.0", "license": lic, "dir": d,
                "source": f"https://crates.io/crates/{name}/1.0.0"}

    def test_dedupe_and_failures(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            pkgs = [self._pkg(root, "a", "Same MIT text\n"), self._pkg(root, "b", "Same MIT text\n"),
                    self._pkg(root, "c", "Other\x1b[31m text\n", "GPL-3.0")]
            text, failures = N.build_notices("App", pkgs)
        self.assertEqual(text.count("Same MIT text"), 1)
        self.assertIn("crate: a 1.0.0 (MIT)", text)
        self.assertIn("crate: b 1.0.0 (MIT)", text)
        self.assertNotIn("\x1b", text)  # SECURITY: control characters removed (CWE-116)
        self.assertEqual(failures, ["crate c 1.0.0: GPL-3.0"])

    def test_missing_file_and_mpl_source(self):
        with tempfile.TemporaryDirectory() as t:
            pkg = {"eco": "crate", "name": "m", "version": "0.3.5", "license": "MPL-2.0", "dir": Path(t) / "none",
                   "source": "https://crates.io/crates/m/0.3.5"}
            text, failures = N.build_notices("App", [pkg])
        self.assertEqual(failures, [])
        self.assertIn("ship no licence file", text)
        self.assertIn("m 0.3.5: https://crates.io/crates/m/0.3.5", text)

    def test_npm_name_check(self):
        with tempfile.TemporaryDirectory() as t:
            app = Path(t)
            (app / "node_modules").mkdir()
            for bad in ("node_modules/../../etc", "node_modules/@x/../../y", "node_modules/A B"):
                (app / "package-lock.json").write_text(json.dumps({"packages": {"": {}, bad: {"license": "MIT"}}}))
                with self.assertRaises(N.NoticeError, msg=bad):
                    N.npm_packages(app)
            (app / "package-lock.json").write_text(json.dumps({"packages": {
                "": {}, "node_modules/react": {"version": "19.3.1", "license": "MIT"},
                "node_modules/vite": {"version": "8", "license": "MIT", "dev": True}}}))
            self.assertEqual([p["name"] for p in N.npm_packages(app)], ["react"])  # dev-only left out


class ReleaseAppChecks(unittest.TestCase):
    def test_names_pass_sums_check(self):
        for _, suffix in A.BUNDLES.values():
            for app in A.APPS.values():
                name = f"{app['slug']}-v1.2.3-rc.1-{suffix}"
                self.assertTrue(release.SUMS_NAME_RE.fullmatch(name), name)

    def test_collect_renames(self):
        with tempfile.TemporaryDirectory() as t:
            bundle, out = Path(t) / "bundle", Path(t) / "out"
            (bundle / "nsis").mkdir(parents=True)
            out.mkdir()
            (bundle / "nsis" / "P2P-AI IDE_0.1.0_x64-setup.exe").write_bytes(b"MZ")
            names = A.collect(bundle, ["nsis"], "p2p-ai-ide", "v0.1.0", out)
            self.assertEqual(names, ["p2p-ai-ide-v0.1.0-windows-x64-setup.exe"])
            (bundle / "nsis" / "second-setup.exe").write_bytes(b"MZ")
            with self.assertRaises(release.ReleaseError):
                A.collect(bundle, ["nsis"], "p2p-ai-ide", "v0.1.0", out)  # ambiguous: refuse

    def _build_args(self, **kw):
        base = dict(app="desktop", version="v0.1.0", platform="windows", repo=None, sign_thumbprint=None,
                    timestamp_url=None, cache_dir=None, allow_dirty=True)
        base.update(kw)
        return mock.Mock(**base)

    def test_signing_inputs(self):
        with mock.patch.object(A, "check_tree", return_value="c" * 40), \
                mock.patch.object(A, "check_conf_version", return_value={}):
            for kw in ({"sign_thumbprint": "abc", "timestamp_url": "https://ts.example"},
                       {"sign_thumbprint": "A" * 40, "timestamp_url": "http://ts.example"},
                       {"sign_thumbprint": "A" * 40, "timestamp_url": None},
                       {"sign_thumbprint": "A" * 40, "timestamp_url": "https://ts.example/$(x)"},
                       {"sign_thumbprint": "A" * 40, "timestamp_url": "https://ts.example", "platform": "linux"}):
                with self.assertRaises(release.ReleaseError, msg=repr(kw)):
                    A.cmd_build(self._build_args(**kw))
        with self.assertRaises(release.ReleaseError):
            A.cmd_build(self._build_args(version="0.1.0"))

    def _linux_build_calls(self, cache, engine="docker"):
        """Run build_linux with docker and git mocked; return the recorded commands and the result."""
        calls = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            if cmd[:2] == [engine, "run"]:
                io = Path(next(m for m in cmd if m.endswith(",target=/io")).split(",")[1].split("=", 1)[1])
                for b in ("deb", "rpm"):
                    (io / "bundle" / b).mkdir(parents=True)  # what the container's cp would leave
            return ""

        with tempfile.TemporaryDirectory() as t, \
                mock.patch.object(release, "run", side_effect=fake_run), \
                mock.patch.object(release, "ctr", return_value=engine), \
                mock.patch.object(A.subprocess, "run") as vol_rm:
            result = A.build_linux(Path(t), "desktop", ["deb", "rpm"], cache, Path(t) / "work")
            self.assertTrue((result / "deb").is_dir())
            # The per-build volume is always removed afterwards.
            self.assertEqual(vol_rm.call_args[0][0][:4], [engine, "volume", "rm", "-f"])
        return calls

    def test_linux_build_keeps_cargo_on_linux_fs(self):
        """Source, target/ and crate cache live in Docker volumes, not host bind mounts (WSL 9P slowness)."""
        run = next(c for c in self._linux_build_calls(None) if c[:2] == ["docker", "run"])
        mounts = [run[i + 1] for i, x in enumerate(run) if x == "--mount"]
        src = next(m for m in mounts if m.endswith("target=/src"))
        self.assertTrue(src.startswith("type=volume,source=p2p-ai-tauri-build-"), src)
        self.assertIn(f"type=volume,source={A.CARGO_CACHE_VOLUME},target=/home/builder/.cargo", mounts)
        binds = [m for m in mounts if m.startswith("type=bind")]
        self.assertEqual(len(binds), 1)  # only the small tarball-in / packages-out folder
        self.assertTrue(binds[0].endswith("target=/io"))
        # Hardening flags are unchanged.
        for flag in ("--cap-drop", "ALL", "no-new-privileges", "10001:10001"):
            self.assertIn(flag, run)

    def test_linux_build_follows_the_engine_setting(self):
        """P2P_CONTAINER_ENGINE=podman: every step runs podman (docs/features/container-engines.md)."""
        calls = self._linux_build_calls(None, engine="podman")
        self.assertTrue(calls and all(c[0] in ("podman", "git") for c in calls), calls)

    def test_linux_build_volume_names_are_unique(self):
        names = set()
        for _ in range(3):
            run = next(c for c in self._linux_build_calls(None) if c[:2] == ["docker", "run"])
            names.add(next(m for m in run if m.endswith("target=/src")))
        self.assertEqual(len(names), 3)

    def test_linux_build_explicit_cache_dir_is_a_bind(self):
        with tempfile.TemporaryDirectory() as t:
            run = next(c for c in self._linux_build_calls(Path(t) / "cache") if c[:2] == ["docker", "run"])
        self.assertTrue(any(m.startswith("type=bind,") and m.endswith("target=/home/builder/.cargo") for m in run))

    def test_linux_build_takes_the_extra_folders(self):
        """The verified folders and their config overlay reach the source tree in the container."""
        config = {"bundle": {"resources": {"bench-kit": "bench-kit"}}}
        with tempfile.TemporaryDirectory() as t:
            work = Path(t) / "work"
            (work / "stage" / "bench-kit").mkdir(parents=True)

            def fake_run(cmd, **kw):
                if cmd[1] == "run":
                    io = work / "io"
                    self.assertTrue((io / "stage" / "bench-kit").is_dir())
                    self.assertEqual(json.loads((io / "extra.conf.json").read_text()), config)
                    self.assertIn("cp -R /io/stage/. /src/P2P-AI-Desktop/app/src-tauri/ && ", cmd[-1])
                    self.assertIn("--bundles deb --config /io/extra.conf.json", cmd[-1])
                    (io / "bundle" / "deb").mkdir()
                return ""

            with mock.patch.object(release, "run", side_effect=fake_run) as ran, \
                    mock.patch.object(release, "ctr", return_value="docker"), mock.patch.object(A.subprocess, "run"):
                A.build_linux(Path(t), "desktop", ["deb"], None, work, config)
            self.assertIn("run", [c[0][0][1] for c in ran.call_args_list])

    def test_build_ships_both_folders(self):
        """--native-bin and --bench-kit together: one overlay with both, and BUILD-INFO names both."""
        seen = {}

        def fake_linux(repo, app, bundles, cache, work, extra):
            seen.update(extra["bundle"]["resources"])
            return work

        with tempfile.TemporaryDirectory() as t, mock.patch.object(A, "ROOT", Path(t)), \
                mock.patch.object(A, "check_tree", return_value="c" * 40), mock.patch.object(A, "check_conf_version"), \
                mock.patch.object(A, "tool", return_value="x"), mock.patch.object(A, "notices_gate"), \
                mock.patch.object(release, "run", return_value="v1"), mock.patch.object(release, "ctr", return_value="docker"), \
                mock.patch.object(A, "stage_native_bin", return_value={"p2pnode": "1"}), \
                mock.patch.object(A, "stage_bench_kit", return_value={"sha256sums": "2"}) as kit, \
                mock.patch.object(A, "build_linux", side_effect=fake_linux), mock.patch.object(A, "collect", return_value=[]), \
                mock.patch.object(A, "write_sbom", return_value="s"):
            A.cmd_build(self._build_args(platform="linux", native_bin="n", bench_kit="k"))
            info = json.loads(next(Path(t).rglob("BUILD-INFO-linux.json")).read_text())
        self.assertEqual(seen, {"bench-kit": "bench-kit"} | A.native_config("linux")["bundle"]["resources"])
        self.assertEqual((info["native_bin"], info["bench_kit"]), ({"p2pnode": "1"}, {"sha256sums": "2"}))
        self.assertIs(kit.call_args[0][3], True)  # a test build may ship a test kit
        with self.assertRaises(release.ReleaseError), mock.patch.object(A, "app_repo"), mock.patch.object(A, "check_tree"), \
                mock.patch.object(A, "check_conf_version"):
            A.cmd_build(self._build_args(app="ide", platform="linux", native_bin=None, bench_kit="k"))

    def test_ide_needs_repo(self):
        with self.assertRaises(release.ReleaseError):
            A.app_repo("ide", None)
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(release.ReleaseError):
                A.app_repo("ide", t)  # not a checkout
        self.assertEqual(A.app_repo("desktop", None), A.ROOT)

    def test_conf_version(self):
        with tempfile.TemporaryDirectory() as t:
            app = Path(t)
            (app / "src-tauri").mkdir()
            (app / "src-tauri" / "tauri.conf.json").write_text(json.dumps({"version": "0.1.0"}))
            A.check_conf_version(app, "v0.1.0")
            with self.assertRaises(release.ReleaseError):
                A.check_conf_version(app, "v0.2.0")

    def test_clean_tree_and_tag(self):
        with tempfile.TemporaryDirectory() as t:
            repo = Path(t)
            git = ["git", "-C", t, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            subprocess.run(git + ["init", "-q"], check=True)
            (repo / "f").write_text("1")
            subprocess.run(git + ["add", "f"], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "x"], check=True)
            with self.assertRaises(release.ReleaseError):
                A.check_tree(repo, "v0.1.0", False)  # no tag
            subprocess.run(git + ["tag", "v0.1.0"], check=True)
            self.assertEqual(len(A.check_tree(repo, "v0.1.0", False)), 40)
            (repo / "f").write_text("2")
            with self.assertRaises(release.ReleaseError):
                A.check_tree(repo, "v0.1.0", False)  # dirty

    def test_upload_is_draft_and_never_clobbers(self):
        calls = []
        with tempfile.TemporaryDirectory() as t:
            out = Path(t)
            (out / "SHA256SUMS").write_text("x")
            with mock.patch.object(A, "out_dir", return_value=out), mock.patch.object(A, "cmd_verify"), \
                    mock.patch.object(A, "tool", return_value="gh"), \
                    mock.patch.object(A.subprocess, "run", return_value=mock.Mock(returncode=1)), \
                    mock.patch.object(release, "run", side_effect=lambda c, **k: calls.append(c) or ""):
                A.cmd_upload(mock.Mock(app="ide", version="v0.1.0", public_key="k"))
        create, upload = calls
        self.assertIn("--draft", create)
        self.assertIn("--verify-tag", create)
        self.assertIn("Shatoshinakamoto/nexus-p2p-ide", create)
        self.assertNotIn("--clobber", upload)


if __name__ == "__main__":
    unittest.main(verbosity=2)
