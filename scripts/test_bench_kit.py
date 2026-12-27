#!/usr/bin/env python3
"""Tests for scripts/bench_kit.py and release_app.py's --bench-kit staging (plan rows NBS-40, NBS-42).

Run: python3 -I scripts/test_bench_kit.py  (a few seconds; no compiler, no network, no nexus-engine)
What is real: the kit folder, its list of digests, all checks and the copy into the installer's folder. Stand-ins: the
programs are small Python scripts, and the build commands are only written down. A kit with the real programs is built by
scripts/real/nbs_bench_kit_e2e.sh.
Security focus: an installer ships exactly the listed files, unchanged and with names that a kit may have (NIST SI-7,
CWE-22, CWE-59); a pack must be the one its folder says (CWE-345); a download needs its pinned digest (CWE-494); no program
names a folder of the computer that built it (CWE-200); a test kit never gets into a release.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_kit as K
import release_app as A

# The stand-in for `nexus-bench pack verify DIR`: the pack says itself what it is; "bad" makes it fail.
FAKE_BENCH = '''import json, sys
p = json.load(open(sys.argv[3] + "/pack.json"))
sys.exit("signature") if p == "bad" else print(json.dumps(p))
'''


def pack(root: Path, suite: str, content: object = None) -> Path:
    """A pack folder that the stand-in accepts, or with other `content`."""
    folder = root / suite
    folder.mkdir(parents=True)
    good = {"benchmark": suite, "items_checked": True, "items": {"count": 7}}
    (folder / "pack.json").write_text(json.dumps(good if content is None else content))
    (folder / "items.jsonl").write_text("{}\n")
    return folder


def relist(kit: Path) -> None:
    """Writes SHA256SUMS anew for whatever is in the folder, like somebody who changes a kit on purpose."""
    names = sorted(p.relative_to(kit).as_posix() for p in kit.rglob("*") if p.is_file() and p.name != K.SUMS)
    (kit / K.SUMS).write_text("".join(f"{hashlib.sha256((kit / n).read_bytes()).hexdigest()}  {n}\n" for n in names))


def make(kit: Path, target_os: str = "linux", test_build: bool = False) -> Path:
    """A small kit with every file that is needed."""
    names = [f"bin/{K.exe(p, target_os)}" for p in K.PROGRAMS] + [f"adapters/{a}" for a in (*K.ADAPTERS, K.RUNNER)]
    names += ["licences/THIRD-PARTY-NOTICES.txt"] + (["python/python.exe"] if target_os == "windows" else [])
    for name in names:
        (kit / name).parent.mkdir(parents=True, exist_ok=True)
        (kit / name).write_text(name)
    for program in (kit / "bin").iterdir():
        program.chmod(0o755)
    pack(kit / "packs", "gsm8k")
    (kit / K.KIT).write_text(json.dumps({"format": K.FORMAT, "os": target_os, "questions": {"gsm8k": 7}, "test_build": test_build}))
    relist(kit)
    return kit


class Case(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name).resolve()


class Verify(Case):
    def test_good_kits(self):
        for target_os in K.OSES:
            self.assertEqual(K.verify(make(self.dir / target_os, target_os), target_os)["questions"], {"gsm8k": 7})

    def test_refusals(self):
        def edit(kit: Path, name: str, change) -> None:
            (kit / name).write_text(change((kit / name).read_text()))

        def line(kit: Path, name: str) -> None:
            edit(kit, K.SUMS, lambda s: s + f"{'0' * 64}  {name}\n")

        def meta(kit: Path, **change: object) -> None:
            edit(kit, K.KIT, lambda s: json.dumps(json.loads(s) | change))
            relist(kit)

        def link(kit: Path) -> None:
            (kit / "bin" / "nexus-bench").unlink()
            (kit / "bin" / "nexus-bench").symlink_to("/bin/true")

        def without(kit: Path, name: str) -> None:
            (kit / name).unlink()
            relist(kit)

        def with_file(kit: Path, name: str) -> None:
            (kit / name).parent.mkdir(parents=True, exist_ok=True)
            (kit / name).write_text("x")
            relist(kit)

        cases = {
            "changed program": lambda k: edit(k, "bin/nexus-runtime", lambda s: s + "!"),
            "file that is not listed": lambda k: (k / "adapters" / "extra.py").write_text("x"),
            "folder of links": lambda k: (k / "more").symlink_to("/etc"),
            "link instead of a program": link,
            "listed file is missing": lambda k: (k / "packs/gsm8k/items.jsonl").unlink(),
            "name with ..": lambda k: line(k, "../evil"),
            "absolute name": lambda k: line(k, "/etc/passwd"),
            "same name twice": lambda k: line(k, "bin/p2pbench"),
            "no list": lambda k: (k / K.SUMS).unlink(),
            "empty list": lambda k: edit(k, K.SUMS, lambda s: ""),
            # A new list doesn't help: the names themselves are fixed.
            "another program, listed": lambda k: with_file(k, "bin/helper"),
            "hidden file, listed": lambda k: with_file(k, "adapters/.pth"),
            "sealed answers, listed": lambda k: with_file(k, "packs/gsm8k/sealed.jsonl"),
            "file at the top, listed": lambda k: with_file(k, "setup.sh"),
            "no runner, listed": lambda k: without(k, f"adapters/{K.RUNNER}"),
            "no licences, listed": lambda k: without(k, "licences/THIRD-PARTY-NOTICES.txt"),
            "half a pack, listed": lambda k: without(k, "packs/gsm8k/pack.json"),
            "another format": lambda k: meta(k, format="p2p-bench-kit-v2"),
            "another system": lambda k: meta(k, os="windows"),
            "suites that are not there": lambda k: meta(k, questions={"gsm8k": 7, "bbh": 1}),
        }
        for i, (name, change) in enumerate(cases.items()):
            kit = make(self.dir / str(i))
            change(kit)
            with self.subTest(name), self.assertRaises(K.KitError):
                K.verify(kit, "linux")
        with self.assertRaises(K.KitError):
            K.verify(make(self.dir / "w", "linux"), "windows")
        with self.assertRaises(K.KitError):
            K.verify(self.dir / "nothing", "linux")

    def test_the_app_has_the_same_rules(self):
        app = (K.ROOT / "P2P-AI-Desktop" / "core" / "src" / "bench_kit.rs").read_text(encoding="utf-8")
        for text in (K.NAME.pattern, K.FORMAT, K.KIT, K.SUMS, *(f"adapters/{a}" for a in (*K.ADAPTERS, K.RUNNER))):
            self.assertIn(f'"{text}"', app)

    def test_command_line(self):
        kit = make(self.dir / "kit", "windows")
        with mock.patch("sys.stdout", new=io.StringIO()) as out, mock.patch("sys.stderr", new=io.StringIO()) as err:
            self.assertEqual(K.main(["verify", "--dir", str(kit), "--os", "windows"]), 0)
            self.assertEqual(K.main(["verify", "--dir", str(kit), "--os", "linux"]), 1)
        self.assertIn("gsm8k (7)", out.getvalue())
        self.assertIn("error:", err.getvalue())


class Parts(Case):
    def setUp(self):
        super().setUp()
        self.bench = self.dir / "nexus-bench"
        self.bench.write_text(FAKE_BENCH)
        # The stand-in is a Python file, so it is started through this Python. That needs no shebang or execute bit and
        # works on Windows too. Every other command runs as given.
        run = subprocess.run

        def through_python(cmd, **kw):
            return run([sys.executable, "-I", *cmd] if cmd[0] == str(self.bench) else cmd, **kw)

        patch = mock.patch.object(K.subprocess, "run", through_python)
        patch.start()
        self.addCleanup(patch.stop)

    def test_packs_are_checked_and_copied(self):
        for suite in ("gsm8k", "bbh"):
            pack(self.dir / "in", suite)
        self.assertEqual(K.add_packs(self.bench, self.dir / "in", self.dir / "out"), {"bbh": 7, "gsm8k": 7})
        self.assertEqual(sorted(p.name for p in (self.dir / "out" / "bbh").iterdir()), ["items.jsonl", "pack.json"])

    def test_bad_packs(self):
        bad = {
            "refused by nexus-bench": ("gsm8k", "bad"),
            "a pack in the wrong folder": ("gsm8k", {"benchmark": "bbh", "items_checked": True, "items": {"count": 7}}),
            "no questions": ("gsm8k", {"benchmark": "gsm8k", "items_checked": False, "items": {"count": 7}}),
            "an unknown suite": ("my-suite", None),
        }
        for i, (name, (suite, content)) in enumerate(bad.items()):
            pack(self.dir / str(i), suite, content)
            with self.subTest(name), self.assertRaises(K.KitError):
                K.add_packs(self.bench, self.dir / str(i), self.dir / f"out{i}")
        # Answers that must stay secret lie beside the questions of some packs.
        (pack(self.dir / "sealed", "gsm8k") / "sealed.jsonl").write_text("{}")
        (self.dir / "empty").mkdir()
        for name in ("sealed", "empty"):
            with self.subTest(name), self.assertRaises(K.KitError):
                K.add_packs(self.bench, self.dir / name, self.dir / f"out-{name}")

    def test_making_packs(self):
        engine, calls = self.dir / "engine", []
        (engine / "target" / "debug").mkdir(parents=True)
        self.bench.rename(engine / "target" / "debug" / K.exe("nexus-bench", K.host_os()))
        with mock.patch.object(K.native_bin, "run", lambda cmd, cwd, env: calls.append(cmd)):
            K.make_packs(engine, self.dir / "packs", self.dir / "keys", ["ifeval"])
        self.assertEqual([c[4:6] if "-I" in c else c[1:3] for c in calls], [["fetch", "ifeval"], ["items", "ifeval"], ["pack", "build"]])
        self.assertIn(str(self.dir / "packs" / "ifeval"), calls[2])


class Python(Case):
    def zip_file(self, *names: str) -> Path:
        path = self.dir / "python.zip"
        with zipfile.ZipFile(path, "w") as z:
            for name in names:
                z.writestr(name, name)
        return path

    def pins(self, digest: str):
        """The list of pinned programs with this digest for Python."""
        path = self.dir / "manifest.json"
        entry = {"name": "python", "version": "9.9", "url": "https://example.invalid/p.zip", "sha256": digest}
        path.write_text(json.dumps({"packs": [entry | {"os": "linux", "sha256": ""}, entry | {"os": "windows"}]}))
        return mock.patch.object(K, "PINS", path)

    def test_only_the_pinned_file(self):
        path = self.zip_file("python.exe", "python315._pth", "LICENSE.txt")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.pins("0" * 64), self.assertRaises(K.KitError):
            K.add_python(path, self.dir / "a")
        self.assertFalse((self.dir / "a").exists())
        with self.pins(digest):
            self.assertEqual(K.add_python(path, self.dir / "b"), "9.9")
        self.assertEqual((self.dir / "b" / "python.exe").read_text(), "python.exe")

    def test_names_that_leave_the_folder(self):
        for name in ("../evil.exe", "sub/evil.exe", "/evil.exe", ".hidden"):
            path = self.zip_file(name)
            with self.subTest(name), self.pins(hashlib.sha256(path.read_bytes()).hexdigest()), self.assertRaises(K.KitError):
                K.add_python(path, Path(tempfile.mkdtemp(dir=self.dir)) / "python")

    def test_the_real_pin(self):
        pins = json.loads(K.PINS.read_text(encoding="utf-8"))["packs"]
        pin = next(p for p in pins if p["name"] == "python" and p["os"] == "windows")
        self.assertRegex(pin["url"], r"^https://www\.python\.org/ftp/python/")
        self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$")


class BuildPaths(Case):
    def test_flags(self):
        with mock.patch.dict(os.environ, {"RUSTFLAGS": "-C target-cpu=native", "CARGO_HOME": "/opt/c"}):
            env = K.engine_env(Path("/home/a b/nexus-engine"))
        flags = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
        self.assertIn(f"--remap-path-prefix={Path('/home/a b/nexus-database')}=nexus-database", flags)
        self.assertEqual(flags[-1], f"--remap-path-prefix={Path('/opt/c')}=cargo")
        self.assertTrue(all(f.startswith("--remap-path-prefix=") for f in flags))
        self.assertEqual(env["CARGO_TARGET_DIR"], str(Path("/home/a b/nexus-engine/target")))

    def test_a_program_with_the_home_folder_is_refused(self):
        program, home = self.dir / "p", self.dir / "someone"
        with mock.patch.object(K.Path, "home", return_value=home):
            for text in (f"at {home}{os.sep}src{os.sep}x.rs", home.as_posix() + "/x", json.dumps(str(home) + os.sep)):
                program.write_bytes(b"\x7fELF\x00" + text.encode() + b"\x00")
                with self.subTest(text), self.assertRaises(K.KitError):
                    K.refuse_home_path(program)
            program.write_bytes(b"/root/ is a folder to stay out of; nexus-engine/src/x.rs")
            K.refuse_home_path(program)
        with mock.patch.object(K.Path, "home", return_value=Path("/root")):
            K.refuse_home_path(program)


class Release(Case):
    def test_config_adds_one_folder(self):
        self.assertEqual(A.kit_config(), {"bundle": {"resources": {"bench-kit": "bench-kit"}}})

    def test_stage_verifies_then_copies(self):
        kit, dest = make(self.dir / "kit"), self.dir / "stage"
        dest.mkdir()
        (dest / "stale").write_text("from an earlier build")
        info = A.stage_bench_kit(kit, "linux", dest, test=False)
        self.assertEqual(info["sha256sums"], hashlib.sha256((kit / K.SUMS).read_bytes()).hexdigest())
        self.assertFalse((dest / "stale").exists())
        K.verify(dest, "linux")
        if os.name != "nt":
            self.assertTrue((dest / "bin" / "p2pbench").stat().st_mode & stat.S_IXUSR)

    def test_changed_and_test_kits_do_not_ship(self):
        changed = make(self.dir / "changed")
        (changed / "bin" / "p2pbench").write_text("other")
        test = make(self.dir / "test", test_build=True)
        for kit, allowed in ((changed, True), (test, False), (self.dir / "nothing", True)):
            with self.subTest(kit.name), self.assertRaises(A.ReleaseError):
                A.stage_bench_kit(kit, "linux", self.dir / "stage", test=allowed)
            self.assertFalse((self.dir / "stage").exists())
        self.assertTrue(A.stage_bench_kit(test, "linux", self.dir / "stage", test=True)["test_build"])


if __name__ == "__main__":
    unittest.main()
