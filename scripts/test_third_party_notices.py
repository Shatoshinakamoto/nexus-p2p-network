"""Tests for scripts/third_party_notices.py: npm packages, the crates of chosen programs, and Go modules.

Purpose: the notices file must list every third-party package that ships, and must treat the app's own `file:`
folders (stand-in packages such as the IDE's `app/stubs/jschardet`) as project code, without letting a lockfile path
point outside the app folder (CWE-22).
Run: python3 -m pytest -q scripts/test_third_party_notices.py
"""
import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import third_party_notices as tpn


def _app(tmp_path: Path, packages: dict) -> Path:
    """Writes a minimal app folder with this package-lock.json and an empty node_modules."""
    app = tmp_path / "app"
    (app / "node_modules").mkdir(parents=True)
    (app / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}), encoding="utf-8")
    return app


def test_local_stub_folder_is_project_code(tmp_path):
    app = _app(tmp_path, {
        "": {"name": "app"},
        "node_modules/left-pad": {"version": "1.3.0", "license": "MIT"},
        "node_modules/jschardet": {"resolved": "stubs/jschardet", "link": True},
        "stubs/jschardet": {"version": "0.0.0-stub", "license": "Apache-2.0"},
    })
    (app / "stubs" / "jschardet").mkdir(parents=True)
    names = [p["name"] for p in tpn.npm_packages(app)]
    assert names == ["left-pad"]


@pytest.mark.parametrize("key", ["../outside", "stubs/../../outside", "/abs/path"])
def test_paths_outside_the_app_still_fail(tmp_path, key):
    app = _app(tmp_path, {"": {}, key: {"version": "1.0.0", "license": "MIT"}})
    with pytest.raises(tpn.NoticeError):
        tpn.npm_packages(app)


def test_dev_only_packages_are_left_out(tmp_path):
    app = _app(tmp_path, {"": {}, "node_modules/vite": {"version": "8.0.0", "license": "MIT", "dev": True}})
    assert tpn.npm_packages(app) == []


def _workspace() -> dict:
    """`cargo metadata` of two programs: `one` uses `a`, `a` builds with `b`, `one` tests with `t`; `two` uses `c`."""
    own, foreign = ["one", "two"], ["a", "b", "c", "t"]
    deps = {"one": [("a", None), ("t", "dev")], "a": [("b", "build")], "two": [("c", None)]}
    return {
        "packages": [{"id": n, "name": n, "source": None} for n in own]
        + [{"id": n, "name": n, "source": "registry+https://github.com/rust-lang/crates.io-index"} for n in foreign],
        "resolve": {"nodes": [{"id": n, "deps": [{"pkg": d, "dep_kinds": [{"kind": k}]} for d, k in deps.get(n, [])]}
                              for n in own + foreign]},
    }


def test_only_the_crates_of_the_shipped_programs_count():
    assert tpn.crates_of(_workspace(), ("one",)) == {"one", "a", "b"}
    assert tpn.crates_of(_workspace(), ("one", "two")) == {"one", "a", "b", "two", "c"}


def test_an_unknown_program_fails():
    # A crate from the registry with the same name is not a program of the workspace.
    for name in ("three", "a"):
        with pytest.raises(tpn.NoticeError):
            tpn.crates_of(_workspace(), ("one", name))


@pytest.mark.skipif(not shutil.which("go"), reason="needs Go")
def test_go_programs_list_go_itself(tmp_path):
    (tmp_path / "go.mod").write_text("module example.invalid/x\n\ngo 1.21\n")
    (tmp_path / "main.go").write_text("package main\n\nfunc main() {}\n")
    found = tpn.go_packages(tmp_path, ".", "windows")
    assert [(p["eco"], p["name"], p["license"]) for p in found] == [("go", "Go standard library", "BSD-3-Clause")]
    text, refused = tpn.build_notices("x", found)
    assert not refused and "1 Go modules" in text
    with pytest.raises(tpn.NoticeError):
        tpn.go_packages(tmp_path, "./nothing", "linux")


def test_a_go_module_without_a_known_licence_is_refused(tmp_path):
    (tmp_path / "LICENSE").write_text("All rights reserved.")
    package = {"eco": "go", "name": "example.invalid/m", "version": "v1.0.0", "license": "", "dir": tmp_path, "source": "x"}
    assert tpn.build_notices("x", [package])[1]
