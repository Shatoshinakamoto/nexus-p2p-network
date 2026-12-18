#!/usr/bin/env python3
"""test_licence_mirror_sync_check.py -- regression test for the licence mirror sync-check.

Covers the open CI item (D31 / MASTER-TODO "CI sync-check diffs three licence mirrors"):
  - the real repo mirrors match the authoritative in-repo Go registry (and the
    nexus-engine JSON when present)
  - a corrupted mirror (wrong SPDX, missing flag, missing id) is detected and reported
  - a mirror with an extra unknown id is detected

Trust boundary: this test reads the real source files and runs the checker as a
subprocess on temp copies; it never mutates the working tree. (NIST SI-10 / CWE-20)

Run: python3 -I scripts/test_licence_mirror_sync_check.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CHECKER = REPO / "scripts" / "licence_mirror_sync_check.py"

# Minimal file set the checker reads.
MIRRORS = [
    "scripts/licence_mirror_sync_check.py",
    "P2P-AI-Gateways/Go/internal/licence/licence.go",
    "P2P-AI-Desktop/app/src/licence.ts",
    "P2P-AI-Web/TypeScript/src/lib/licence.ts",
    "P2P-AI-Clients/Go/cmd/p2pai/main.go",
    "P2P-AI-Clients/Go/cmd/p2pai/project_licence.go",
    "P2P-AI-Desktop/app/src/licenceDetect.ts",
    "P2P-AI-Web/TypeScript/src/lib/licence-detect.ts",
]


def run_checker(root: Path, extra_args: list[str] | None = None) -> subprocess.CompletedProcess:
    cmd = [sys.executable, "-I", str(root / "scripts/licence_mirror_sync_check.py"), "--json"]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(cmd, capture_output=True, text=True, cwd=str(root))


def make_copy(td: Path) -> Path:
    for rel in MIRRORS:
        src = REPO / rel
        dst = td / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return td


def assert_true(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def test_real_repo_passes() -> None:
    r = run_checker(REPO)
    assert_true(r.returncode == 0, f"expected rc=0 got {r.returncode}\n{r.stdout}\n{r.stderr}")
    report = json.loads(r.stdout)
    assert_true(report["ok"] is True, f"expected ok:true got {report}")
    assert_true(report["authoritative_ids"] == 26, f"expected 26 ids got {report['authoritative_ids']}")
    labels = {m["label"] for m in report["mirrors"]}
    assert_true(labels == {"desktop-ts", "web-ts", "cli-go"}, f"unexpected mirrors {labels}")
    for m in report["mirrors"]:
        assert_true(m["ids"] == 26, f"mirror {m['label']} has {m['ids']} ids")


def test_corrupted_spdx_detected() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = make_copy(Path(td))
        p = root / "P2P-AI-Desktop/app/src/licence.ts"
        t = p.read_text(encoding="utf-8")
        # SECURITY: a wrong SPDX is a drift finding -- must not pass silently.
        t = t.replace('id: "cc0-1.0", spdx: "CC0-1.0"', 'id: "cc0-1.0", spdx: "CC0-2.0"', 1)
        p.write_text(t, encoding="utf-8")
        r = run_checker(root)
        assert_true(r.returncode == 1, f"corrupted spdx should fail, got rc={r.returncode}")
        report = json.loads(r.stdout)
        assert_true(report["ok"] is False, "ok should be false")
        assert_true(any("cc0-1.0" in f and "spdx mismatch" in f for f in report["findings"]),
                    f"expected cc0 spdx mismatch finding, got {report['findings']}")


def test_missing_flag_detected() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = make_copy(Path(td))
        p = root / "P2P-AI-Web/TypeScript/src/lib/licence.ts"
        t = p.read_text(encoding="utf-8")
        t = t.replace('id: "mit", spdx: "MIT", flags: ["permissive", "commercial-allowed", "attribution"]',
                      'id: "mit", spdx: "MIT", flags: ["permissive", "commercial-allowed"]', 1)
        p.write_text(t, encoding="utf-8")
        r = run_checker(root)
        assert_true(r.returncode == 1, f"missing flag should fail, got rc={r.returncode}")
        report = json.loads(r.stdout)
        assert_true(any("mit" in f and "flags mismatch" in f for f in report["findings"]),
                    f"expected mit flags mismatch, got {report['findings']}")


def test_missing_id_detected() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = make_copy(Path(td))
        p = root / "P2P-AI-Clients/Go/cmd/p2pai/main.go"
        t = p.read_text(encoding="utf-8")
        # Remove the lgpl-3.0 entry line from the CLI mirror.
        assert_true('"lgpl-3.0": ' in t, "fixture assumption: lgpl-3.0 present")
        # drop the line containing the lgpl-3.0 entry
        lines = t.splitlines(keepends=True)
        new_lines = [ln for ln in lines if not ln.lstrip().startswith('"lgpl-3.0":')]
        assert_true(len(new_lines) == len(lines) - 1, "expected to remove exactly one line")
        p.write_text("".join(new_lines), encoding="utf-8")
        r = run_checker(root)
        assert_true(r.returncode == 1, f"missing id should fail, got rc={r.returncode}")
        report = json.loads(r.stdout)
        assert_true(any("missing id 'lgpl-3.0'" in f and "cli-go" in f for f in report["findings"]),
                    f"expected missing lgpl-3.0 finding, got {report['findings']}")


def test_extra_id_detected() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = make_copy(Path(td))
        p = root / "P2P-AI-Desktop/app/src/licence.ts"
        t = p.read_text(encoding="utf-8")
        # Inject a fake extra entry.
        marker = '  { id: "unknown"'
        assert_true(marker in t, "fixture assumption: unknown entry present")
        t = t.replace(marker,
                      '  { id: "fake-extra", spdx: "LicenseRef-Fake", flags: ["permissive"], plain: "fake." },\n' + marker,
                      1)
        p.write_text(t, encoding="utf-8")
        r = run_checker(root)
        assert_true(r.returncode == 1, f"extra id should fail, got rc={r.returncode}")
        report = json.loads(r.stdout)
        assert_true(any("extra id 'fake-extra'" in f for f in report["findings"]),
                    f"expected extra id finding, got {report['findings']}")


def test_fingerprint_drift_detected() -> None:
    """LIC-8: a changed licence-text phrase in one surface is reported (same LICENSE, same answer everywhere)."""
    with tempfile.TemporaryDirectory() as td:
        root = make_copy(Path(td))
        p = root / "P2P-AI-Web/TypeScript/src/lib/licence-detect.ts"
        t = p.read_text(encoding="utf-8")
        needle = '"permission is hereby granted, free of charge"'
        assert_true(needle in t, "fixture assumption: MIT phrase present")
        p.write_text(t.replace(needle, '"permission is hereby granted"', 1), encoding="utf-8")
        r = run_checker(root)
        assert_true(r.returncode == 1, f"fingerprint drift should fail, got rc={r.returncode}")
        report = json.loads(r.stdout)
        assert_true(any("web-ts: fingerprint mit differs" in f for f in report["findings"]),
                    f"expected fingerprint finding, got {report['findings']}")


def main() -> int:
    tests = [
        test_fingerprint_drift_detected,
        test_real_repo_passes,
        test_corrupted_spdx_detected,
        test_missing_flag_detected,
        test_missing_id_detected,
        test_extra_id_detected,
    ]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"OK  {t.__name__}")
        except Exception as e:
            failed += 1
            print(f"FAIL {t.__name__}: {e}")
    if failed:
        print(f"{failed}/{len(tests)} FAILED")
        return 1
    print(f"{len(tests)}/{len(tests)} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
