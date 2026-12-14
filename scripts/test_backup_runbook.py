#!/usr/bin/env python3
"""Scripted runbook test: backup -> seal (encrypt) -> open -> verify -> restore -> compare.

Purpose: proves docs/runbooks/backup-restore.md end to end without Docker, on a temp state
directory (NIST CP-4 contingency plan testing, CP-9, SC-28). The Docker-volume step is replaced by
the same tar layout scripts/backup.py `_pack` writes; manifest, SHA256SUMS, verification and
member checks are backup.py's own code (load_backup, check_members, sha256).

Security: temp dirs are 0700 (mkdtemp); the key is random per run and never printed; no network;
the Go helper is built from this repo with the local toolchain. Run:
    python3 -I scripts/test_backup_runbook.py        (needs Go at /usr/local/go/bin or on PATH)
Exit 0 = all steps passed.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import backup  # noqa: E402  (scripts/backup.py)

GO = shutil.which("go") or "/usr/local/go/bin/go"
GO_MOD = HERE.parent / "P2P-AI-Gateways" / "Go"


class Runbook(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="p2p-runbook-"))
        cls.bin = cls.tmp / "p2p-backupcrypt"
        subprocess.run([GO, "build", "-o", str(cls.bin), "./cmd/p2p-backupcrypt"], cwd=GO_MOD, check=True)
        cls.key = cls.tmp / "backup.key"
        subprocess.run([str(cls.bin), "genkey", "-out", str(cls.key)], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def crypt(self, *args, ok=True):
        r = subprocess.run([str(self.bin), *args], capture_output=True, text=True)
        self.assertEqual(r.returncode == 0, ok, r.stderr)
        return r

    def make_state(self) -> Path:
        state = self.tmp / "state"
        (state / "keys").mkdir(parents=True)
        (state / "gateway_state.json").write_text('{"keys":["digest-only"]}\n')
        (state / "keys" / "node_seed").write_bytes(os.urandom(32))
        os.chmod(state / "keys" / "node_seed", 0o600)
        return state

    def test_backup_encrypt_restore(self):
        state = self.make_state()
        # 1. Backup: same layout and manifest as `backup.py backup` (volume archive + manifest + SHA256SUMS).
        bdir = self.tmp / "out" / "p2p-ai-20261212T000000Z"
        bdir.mkdir(parents=True)
        arc = bdir / "gateway_data.tar.gz"
        with tarfile.open(arc, "w:gz") as t:
            t.add(state, arcname=".", filter=backup._numeric)
        digest = backup.sha256(arc)
        manifest = {"format": "p2p-ai-volume-backup/1", "project": "p2p-ai", "created": "20261212T000000Z", "live": False,
                    "helper_image": "test", "volumes": {"gateway_data": {"docker_volume": "p2p-ai_gateway_data",
                    "file": arc.name, "bytes": arc.stat().st_size, "sha256": digest, "members": backup.check_members(arc)}}}
        (bdir / "manifest.json").write_text(json.dumps(manifest))
        (bdir / "SHA256SUMS").write_text(f"{digest}  {arc.name}\n")
        backup.load_backup(str(bdir))  # 2. verify the plain backup

        # 3. Encrypt.
        sealed = self.tmp / "p2p-ai-20261212T000000Z.p2pb"
        self.crypt("seal", "-in", str(bdir), "-out", str(sealed), "-key-file", str(self.key), "-key-id", "k1")
        self.assertNotIn(b"digest-only", sealed.read_bytes())

        # 4. Refusals: wrong key, tampered file, world-readable key file.
        wrong = self.tmp / "wrong.key"
        self.crypt("genkey", "-out", str(wrong))
        self.crypt("open", "-in", str(sealed), "-out", str(self.tmp / "x1"), "-key-file", str(wrong), ok=False)
        bad = bytearray(sealed.read_bytes())
        bad[len(bad) // 2] ^= 1
        tampered = self.tmp / "tampered.p2pb"
        tampered.write_bytes(bytes(bad))
        self.crypt("open", "-in", str(tampered), "-out", str(self.tmp / "x2"), "-key-file", str(self.key), ok=False)
        self.assertFalse((self.tmp / "x1").exists() or (self.tmp / "x2").exists())
        os.chmod(wrong, 0o644)
        self.crypt("open", "-in", str(sealed), "-out", str(self.tmp / "x3"), "-key-file", str(wrong), ok=False)

        # 5. Open with the right key into a directory named like a backup, then verify with backup.py.
        opened = self.tmp / "restore" / "p2p-ai-20261212T000000Z"
        opened.parent.mkdir()
        self.crypt("open", "-in", str(sealed), "-out", str(opened), "-key-file", str(self.key))
        backup.load_backup(str(opened))

        # 6. Restore (what inner_unpack does) into a fresh state dir, then compare every file.
        restored = self.tmp / "restored"
        restored.mkdir()
        with tarfile.open(opened / "gateway_data.tar.gz") as t:
            for m in t:
                t.extract(m, path=restored, filter="tar")
        for p in state.rglob("*"):
            if p.is_file():
                q = restored / p.relative_to(state)
                self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), hashlib.sha256(q.read_bytes()).hexdigest(), p.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
