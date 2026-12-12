# Runbook: back up, encrypt, restore, verify

Tested by `scripts/test_backup_runbook.py` (temp state dir, no Docker; NIST CP-4, CP-9, CP-10).

1. Stop the stack: `docker compose -p p2p-ai stop`.
2. Back up: `python3 -I scripts/backup.py backup -p p2p-ai --out DIR` ([commands/backup.md](../commands/backup.md)).
3. Verify: `python3 -I scripts/backup.py verify --from DIR/p2p-ai-<time>` (expect `PASS` per volume).
4. Encrypt (recommended): `p2p-backupcrypt seal ...` ([features/backup-encryption.md](../features/backup-encryption.md)); move only the `.p2pb`
   off the machine; delete the plain directory.
5. Restore drill (monthly, on a test project): `p2p-backupcrypt open` into `<project>-<time>`, `backup.py verify`,
   `backup.py restore -p p2p-ai-test --from ...`, start the stack, check `/healthz` and one API key.
6. Disaster restore: same as 5 with the real project and `--force` only after confirming the target is to be replaced.
7. Expected failures (must be refused): wrong key, edited `.p2pb`, group-readable key file, existing output dir.

Scripted check: `python3 -I scripts/test_backup_runbook.py` runs backup layout -> verify -> seal -> wrong-key and tamper
refusals -> open -> verify -> restore -> byte comparison. Docker volume steps are covered by `scripts/test_backup.py`
and the Docker Desktop restore test of 2026-11-08 (not repeated here).
