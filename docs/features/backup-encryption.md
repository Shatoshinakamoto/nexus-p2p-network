# Encrypted backups (`p2p-backupcrypt`)

Code: `P2P-AI-Gateways/Go/internal/backupcrypt/`, `P2P-AI-Gateways/Go/cmd/p2p-backupcrypt/`.
Works on the directory `scripts/backup.py backup` writes ([commands/backup.md](../commands/backup.md)).

## 1. Overview
Backups hold signing seeds, node identity keys and password hashes. `backup.py` writes them owner-only but
unencrypted. `p2p-backupcrypt seal` turns a backup directory into one AES-256-GCM file; `open` restores the
directory so `backup.py verify` / `restore` work as before. Opt-in: nothing changes unless you run it.

## 2. How it works
Format `P2PB1`: header (magic, key id, chunk size), then 1 MiB chunks, each `nonce(12, crypto/rand) | length |
ciphertext+tag`. The tar of the flat backup directory is the plaintext. AAD of every chunk = header + chunk
index + final flag.

## 3. How it is secure
| Control | Standard |
|---|---|
| AES-256-GCM, Go stdlib, random 96-bit nonce per chunk | NIST SP 800-38D, SC-13, SC-28, CP-9(8); CWE-327, CWE-329 |
| Header and chunk order authenticated; truncation, dropped/reordered/appended chunks fail | SI-7, CWE-345 |
| Wrong key and tampering give the same generic error; no partial output left | CWE-209 |
| Key from a 0600 file or `P2P_BACKUP_KEY_HEX`; never printed or logged; group/world-readable key file refused | IA-5, CWE-732, CWE-532 |
| Open extracts only flat regular files with allow-listed names into a NEW 0700 directory, with caps | CWE-22, CWE-59, CWE-400 |
Key rotation: the header names the key id (`-key-id`); keep old keys to open old files. Keys are not derived from
passwords. Post-quantum: AES-256 is considered adequate for long-term confidentiality; key storage is the risk.

## 4. How to use it
```bash
cd P2P-AI-Gateways/Go && go build -o p2p-backupcrypt ./cmd/p2p-backupcrypt
./p2p-backupcrypt genkey -out ~/.config/p2p-backup.key            # once; store a copy offline
python3 -I scripts/backup.py backup -p p2p-ai --out /srv/backups
./p2p-backupcrypt seal -in /srv/backups/p2p-ai-20261212T020000Z -out /srv/backups/p2p-ai-20261212T020000Z.p2pb \
    -key-file ~/.config/p2p-backup.key -key-id 2026-12
# keep only the .p2pb off the machine, then remove the plain directory securely
./p2p-backupcrypt open -in X.p2pb -out /tmp/restore/p2p-ai-20261212T020000Z -key-file ~/.config/p2p-backup.key
python3 -I scripts/backup.py restore -p p2p-ai --from /tmp/restore/p2p-ai-20261212T020000Z
```
The `open` target directory name must be the original `<project>-<time>` name for `backup.py`. Flags:
`seal` -in DIR -out FILE -key-file PATH -key-id ID; `open` -in FILE -out NEWDIR -key-file PATH;
`genkey` -out PATH. `-out` must not exist. Exit codes 0 / 1 failure / 2 usage.
Upgrade path: existing plain backups stay valid; seal them any time; `backup.py` itself is unchanged.

## 5. Dependencies
Go standard library only. No third-party modules, so no new CVE surface; Go toolchain 1.27.4+ per `go.mod`.

## 6. Limitations
Separate step (not inside `backup.py`); the plain directory exists until you delete it; the key file is as
sensitive as the backup. Lose the key and the backup is unrecoverable. Not FIPS-validated unless built with a
FIPS 140-3 Go module.

## 7. Troubleshooting
"cannot open (wrong key, damaged ...)": wrong key, corrupt file or not a P2PB1 file. "key file must not be
accessible by group or others": `chmod 600`. "cannot create output": the target already exists.

## 8. Test evidence
`go test ./internal/backupcrypt`; `python3 -I scripts/test_backup_runbook.py`; see the roadmap B page.
