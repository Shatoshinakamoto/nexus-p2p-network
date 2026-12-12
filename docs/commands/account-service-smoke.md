# `scripts/account_service_smoke.py`: smoke test of the account service

Purpose: builds `cmd/p2p-accounts` and starts it on loopback, then walks the whole sign-in path a desktop app uses:
the sign-in page, the CSRF form, the PKCE code, the token exchange, the account API, a gateway token, refresh rotation
and replay, the file modes, the audit log, a restart, and disable. Since 2026-12-12 it also starts the service a third
time with email verification on (`ACCOUNTS_MAIL_DIR` in the temporary folder) and checks the start-up refusal without a
transport, the mail folder and file modes, the mailed link (GET changes nothing, foreign Origin refused, POST confirms
once) and that the audit log never holds the link token. Development check only; it is not shipped.

```sh
python3 scripts/account_service_smoke.py
```

* **Flags:** none.
* **Privileges:** a normal user. It writes only to a temporary folder, which it deletes at the end.
* **Needs:** a Go toolchain (Go 1.27.4 recommended) and Python 3.10+. The independent Ed25519 signature check needs
  the Python package `cryptography`; without it that one check is skipped with a note.
* **Environment read:** `PATH` only. The service gets a fixed, minimal environment.
* **Output:** one `PASS`/`FAIL` line per check, then `<n> failed`.
* **Exit code:** the number of failed checks (0 = all passed).
* **Security:** the service runs with `ACCOUNTS_ALLOW_INSECURE_HTTP=on` on `127.0.0.1` (**INSECURE — DEV ONLY**). The
  admin key is random for each run, sits in a 0600 file, and is never printed or passed as an argument.

Record a run with the shared recorder:

```sh
python3 scripts/history_test.py run --area accounts --kind e2e --machine cloud -- python3 scripts/account_service_smoke.py
```
