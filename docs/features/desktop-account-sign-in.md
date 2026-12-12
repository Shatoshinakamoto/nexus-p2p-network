# Desktop app: sign in with a P2P-AI account (ADR-030 phase A3, desktop)

Status: built 2026-11-23 on branch `claude/project-thread-2jylpu`. Design: [universal-accounts-design.md](universal-accounts-design.md).
Related: the home is [account-service.md](account-service.md); the gateway side is
[gateway-universal-accounts.md](gateway-universal-accounts.md); the website does the same in
[web-account-sign-in.md](web-account-sign-in.md); the app as a whole is [desktop-app.md](desktop-app.md).

## 1. Overview
The desktop app has an **Account** page (sidebar, bottom group, every role). There the person signs in with their
P2P-AI account at their account service (the "home", `cmd/p2p-accounts`) in their own browser, then:

- sees the account (name, e-mail, id, two-step sign-in, passkeys);
- picks their own password when the operator gave them a one-time password, or changes it later;
- sees **where the account is signed in** (desktop app, IDE, TandemForge, command line) and can **End** any of those
  sessions, for example a lost laptop's;
- on a computer that runs a gateway (roles Both and Gateway), presses **Use for my gateway** to fill Setup's
  "Account sign-in (universal P2P-AI accounts)" option (`--accounts-homes`) with this account service, and
  **Check my gateway** to see that the running gateway accepts the account's token;
- signs out, which also ends the session at the account service.

The sign-in is kept across restarts in the operating system's keychain.

## 2. How it works
```mermaid
sequenceDiagram
  participant V as Account page (webview)
  participant R as Rust (account_cmds + core account)
  participant B as System browser
  participant H as Account service (home)
  participant G as This computer's gateway
  V->>R: account_begin(home)
  R->>R: bind 127.0.0.1:<random>, state + PKCE verifier (CSPRNG)
  R->>B: open home/authorize?client_id=p2p-desktop&redirect_uri=http://127.0.0.1:<port>/callback&...
  V->>R: account_wait (up to 5 min, Cancel possible)
  B->>H: sign-in page (password, TOTP or passkey)
  H-->>B: 302 to http://127.0.0.1:<port>/callback?code&state
  B->>R: GET /callback (state checked, one answer, listener closes)
  R->>H: POST /token (code, verifier, resource=home)
  R->>R: refresh token -> OS keychain
  V->>R: account_status / sessions / change password / end session
  R->>H: POST /token (refresh, rotated, stored first) then /v1/me, /v1/me/sessions, ...
  V->>R: account_check_gateway(dir)
  R->>H: POST /token (resource = P2P_GATEWAY_ID, scope chat)
  R->>G: GET /v1/models over TLS to the stack's own CA
```

| Part | File | Role |
|---|---|---|
| Core | `P2P-AI-Desktop/core/src/account.rs` | Home URL allow-list, PKCE, loopback listener, token exchange and refresh, profile, sessions, password, sign-out, `--accounts-homes` value, gateway check |
| Shared client | `P2P-AI-Desktop/core/src/admin.rs` (`stack_client`, `read_env`) | TLS to the stack's own CA for the gateway check |
| Shell | `P2P-AI-Desktop/app/src-tauri/src/account_cmds.rs` | OS keychain store, one lock around the sign-in, ten commands, system browser |
| View | `P2P-AI-Desktop/app/src/pages/Account.tsx`, `ipc.ts`, `view.ts` | The page |

Commands: `account_status`, `account_begin`, `account_wait`, `account_cancel`, `account_sign_out`,
`account_sessions`, `account_end_session`, `account_change_password`, `account_gateway_value`, `account_check_gateway`.
None returns a token.

Keychain entry: service `p2p-ai-desktop.account`, account `signed-in`. The value is JSON with the home URL, the
refresh token and the account id.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Code interception by another local program | PKCE S256, 256-bit verifier from the OS CSPRNG | RFC 7636, RFC 8252 8.1, CWE-330 |
| A forged or stray callback (login CSRF) | 256-bit state compared in constant time; only `GET /callback` with that state is accepted; anything else gets 404 and the wait continues | RFC 6749 10.12, CWE-352, CWE-208 |
| Listener abuse | 127.0.0.1 only, random port, loopback peers only, one connection at a time, 5 s read timeout, 8 KiB cap, closes after the answer or 5 minutes or Cancel | RFC 8252 7.3, CWE-400 |
| The callback page | Fixed text; `Content-Security-Policy: default-src 'none'`, `no-store`, `nosniff`, no framing | CWE-79, CWE-1021, CWE-524 |
| Spoofed home or downgrade | Home URL allow-list: `https://` with the Mozilla roots (webpki-roots), TLS 1.2+; `http://` only on 127.0.0.1 / [::1] with a port (**INSECURE — DEV ONLY**); no redirects, no proxy, 15 s, 64 KiB | NIST SC-8, CWE-295, CWE-319, CWE-601, CWE-918 |
| Stolen refresh token | OS keychain only (Credential Manager, Keychain, Secret Service); never in app files, environment, logs, errors or the webview | CWE-522, CWE-532, NIST IA-5 |
| Rotation race ends the session | One lock around the sign-in; the rotated token is stored before the new access token is used | CWE-362 |
| A session ended elsewhere stays usable | A refused refresh forgets the sign-in here and in the keychain; 429 is "busy", not signed out | CWE-613 |
| Wrong profile | `/v1/me` must return the signed-in account id | CWE-345 |
| Command injection through the browser start | Fixed program, URL as one argument (`rundll32 url.dll,FileProtocolHandler` on Windows, `open`, `xdg-open`), no shell; the URL is built in Rust from the checked home | CWE-78, CWE-88 |
| Path injection in End session | Session id allow-listed (letters, digits, `_`, `-`, at most 80) | CWE-20, CWE-22 |
| Account token sent to the wrong gateway | The check sends it only to this setup's gateway on 127.0.0.1, over TLS to `tls/ca/ca.pem`; the audience is the setup's own `P2P_GATEWAY_ID`; the shared `volunteer-gw` id is refused | NIST SC-8, CWE-295, RFC 8707 |
| Hostile names from the home | Rendered as React text; the UI smoke test uses a name with markup | CWE-79 |
| Passwords in memory | Sent only to the home over TLS; the page clears its fields after each try; Rust drops them after the request | CWE-316 |

## 4. How to use it
1. Open **Account** in the sidebar (bottom group).
2. Type your account service's address (it is filled in when this setup already names one in
   `P2P_ACCOUNTS_HOMES`) and press **Sign in**. Your browser opens the account service's sign-in page; sign in there.
   If no browser opens, open the address the page shows. The page waits up to 5 minutes; **Cancel** stops it.
3. If the operator gave you a one-time password, pick your own under **Pick your own password**.
4. **Where you are signed in** → **Show** lists your sessions; **End** signs that device out.
5. On a gateway computer: **Use for my gateway** fills Setup's account option. Give the gateway its own id in Setup (not
   `volunteer-gw`), run **Set up** and **Start**, then press **Check my gateway**.
6. **Sign out** ends this app's session at the account service and removes it from the keychain.

Linux needs a Secret Service (GNOME Keyring or KWallet) running; without one the page says the keychain could not be used.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| keyring (Rust, shell) | 4.2.0 | OS keychain; the same crate and version as the IDE | OSV.dev 2026-11-23, all 512 locked crates of the shell: no vulnerability; adds three informational "unmaintained" notices (RUSTSEC-2026-0370 zvariant, -0371 zbus_names, -0372 zvariant_derive, via zbus 5.19.0 on Linux), accepted as in the IDE ([run](../../HistoryTest/runs/2026-11-23_031200Z_desktop_32f7a22/RUN.md)) |
| getrandom (Rust, core) | 0.2.17 | OS CSPRNG for the state and verifier | already in the lock through ring; no new crate |
| ureq, sha2, base64, serde | as locked | HTTPS client, S256, encoding | unchanged |

## 6. Limitations and known risks
- One account per OS user in this app. A second sign-in replaces the first and ends its session.
- The home and the gateway check use no proxy. A home that is reachable only through a proxy cannot be used yet.
- The gateway check needs this setup's stack running and `tls/ca/ca.pem`. It reads `GET /v1/models` only.
- Passkeys and the authenticator are set up on the account service's own pages, not in this app.
- Linux: the Secret Service crates (`zvariant`, `zbus_names`, `zvariant_derive`) are marked unmaintained upstream because they moved into zbus 6. keyring's store still uses zbus 5. Watch for a keyring release on zbus 6.
- The page itself has not yet been tried in the Windows window against a real home (the flow is proven by the live test).

## 7. Troubleshooting
| Symptom | Cause / fix |
|---|---|
| "the account service address must be https://..." | Use `https://`; `http://` works only for `127.0.0.1` / `[::1]` with a port, and `localhost` is refused on purpose |
| Browser shows "unknown app or return address" | The home is older than ADR-030 A1 or does not know `p2p-desktop`; update the account service |
| "the system keychain could not be used" | Linux: start GNOME Keyring or KWallet (Secret Service); Windows/macOS: check that the user's keychain is unlocked |
| "the sign-in was not finished in the browser within 5 minutes" | Press Sign in again |
| "pick your own password first" | The operator's one-time password: change it on the page |
| "your account sign-in has ended" | The session was ended on another device or the account was disabled; sign in again |
| Check my gateway: "refused the account token" | Use for my gateway, then Set up and Start; check the gateway id is not `volunteer-gw` |
| Check my gateway: "did not answer" | Start the stack first |

## 8. Test evidence
- Core unit tests (home URL allow-list, RFC 7636 vector, callback parsing, `.env` prefill, error texts), all core tests:
  [HistoryTest/runs/2026-11-23_031537Z_desktop_32f7a22](../../HistoryTest/runs/2026-11-23_031537Z_desktop_32f7a22/RUN.md)
- Live against the real `cmd/p2p-accounts` (`core/tests/account_live.rs`, 7 steps):
  [HistoryTest/runs/2026-11-23_031721Z_desktop_32f7a22](../../HistoryTest/runs/2026-11-23_031721Z_desktop_32f7a22/RUN.md).
  The first recording ran nothing (the gate variable was not set) and is kept marked **invalid**:
  [2026-11-23_031541Z_desktop_32f7a22](../../HistoryTest/runs/2026-11-23_031541Z_desktop_32f7a22/RUN.md)
- Shell clippy and tests with `keyring`: [HistoryTest/runs/2026-11-23_031541Z_desktop_32f7a22-2](../../HistoryTest/runs/2026-11-23_031541Z_desktop_32f7a22-2/RUN.md)
- View tests, typecheck, build and UI smoke (72 of 72, Account in light and dark):
  [HistoryTest/runs/2026-11-23_031734Z_desktop_32f7a22](../../HistoryTest/runs/2026-11-23_031734Z_desktop_32f7a22/RUN.md)
- Dependency check: [HistoryTest/runs/2026-11-23_031200Z_desktop_32f7a22](../../HistoryTest/runs/2026-11-23_031200Z_desktop_32f7a22/RUN.md)

## Sign this gateway in (NR-18, added 2026-12-07)

The Account page also has **Sign this gateway in** for a gateway that publishes adverts with the operator sign-in
options set. It is a second, separate sign-in with scope `operate` only; its refresh token is handed to the gateway's
admin API and never kept by this app (not in the keychain). Details, security and usage:
[operator-identity-and-limits.md](operator-identity-and-limits.md) section 4.1.

## Contribute this computer (PRC-B-31, added 2026-12-12)

Opt-in panel in the signed-in Account page: binds the desktop's built-in Go node to the account so its served
tokens count for that account (contributor accounts, [contributor-accounts.md](contributor-accounts.md) section 4.1).

* Core: `core/src/contributor.rs` (`Target` from `builtin/node.json`, `begin()` = a sign-in with scope `contribute`,
  `run()` = gateway token + `p2pnode --contributor`, token on stdin, 64 KiB output cap, 90 s kill, then sign-out).
  Tauri: `account_contributor_info`, `account_contributor_begin(dir, home, action)`, `account_contributor_wait`.
* SECURITY: the `contribute` session is memory-only (`MemStore`) and signed out after each action (NIST AC-12,
  CWE-613); the node key is never read by the app (the node signs, CWE-522); the token never goes on argv (CWE-214);
  unbind asks for confirmation; the child's output is size-capped and parsed as one JSON object (CWE-400).
* Evidence: HistoryTest runs `2026-12-12_141504Z_desktop-core_aa93421` (5 pass), `2026-12-12_141511Z_desktop-ui-smoke_aa93421`
  (80/80), `2026-12-12_141551Z_desktop-tauri_aa93421`, `2026-12-12_141343Z_contributor-e2e_aa93421` (23/23).
* PC check: the panel in a real window on Windows with the built-in node.
