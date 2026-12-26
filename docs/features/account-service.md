# Account service: universal accounts, phase A1 (`p2p-accounts`)

* **Status:** built 2026-11-17 (phase A1 of [universal-accounts-design.md](universal-accounts-design.md), ADR-030).
  Requested by Pheonix, who took the recommended answers to U1-U6 on 2026-11-17.
* **Code:** `P2P-AI-Gateways/Go/internal/accounts/` (package), `P2P-AI-Gateways/Go/cmd/p2p-accounts/` (program).
* **Command reference:** [commands/p2p-accounts.md](../commands/p2p-accounts.md). Data files:
  [files/account-service-data.md](../files/account-service-data.md). Smoke test:
  [commands/account-service-smoke.md](../commands/account-service-smoke.md).
* **Next:** A2a is built: the Go gateway accepts these tokens ([gateway-universal-accounts.md](gateway-universal-accounts.md)). A2b: the hub announces the service's key. A3: sign-in in the apps.

## 1. Overview

`p2p-accounts` is the **home** of universal accounts. It is a small Go program that runs beside a federation hub. It
keeps the accounts, signs people in on its own page, and gives apps short tokens that work at one gateway each.
The Go gateway accepts these tokens (phase A2a, [gateway-universal-accounts.md](gateway-universal-accounts.md)). A1 is the part everything else builds on:

* email + password accounts, with the NIST SP 800-63B rules already used by the TypeScript gateway's accounts, and
  optional two-step sign-in (TOTP);
* a sign-in page that apps open in the system browser (OAuth 2.0 authorization code with PKCE);
* **sessions**: one per signed-in app install (the "devices" of the design), each with a refresh token that changes on
  every use;
* **access tokens**: 5 minutes, one audience (a gateway id, or this service for its own account API), and a different
  user id for each gateway;
* an operator admin API, and an audit log.

## 2. How it works

```mermaid
sequenceDiagram
  participant App as IDE / TandemForge / desktop app
  participant B as System browser
  participant AS as p2p-accounts
  participant G as Gateway (phase A2)
  App->>App: make code_verifier, challenge = SHA-256
  App->>B: open /authorize?client_id&redirect_uri=http://127.0.0.1:PORT/cb&code_challenge&state
  B->>AS: GET /authorize (page + CSRF cookie)
  B->>AS: POST /authorize email, password, [code]
  AS-->>B: 303 to http://127.0.0.1:PORT/cb?code&state&iss
  B-->>App: code (loopback listener)
  App->>AS: POST /token code + code_verifier [+ resource]
  AS-->>App: refresh_token (keychain) [+ access_token]
  App->>AS: POST /token grant_type=refresh_token, resource=gw-id
  AS-->>App: new refresh_token + access_token (aud gw-id, 5 min)
  App->>G: request with Bearer access_token
  G->>AS: GET /v1/keys (once, cached, in A2 the key comes from the hub)
```

### Clients

| Client id | Kind | Redirect allowed |
|---|---|---|
| `p2p-ai-ide`, `tandemforge`, `p2p-desktop`, `p2pai-cli`, `9router` (since 2026-12-26) | built in, native | `http://127.0.0.1:<port>/<path>` or `http://[::1]:<port>/<path>` only (RFC 8252 7.3) |
| set in `ACCOUNTS_WEB_CLIENTS` | web app (e.g. the website, [web-account-sign-in.md](web-account-sign-in.md)) | one exact `https://` URL each; `http://127.0.0.1:<port>` / `http://[::1]:<port>` for local tests only (INSECURE — DEV ONLY) |

### Routes

| Route | Who | What |
|---|---|---|
| `GET /.well-known/oauth-authorization-server` | anyone | RFC 8414 metadata |
| `GET /v1/keys` | anyone | public signing key (JWK, `OKP`/`Ed25519`, `kid`) |
| `GET /v1/config` | anyone | `{signup, issuer, email_verify}` (`email_verify` is `off`, `on` or `require`) |
| `GET /authorize`, `POST /authorize` | browser | sign-in page and form; `response_type=code`, `code_challenge_method=S256` required; a `passkey` field signs in with a passkey instead of email and password, and `add_passkey=1` offers to add one after a password sign-in |
| `POST /authorize/passkey/options {csrf}` | the sign-in page | a 2-minute single-use challenge for a passkey sign-in, bound to the page's CSRF cookie |
| `POST /authorize/passkey/register {reg, id, client_data, attestation_object}`, `POST /authorize/passkey/skip` (form `reg`) | the "Add a passkey" page | add the passkey (or not), then go on to the app with a code |
| `GET /static/passkey.js`, `GET /static/style.css` | the pages | the page script and style (no inline script or style) |
| `POST /token` | app | `grant_type=authorization_code` (`code`, `client_id`, `redirect_uri`, `code_verifier`, optional `resource`) or `refresh_token` (`refresh_token`, `client_id`, `resource` required, optional `scope`) |
| `POST /revoke` | app | `token`, `client_id`: sign this app install out (RFC 7009) |
| `POST /v1/register` | anyone, only with `ACCOUNTS_SIGNUP=open` | `{email, password, name?}` → 201 |
| `GET /v1/me` | account token | profile |
| `POST /v1/me/password` | account token | `{current, new}`; ends every other session |
| `POST /v1/me/totp/setup`, `/v1/me/totp/enable {code}`, `/v1/me/totp/disable {password, code}` | account token | two-step sign-in |
| `GET /v1/me/sessions`, `DELETE /v1/me/sessions/{id}` | account token | signed-in app installs; sign one out |
| `POST /v1/me/email/verify` | account token | mail a confirmation link to the account's address (3 per hour; 409 when already confirmed; 404 `email_verify_off`) |
| `GET /verify-email?t=…`, `POST /verify-email` (form `t`) | browser | the mailed link: GET shows a button and changes nothing, POST confirms once (Origin checked) |
| `GET /v1/me/passkeys`, `DELETE /v1/me/passkeys/{id}` | account token | `{passkeys: [{id, name, created, last_used, synced}]}` (no key material); remove one |
| `GET /v1/admin/accounts`, `POST /v1/admin/accounts {email, name?}` | admin key | list; create with a one-time password (shown once) |
| `POST /v1/admin/accounts/{id}/disable`, `/enable`, `DELETE /v1/admin/accounts/{id}` | admin key | disable (ends all sessions), enable, delete |
| `POST` / `DELETE /v1/admin/accounts/{id}/email-verified` | admin key | mark the address confirmed (for example after checking it another way) or clear the mark |
| `GET /v1/revocations?since=<unix>` | gateway feed key (`ACCOUNTS_GATEWAY_FEED_KEYS_FILE`) | PRC-B-39: `{now, aud, more, revocations: [{aud, sub, sid?, at}]}` for that gateway only ([gateway-universal-accounts.md](gateway-universal-accounts.md) section 10) |
| `GET /v1/admin/revocations?since=<unix>` | admin key | accounts whose sessions ended in the last 24 h |
| `PUT /v1/hub/audiences {audiences: [...]}` | hub key (`ACCOUNTS_HUB_KEY_FILE`) | A2b: the gateways the hub lists (at most 256); with `ACCOUNTS_AUDIENCES=hub` only these get tokens |
| `GET /v1/hub/revocations?since=<unix>` | hub key | A2b: `{now, more, revocations: [{aud, sub, at}]}`, one pairwise subject per listed gateway, never the account id ([gateway-universal-accounts.md](gateway-universal-accounts.md) section 9) |
| `GET /healthz` | anyone | `{ok: true}` |

An "account token" is an access token whose audience is the service's own `ACCOUNTS_ISSUER` and whose scope includes
`account`. The app gets one by refreshing with `resource=<issuer>`.

### Email verification (opt-in, 2026-12-12)

Off by default. `ACCOUNTS_EMAIL_VERIFY=on` mails a confirmation link at sign-up and whenever the person asks
(`POST /v1/me/email/verify`); `require` also grants the `operate` and `contribute` scopes (the ones that act in public
under the person's name; public-network design 5 "verified email") only to accounts with a confirmed address. A refused
sign-in shows "This permission needs a confirmed email address" and is audited as `operate_needs_verified_email` /
`contribute_needs_verified_email`. Code: `internal/accounts/email.go`.

```mermaid
sequenceDiagram
  participant P as Person (app or account page)
  participant S as Account service
  participant M as Mail relay / folder
  P->>S: POST /v1/me/email/verify (account token)
  S->>S: 3 per hour? token ev1_… (32 random bytes), keep SHA-256 for 24 h, bound to account + address
  S->>M: mail with https://issuer/verify-email?t=ev1_…
  P->>S: GET /verify-email?t=… (shows a button only)
  P->>S: POST /verify-email t=… (same Origin)
  S->>S: live, unused, same address? set email_verified, forget the token
```

Transport, exactly one: `ACCOUNTS_SMTP_ADDR` (port 465 = implicit TLS, otherwise STARTTLS is required unless the
relay is on loopback; TLS 1.2+ with certificate checks; optional `ACCOUNTS_SMTP_USER` + `ACCOUNTS_SMTP_PASSWORD_FILE`)
or `ACCOUNTS_MAIL_DIR` (an owner-only folder of `.eml` files for a local mail system's pickup folder, or for
development). `ACCOUNTS_MAIL_FROM` is one plain address.

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| Someone confirms an address they do not read (Spoofing) | 256-bit single-use link, 24 h, bound to account and address; only its SHA-256 kept, in memory; uniform "not valid or expired" answers | CWE-330, CWE-640, NIST SP 800-63B 5.1.1.2 |
| A mail scanner uses the link up | GET never changes state; only the button's POST does | RFC 9110 9.2.1 (safe methods) |
| Cross-site POST (Tampering) | Origin must be this service; CSP `form-action 'self'`, no script | CWE-352, CWE-79 |
| Mail bombing through the service (Denial of service) | 3 mails per account per hour, per-IP limiter, bounded tables, 20 s relay timeout | CWE-770, CWE-799, CWE-400 |
| Header injection | Recipient is a validated stored address; CR/LF anywhere in From/To/Subject refuses the mail; `ACCOUNTS_MAIL_FROM` must be one plain address | CWE-93 |
| Link or SMTP password sniffed | TLS 1.2+ to the relay, STARTTLS required off loopback, credentials only over TLS; password from a 0600 file; mail folder 0700 and files 0600 | NIST SC-8, CWE-319, CWE-256, CWE-732 |
| Token in logs | Audit events `email_verify_sent`, `email_verified`, `email_verify_refused`, `email_verify_mail_failed` never carry the token; relay errors are cut to one line | CWE-532, CWE-117 |

Limits: open links live in memory, so a restart makes them invalid (the person asks again). There is no way yet to
change an account's address, so no "re-verify after change" flow is needed; a link refuses if the address it was sent
to is no longer the account's. Password reset by mail is still not offered.

### Passkeys (WebAuthn)

Added 2026-11-17 (security to-do sweep; Pheonix chose the account service as the first home for passkeys, so every
app that signs in here gets them).

```mermaid
sequenceDiagram
  participant B as Browser (sign-in page)
  participant A as Authenticator
  participant S as Account service
  Note over B,S: Add (once, after a password sign-in with the box ticked)
  B->>S: POST /authorize {email, password, add_passkey=1}
  S-->>B: "Add a passkey" page (challenge, user id, p2pa_reg cookie)
  B->>A: navigator.credentials.create (resident key, user verification)
  B->>S: POST /authorize/passkey/register
  S-->>B: {added, redirect} -> the app gets its code
  Note over B,S: Sign in (any later time, no email or password)
  B->>S: POST /authorize/passkey/options {csrf}
  B->>A: navigator.credentials.get (rpId = issuer host)
  B->>S: POST /authorize {passkey: {...}}
  S-->>B: 303 to the app with code (same as a password sign-in)
```

* The RP ID is the host of `ACCOUNTS_ISSUER` (for `https://accounts.example.org`, `accounts.example.org`); the origin
  must be the issuer's origin. Moving the service to another host name makes its passkeys unusable (people sign in with
  the password and add a new one). An IP address cannot be an RP ID, so a passkey needs a host name (`localhost` for
  development).
* Passkeys are discoverable (the person picks one; no email typed) and need user verification (PIN, fingerprint, face),
  so a passkey sign-in counts as multi-factor and does not ask for the TOTP code.
* Accepted keys: ES256 (P-256), EdDSA (Ed25519), RS256 with RSA of 3072 bits or more. Attestation is not requested or
  checked ("none"), so the service trusts no authenticator brand and learns nothing about the device model.
* Up to 10 passkeys per account. Removing one: `DELETE /v1/me/passkeys/{id}` with an account token (the apps will show
  this in their account settings in phase A3).
* Without JavaScript, or in a browser without passkeys, the page works as before (the button stays hidden).
* No new settings: passkeys are always available.

### Access tokens

A JWT access token (RFC 9068 profile) signed with Ed25519: header `{"alg":"EdDSA","typ":"at+jwt","kid"}`, claims
`iss`, `sub`, `aud`, `iat`, `exp`, `jti`, `scope`, `client_id`, and `sid` (the real session id for the account API; at a
gateway a pairwise `s_` id, PRC-B-39). Every session end records a session revocation that gateways get through their hub
or through `GET /v1/revocations` with a per-gateway feed key (`ACCOUNTS_GATEWAY_FEED_KEYS_FILE`,
[gateway-universal-accounts.md](gateway-universal-accounts.md) section 10). `sub` at a
gateway is `u_` + 26 characters of HMAC-SHA-256(pairwise key, account id, gateway id). Scopes: `chat`,
`projects:read`, `projects:write`, `missions`, and `account` (never at a gateway). `accounts.Verify` in the package is
the checker gateways will call in A2.
Two scopes are never default and are granted only to a multi-factor sign-in (passkey, or password plus TOTP; a
password-only sign-in asking for them gets 403 and the audit event `operate_needs_mfa` / `contribute_needs_mfa`):
`operate` (NR-16, directory audiences only) and `contribute` (PRC-B-31, gateway audiences only; binds node keys,
[contributor-accounts.md](contributor-accounts.md)).

## 3. How it is secure

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| Code sent to an attacker's page (Spoofing) | Native clients: loopback IP literals only, `localhost` refused; web clients: one exact https URL; a bad client or redirect shows an error page and never redirects | RFC 8252 7.3/8.3, RFC 6749 4.1.2.1, CWE-601 |
| Stolen code used (Spoofing) | PKCE S256 required; code 256-bit, single use (also on a failed try), 60 s, bound to client, redirect and challenge; `iss` in the response | RFC 7636, RFC 9700 2.1.1, RFC 9207, CWE-294 |
| Stolen refresh token (Spoofing) | Rotates on every use; showing any of the last 16 retired tokens ends the whole session and is audited; bound to the client id; stored only as SHA-256 | RFC 9700 4.14.2, CWE-294, CWE-256 |
| Token used elsewhere (Spoofing) | One audience, 5 minutes, issued-at not in the future, lifetime above 10 minutes refused, closed claim set, fixed header (no `alg:none`, no algorithm switch) | RFC 9068, CWE-347, CWE-613 |
| Tracking across gateways (Information disclosure) | Pairwise subject per gateway | OIDC Core 8.1, CWE-359 |
| Password guessing (Spoofing) | 5 failures in 15 min lock the account 15 min; 20 credential requests per IP per minute; same answer and same time for unknown email, wrong password, disabled account; since 2026-12-26 an address without an account is counted and locked by the same rule (65,536 keyed counters, so made-up addresses cannot fill memory) | NIST AC-7, CWE-307, CWE-204, CWE-208 |
| Weak or stolen passwords | PBKDF2-HMAC-SHA-256, 600,000 iterations, 16-byte salt (FIPS-approved, SP 800-132); 10-128 characters, block-list, not the email; optional TOTP with replay refusal; operator-made passwords are one-time and open no gateway until changed | SP 800-63B 5.1.1.2, IA-2(1), IA-5(1), CWE-916 |
| CSRF on the sign-in form | Double-submit cookie (HttpOnly, SameSite=Strict, Secure on HTTPS), Origin check, one use. The pages send `Referrer-Policy: same-origin`, because with `no-referrer` browsers send `Origin: null` on the POST (found 2026-11-17 by the browser test: real browsers could not sign in before) | CWE-352, ASVS V4.2.2 |
| XSS / clickjacking on the page | `html/template` encoding; CSP `default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self' <the one redirect origin>; frame-ancestors 'none'`; `X-Frame-Options: DENY`; the only script is the static `/static/passkey.js` | CWE-79, CWE-1021 |
| Phishing (a look-alike site relays the sign-in) | Passkeys: the browser binds the answer to the real origin and RP ID, both checked; cross-origin frames refused. Passwords and TOTP stay phishable, so passkeys are recommended | SP 800-63B AAL2/AAL3 verifier-impersonation resistance |
| Passkey replay, cloning, forgery | 32-byte single-use challenge (2 min sign-in, 5 min add), constant-time compare; user presence and verification required; sign counter must grow; signature checked with the Go standard library over authenticator data and the client data hash; user handle must name the same account; credential ids unique across accounts | WebAuthn L3 §7.1, §7.2, CWE-294, CWE-347 |
| Weak or malformed passkey keys | Only ES256, EdDSA and RSA 3072+; P-256 points must be on the curve; a small CBOR reader with definite lengths, depth 8, 64 entries per container and every length checked; fuzzed | CWE-327, CWE-326, CWE-400, CWE-20 |
| Adding a passkey to someone else's account | Only right after that account's own password (and TOTP) sign-in, through a 256-bit server-side state token in an HttpOnly SameSite=Strict cookie plus the form value and the Origin check | NIST IA-5, CWE-287, CWE-352 |
| Eavesdropping | HTTPS with TLS 1.2 minimum; HSTS; plain HTTP refused except on loopback with the dev switch | NIST SC-8, SP 800-52, CWE-319 |
| Admin takeover | 32+ character key from a 0600 file, SHA-256 + constant-time compare, failures rate-limited per IP and audited; accounts can never become admins | NIST AC-3, AC-6, CWE-208, CWE-269 |
| Data theft from disk | Data dir 0700, files 0600 checked on open, atomic writes, damaged files stop start-up, tokens only as digests | NIST SC-28, CWE-732, CWE-367, CWE-636 |
| Floods | 16 KiB bodies, server timeouts, bounded code and limiter tables, at most 2 password hashes at once, 20 sessions per account | CWE-400, CWE-770 |
| No record (Repudiation) | JSON audit records for sign-in, failure, lockout, sessions, replay, password, TOTP, admin actions and refusals, with account id, session id, client and IP; never email, password, code or token | NIST AU-2, AU-3, AU-8, CWE-532 |

These are implemented controls, not a compliance assessment. Post-quantum: tokens live 5 minutes, so Ed25519 is fine
for them; ML-DSA (FIPS 204) can be added as a second key type when Go ships it.

## 4. How to use it

```sh
# 1. Owner-only data folder and admin key (32+ characters, never on a command line).
install -d -m 700 /srv/p2p-accounts/data
umask 077; head -c 32 /dev/urandom | base64 > /srv/p2p-accounts/admin.key

# 2. Start it (a real deployment uses TLS; see the command page for every setting).
ACCOUNTS_ISSUER=https://accounts.example.org \
ACCOUNTS_LISTEN=0.0.0.0:8443 \
ACCOUNTS_TLS_CERT=/srv/p2p-accounts/tls/cert.pem ACCOUNTS_TLS_KEY=/srv/p2p-accounts/tls/key.pem \
ACCOUNTS_DATA_DIR=/srv/p2p-accounts/data ACCOUNTS_ADMIN_KEY_FILE=/srv/p2p-accounts/admin.key \
p2p-accounts

# 3. Create an account (the one-time password is in the answer, once).
curl -sS -H "Authorization: Bearer $(cat /srv/p2p-accounts/admin.key)" -H 'Content-Type: application/json' \
  -d '{"email":"person@example.org","name":"Person"}' https://accounts.example.org/v1/admin/accounts
```

An app signs in with the flow in section 2. `scripts/account_service_smoke.py` is a working example of every step.

## 5. Dependencies

Go standard library only (`crypto/pbkdf2`, `crypto/ed25519`, `crypto/hmac`, `crypto/sha256`, `net/http`,
`html/template`, `log/slog`; for passkeys also `crypto/ecdsa`, `crypto/rsa`, `crypto/x509`). No new module was added:
a full WebAuthn library (for example go-webauthn) pulls in TPM, JWT and metadata-service code this service does not
use, so the service has its own small verifier (`webauthn.go`) with the cryptography left to the standard library.

CVE check, 2026-11-17: `govulncheck` v1.9.0 (database of 2026-11-11) on `./internal/accounts/` and
`./cmd/p2p-accounts/`:
* with Go 1.27.4, the version the project's images build with: **no vulnerabilities found**;
* with the cloud container's Go 1.26.0, it found **31 standard library vulnerabilities**, fixed in Go 1.26.1 to 1.26.11.

Build this program with Go 1.27.4 or newer (or Go 1.26.11 or newer). See the [security log](../SECURITY-LOG.md).

## 6. Limitations and known risks

* **Audiences** are only checked for format unless `ACCOUNTS_AUDIENCES=hub` (A2b), which limits gateway tokens to the
  gateways the hub beside the service lists. Use `hub` whenever the service runs beside a hub.
* **Revocation times are whole seconds.** A gateway token issued in the same second as a revocation (for example
  right after a password change) is refused for its 5 minutes; the app's next refresh a second later gets a working one.
* **One signing key, no rotation command yet.** Rotation means replacing `signing.key` and restarting; tokens in flight
  then fail within 5 minutes. A2 will publish an old and a new key side by side.
* **Single process.** State is one file and in-memory tables (codes, lockouts, rate limits); run one instance. Lockouts and
  rate limits reset on restart.
* **Open sign-up tells that an address is taken** (accepted risk). With `ACCOUNTS_SIGNUP` open, creating an account for a
  taken address answers 409 `exists`. Sign-up is closed by default and rate-limited per IP; keep it closed where it matters.
* **Lost password**: no email reset yet (mail is only used to confirm addresses); an operator can delete and recreate the account.
* **TOTP secret is stored as is** in the 0600 state file; protect the data folder like a password database.
* **Passkeys are tied to the issuer's host name.** Changing `ACCOUNTS_ISSUER` to another host strands them; people then
  sign in with the password and add new ones.
* **A password still works when a passkey exists.** Turning passwords off for passkey accounts is a later step; until
  then, TOTP on the password path is still worth turning on.
* **Synced passkeys report a sign count of 0**, so clone detection only works for device-bound passkeys.
* **Windows Hello with RSA 2048** is refused (project rule: RSA 3072+). Windows Hello offers ES256 when the service lists
  it first, which the page does; this was not yet tried on a Windows PC.
* **Sign-up reveals that an email exists** (409); accepted because sign-up is closed by default and limited to 5
  attempts per IP per hour. Sign-in never reveals it.
* Plain HTTP mode is for development only.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `ACCOUNTS_TLS_CERT and ACCOUNTS_TLS_KEY are required` | Set both, or for a local test set `ACCOUNTS_ALLOW_INSECURE_HTTP=on` with a `127.0.0.1` listener |
| `... must be owner-only (chmod 700)` / `(chmod 600)` | Fix the data folder, state file, key file or admin key file mode |
| `... is damaged` | The state or key file was edited or cut short; restore it from backup. The service will not guess |
| Sign-in page: "unknown app or return address" | The client id is not built in or listed in `ACCOUNTS_WEB_CLIENTS`, or the redirect is not loopback / not the exact registered URL |
| `password_change_required` | The account still has its operator-made one-time password; change it with `POST /v1/me/password` |
| "Sign in with a passkey" button missing | The browser has no WebAuthn, JavaScript is off, or the page is not on `https://` or `localhost`. Use the password |
| "that passkey was not accepted" | The passkey is for another host name, was removed, belongs to a disabled account, or its counter went backwards (a copied authenticator). The audit log has the reason (`passkey_sign_in_failed`) |
| "The form expired" on a plain password sign-in from a browser | Fixed 2026-11-17 (`Referrer-Policy: same-origin`); a proxy that rewrites the header can bring it back |
| `invalid_grant` after refresh | The session ended (expired, signed out, password changed, disabled, or a replayed refresh token); sign in again |

## 8. Test evidence

* Unit and attack tests, `go test -race`, Go 1.27.4, 12 of 12 test functions: [run](../../HistoryTest/runs/2026-11-17_090141Z_accounts_b09f584/RUN.md).
* Smoke test of the real binary, 25 of 25 checks: [run](../../HistoryTest/runs/2026-11-17_090202Z_accounts_b09f584/RUN.md).
* Passkeys, 2026-11-17: unit and attack tests with the race detector, 21 test functions passed, plus 30 s of CBOR fuzzing
  ([run](../../HistoryTest/runs/2026-11-17_194116Z_accounts_76ed3dd/RUN.md)); headless Chromium with a virtual authenticator against the real binary,
  12 of 12 checks ([run](../../HistoryTest/runs/2026-11-17_194219Z_accounts_76ed3dd/RUN.md), [command](../commands/account-passkey-browser.md));
  smoke test again, 25 of 25 ([run](../../HistoryTest/runs/2026-11-17_194223Z_accounts_76ed3dd/RUN.md)).
* `govulncheck` with Go 1.27.4, no vulnerabilities: [run](../../HistoryTest/runs/2026-11-17_090215Z_accounts_b09f584/RUN.md). With Go 1.26.0, 31 standard library findings:
  [run](../../HistoryTest/runs/2026-11-17_090229Z_accounts_b09f584/RUN.md).
* Email verification (2026-12-12): `internal/accounts` with the race detector, 39 tests pass
  ([run](../../HistoryTest/runs/2026-12-12_135611Z_accounts_d41c19c/RUN.md)); the real binary smoke, 35 of 35, including
  the email section ([run](../../HistoryTest/runs/2026-12-12_135703Z_accounts_94afe16/RUN.md)).
