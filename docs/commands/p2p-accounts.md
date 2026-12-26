# `p2p-accounts`: the universal account service

Purpose: runs the home of universal accounts (ADR-030 phase A1): sign-in page, tokens, account and admin API. Feature
guide: [features/account-service.md](../features/account-service.md).

## Synopsis

```sh
p2p-accounts          # no flags or arguments; every setting is an environment variable
```

Build: `cd P2P-AI-Gateways/Go && go build -trimpath -o p2p-accounts ./cmd/p2p-accounts`. Build with **Go 1.27.4 or
newer** (or 1.26.11+): older Go 1.26 releases have standard library vulnerabilities that reach this program.

**Privileges:** none. Run it as an unprivileged user that owns the data folder. To serve port 443, put it behind a
reverse proxy or use a port above 1024. Do not run it as root.

## Environment variables

| Name | Type | Default | Allowed | Required | Effect and security impact |
|---|---|---|---|---|---|
| `ACCOUNTS_ISSUER` | URL | none | `https://host[:port][/path]`; `http://` only in dev mode | yes | Public address of the service. It becomes the `iss` of every token and the audience of account tokens. Must be what browsers and apps use |
| `ACCOUNTS_LISTEN` | host:port | `127.0.0.1:8095` | any | no | Listener. With plain HTTP it must be a loopback address |
| `ACCOUNTS_DATA_DIR` | path | none | owner-only folder (created 0700) | yes | State and key files ([files page](../files/account-service-data.md)). A group- or world-readable folder stops start-up (CWE-732) |
| `ACCOUNTS_ADMIN_KEY_FILE` | path | none | 0600 file with a key of 32+ characters | yes | Operator key for `/v1/admin/*`. The key is read from a file so it never shows up in a process list or shell history (CWE-214). Keep it in a secrets manager and write the file at deploy time |
| `ACCOUNTS_TLS_CERT`, `ACCOUNTS_TLS_KEY` | paths | none | PEM files, set both | yes, unless dev mode | HTTPS with TLS 1.2 minimum, plus HSTS (NIST SC-8) |
| `ACCOUNTS_ALLOW_INSECURE_HTTP` | on/off | `off` | `on`, `off` | no | **INSECURE — DEV ONLY**: plain HTTP. Refused unless `ACCOUNTS_LISTEN` is a loopback address |
| `ACCOUNTS_SIGNUP` | enum | `closed` | `open`, `closed` | no | `open` lets anyone register (5 tries per IP per hour). Keep it `closed` unless you want public sign-up (OWASP API6) |
| `ACCOUNTS_MAX` | int | `1000` | 1-1,000,000 | no | Total account cap (CWE-400) |
| `ACCOUNTS_SESSION_DAYS` | int | `30` | 1-365 | no | Lifetime of a signed-in app install. Shorter is safer. Every use rotates the refresh token |
| `ACCOUNTS_WEB_CLIENTS` | list | empty | `id=https://host/path,...`; id is 3-64 of `a-z0-9-`; `http://127.0.0.1:<port>/...` or `http://[::1]:<port>/...` also allowed (**INSECURE — DEV ONLY**, 2026-11-22) | no | Web apps allowed to sign people in, each with one exact redirect (no query, fragment or user info). Built-in ids cannot be reused. The website's "Sign in with a P2P-AI account" is one ([features/web-account-sign-in.md](../features/web-account-sign-in.md)). Loopback http needs an explicit port; `localhost` and other addresses stay refused |
| `ACCOUNTS_TRUST_PROXY` | on/off | `off` | `on`, `off` | no | Take the client IP from the last `X-Forwarded-For` hop. Turn it on only behind exactly one reverse proxy you run. Otherwise clients can fake their IP and get around the per-IP limits |
| `ACCOUNTS_HUB_KEY_FILE` | path | none (hub API off) | 0600 file with a key of 32+ characters, not the admin key | with `ACCOUNTS_AUDIENCES=hub` | ADR-030 A2b: turns on `/v1/hub/*` for the federation hub beside the service (list its gateways, read revocations). Put the same key in the hub's `GATEWAY_FEDERATION_HUB_ACCOUNTS_KEY_FILE`. The key can do nothing else (least privilege, NIST AC-6) |
| `ACCOUNTS_GATEWAY_FEED_KEYS_FILE` | path | none (feed off) | owner-only (0600) file, lines `<gateway id> <64 hex SHA-256 of its feed key>`, at most 1,024, `#` comments; each digest must differ from the admin and hub keys' | no | PRC-B-39: turns on `GET /v1/revocations?since=` for gateways that pin this service without a hub. Each key reads only its own gateway's pairwise revocations (account and session ends) and nothing else (NIST AC-6). Only digests are stored (CWE-256); wrong keys are rate limited and audited as `feed_refused`. See [gateway-universal-accounts.md](../features/gateway-universal-accounts.md) section 10 |
| `ACCOUNTS_AUDIENCES` | enum | `any` | `any`, `hub` | no | `hub`: gateway tokens only for the gateways the hub last listed, and none until the hub's first list after a restart (fail closed). `any`: any well-formed gateway id. Recommended: `hub` beside a hub |
| `ACCOUNTS_EMAIL_VERIFY` | enum | `off` | `off`, `on`, `require` | no | Email verification ([account-service.md](../features/account-service.md), "Email verification"). `on`: links are mailed at sign-up and on request. `require`: also the `operate` and `contribute` scopes need a confirmed address. `on`/`require` need one transport and `ACCOUNTS_MAIL_FROM`; any mail setting while `off` stops start-up |
| `ACCOUNTS_MAIL_DIR` | path | none | owner-only folder (created 0700) | one of this or `ACCOUNTS_SMTP_ADDR` | Write each mail as a 0600 `.eml` file here (a local mail system's pickup folder, or development). The files contain live links: protect the folder |
| `ACCOUNTS_SMTP_ADDR` | host:port | none | port 1-65535 | one of this or `ACCOUNTS_MAIL_DIR` | Mail relay. Port 465 uses implicit TLS; any other port must offer STARTTLS (TLS 1.2+, certificate checked) unless the host is loopback |
| `ACCOUNTS_SMTP_USER`, `ACCOUNTS_SMTP_PASSWORD_FILE` | string, path | none | set both or neither; the file 0600, at most 512 bytes | no | SMTP login, sent only over TLS (or to a loopback relay). Never put the password in the environment (CWE-256) |
| `ACCOUNTS_MAIL_FROM` | address | none | one plain address, no display name | with `ACCOUNTS_EMAIL_VERIFY` on/require | Sender address of the mails |

The access-token lifetime is fixed at 5 minutes by ADR-030 and is not a setting.

## Exit codes and output

| Code | Meaning |
|---|---|
| 0 | stopped by SIGINT or SIGTERM after a graceful shutdown (up to 10 s) |
| 2 | bad setting, loose or damaged file, or the listener failed |

Standard output carries JSON audit records, one per line (`log/slog`):
`{"time":...,"level":"INFO","msg":"account_event","event":"sign_in","account":"acct_...","ip":"..."}`. Events:
`service_started`, `account_created`, `sign_in`, `sign_in_failed`, `sign_in_refused`, `account_locked`,
`session_created`, `session_ended`, `refresh_reuse_detected`, `pkce_failed`, `csrf_refused`, `password_changed`,
`totp_enabled`, `totp_disabled`, `account_disabled`, `account_enabled`, `account_deleted`, `admin_refused`,
`hub_audiences` (count only), `hub_refused`. They never
contain emails, passwords, codes or tokens. Errors at start-up go to standard error.

## Examples

Basic, local development only:

```sh
install -d -m 700 ./acct-data && (umask 077; head -c 32 /dev/urandom | base64 > ./admin.key)
ACCOUNTS_ISSUER=http://127.0.0.1:8095 ACCOUNTS_DATA_DIR=./acct-data ACCOUNTS_ADMIN_KEY_FILE=./admin.key \
ACCOUNTS_ALLOW_INSECURE_HTTP=on ./p2p-accounts
```

Common, with TLS beside a hub:

```sh
ACCOUNTS_ISSUER=https://accounts.example.org ACCOUNTS_LISTEN=0.0.0.0:8443 \
ACCOUNTS_TLS_CERT=/etc/p2p-accounts/cert.pem ACCOUNTS_TLS_KEY=/etc/p2p-accounts/key.pem \
ACCOUNTS_DATA_DIR=/var/lib/p2p-accounts ACCOUNTS_ADMIN_KEY_FILE=/run/secrets/accounts_admin_key ./p2p-accounts
```

Advanced, with public sign-up, a web app and a reverse proxy:

```sh
ACCOUNTS_SIGNUP=open ACCOUNTS_MAX=50000 ACCOUNTS_SESSION_DAYS=14 \
ACCOUNTS_WEB_CLIENTS=hub-site=https://hub.example.org/auth/callback ACCOUNTS_TRUST_PROXY=on \
ACCOUNTS_ISSUER=https://accounts.example.org ACCOUNTS_LISTEN=127.0.0.1:8095 ACCOUNTS_TLS_CERT=... ACCOUNTS_TLS_KEY=... \
ACCOUNTS_DATA_DIR=/var/lib/p2p-accounts ACCOUNTS_ADMIN_KEY_FILE=/run/secrets/accounts_admin_key ./p2p-accounts
```

Admin calls (the key is read from its file, not typed):

```sh
K="$(cat /run/secrets/accounts_admin_key)"
curl -sS -H "Authorization: Bearer $K" https://accounts.example.org/v1/admin/accounts
curl -sS -X POST -H "Authorization: Bearer $K" https://accounts.example.org/v1/admin/accounts/acct_.../disable
```

The desktop app has an Account page to sign in. Neither the app nor the volunteer setup starts this service; when one
does, every setting above must be shown there with a hover hint.

Beside a federation hub (ADR-030 A2b), with the hub API on and tokens only for the hub's gateways:

```sh
ACCOUNTS_HUB_KEY_FILE=/run/secrets/accounts_hub_key ACCOUNTS_AUDIENCES=hub \
ACCOUNTS_ISSUER=https://accounts.example.org ACCOUNTS_LISTEN=0.0.0.0:8443 ACCOUNTS_TLS_CERT=... ACCOUNTS_TLS_KEY=... \
ACCOUNTS_DATA_DIR=/var/lib/p2p-accounts ACCOUNTS_ADMIN_KEY_FILE=/run/secrets/accounts_admin_key ./p2p-accounts
```
