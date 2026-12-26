# Web app environment (`P2P-AI-Web/TypeScript`)

## Location, format and precedence
The web app is configured only through environment variables (12-factor). They are read in
`P2P-AI-Web/TypeScript/src/lib/config.ts` (and `src/lib/secretbox.ts` for the data key) once, when the server process starts.
To apply a change, restart the process or recreate the container.

Sources, highest precedence first:
1. The process environment (Compose `environment:`, Kubernetes `env`/`envFrom`, systemd `Environment=`).
2. For `next dev` / `next start` only: `.env.local`, `.env.production` / `.env.development`, `.env` in the web
   folder (Next.js rules). The container image never contains `.env*` files (`.dockerignore`).

Template: [`web/.env.example`](../../P2P-AI-Web/TypeScript/.env.example) with safe placeholder values.
In the root `docker-compose.yml` some variables are renamed with a `WEB_` prefix (see the last column).

## Keys
| Name | Type | Default | Allowed values | Required | Description | Security impact / recommended value | Compose name |
|---|---|---|---|---|---|---|---|
| `NODE_ENV` | string | set by Next.js | `production`, `development` | no | Production mode. | `production` in any deployment: secure cookies by default, no dev CSP relaxations. | `NODE_ENV` |
| `DB_PATH` | path | `./data/p2p.sqlite` | file path, `:memory:` | no | SQLite database file (users, sessions, keys, usage, sealed secrets). | Put it on a private volume (`/data`); back it up encrypted. Since 2026-12-26 the app sets the file and its `-wal`, `-shm` and `-journal` files to 0600 at start (a new folder to 0700; not on Windows), so run a backup as the app's user (CWE-732). Holds password hashes and sealed secrets. | `DB_PATH` |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | string, **secret** | empty | email; password 12+ chars, placeholders rejected | no | One-time bootstrap of the first admin, only when no admin exists. | Remove after first start (CWE-798). | `WEB_ADMIN_EMAIL`, `WEB_ADMIN_PASSWORD` |
| `ALLOW_REGISTRATION` | bool | `false` | exactly `true` enables | no | Open self-registration. | Keep `false` unless you want public sign-up (deny by default, ASVS V4.1). | not passed |
| `REGISTER_PER_MIN` | int | `10` | 1-1000 (other values are clamped) | no | Self-registrations per client address and minute. | Keep `10` on the public internet; raise only behind a shared address (NAT) or for automated tests (CWE-307, CWE-770). | not passed |
| `TRUST_PROXY` | bool | `false` | `true`/`false` | no | Use `X-Forwarded-For` for client IPs (rate limits). | `true` only behind a reverse proxy that overwrites the header; otherwise clients can spoof IPs (CWE-348). | not passed |
| `COOKIE_SECURE` | bool | `true` in production | `true`/`false` | no | `Secure` flag on session cookies. | Keep `true` (ASVS V3.4.1). `false` only for plain-HTTP local tests. | not passed |
| `SESSION_TTL_SEC` | int > 0 | `604800` (7 days) | seconds | no | Session lifetime. | Shorter is safer. NIST SP 800-63B sets a maximum reauthentication interval for AAL2 sessions (12 h in revision 3); 7 days is longer, so set 43200 or less for AAL2 use. | not passed |
| `MAX_BODY_BYTES` | int > 0 | `1000000` | bytes | no | Largest accepted JSON body. | Bounds memory use per request (CWE-400). | not passed |
| `ENGINE_MODE` | enum | `auto` | `auto`, `simulated`, `ollama` | no | Built-in mode engine. | Irrelevant in gateway mode. | not passed |
| `OLLAMA_URL` | URL | empty | operator URL | no | Built-in mode Ollama. | Operator-set only (no SSRF). Not set in Compose: the web cannot reach any Ollama. | not passed |
| `SIM_SPEED` | number > 0 | `1` | | no | Simulated engine speed (tests). | none | not passed |
| `SIMULATED_PEERS` | bool | `true` | `false` disables | no | Demo peers in built-in mode. | Set `false` in production built-in mode. | not passed |
| `GATEWAY_URL` | URL | empty | operator URL | no | Gateway mode when set. | Operator-set only (no SSRF, CWE-918). Use `https://` off-host. | fixed `http://gateway:8080` |
| `GATEWAY_ADMIN_KEY` | **secret** | empty | gateway admin key | for per-user keys | Admin status/usage views; issues per-user gateway keys. | Server-side only, never sent to browsers. From a secrets manager. | `GATEWAY_ADMIN_KEY` |
| `GATEWAY_KEY_ISSUER_KEY` | **secret** | empty | Go gateway key of role `key_issuer` (also `GATEWAY_KEY_ISSUER_KEY_FILE`) | no | Issues and revokes per-user gateway keys instead of the admin key. Since 2026-12-26 it also reads the model list when neither `GATEWAY_API_KEY` nor `GATEWAY_ADMIN_KEY` is set (needs a gateway of the same day or later). | **Recommended**: that key can only create `user` keys and delete the ones it created, so the web server does not need `GATEWAY_ADMIN_KEY` for per-user keys (NIST AC-6). Without the admin key the admin status and usage views stay empty. | `WEB_GATEWAY_KEY_ISSUER_KEY` |
| `GATEWAY_API_KEY` | **secret** | empty | gateway `user` key | no | Shared service key: chat when per-user keys are off; model list. | Not needed with per-user keys (the admin key covers read-only calls). | `WEB_GATEWAY_API_KEY` |
| `GATEWAY_ROUTING_MODE` | enum | empty | `""`, `climb`, `tiered` | no | Sent as `X-P2P-Mode`. | none | not passed |
| `WEB_TRACING_SAMPLE` | number | `1` | `0` to `1`; anything else means `1` | no | Request tracing (2026-11-23): the share of chat completions sent to the gateway with the sampled flag set in their `traceparent` header. Every completion carries a fresh `traceparent` (CSPRNG ids, `src/lib/tracecontext.ts`) and its trace id is shown in the job's logs. Used only by a gateway with `GATEWAY_TRACING_TRUST_PARENT=true`; other gateways ignore the header. | none: ids are random, never copied from a browser (CWE-113, CWE-345) | not passed |
| `GATEWAY_PER_USER_KEYS` | enum | `auto` | `auto`, `true`, `false`; anything else = `true` | no | Per-user gateway keys ([features/per-user-gateway-keys.md](../features/per-user-gateway-keys.md)). | **`true` in production** (fail closed). `false` shares one key across all users. | `WEB_GATEWAY_PER_USER_KEYS` |
| `WEB_DATA_KEY` | **secret** | empty | base64 or base64url of exactly 32 random bytes; all-same bytes rejected | for per-user keys, MFA and account sign-in | Encrypts stored secrets (gateway keys, MFA seeds, account refresh tokens) with AES-256-GCM. | From a secrets manager; unique to this deployment; never committed. Changing it re-issues gateway keys. | `WEB_DATA_KEY` |
| `WEB_DATA_KEY_FILE` | path | empty | readable file with the key text | no | Same as `WEB_DATA_KEY`, read from a file (wins if both are set). | **Preferred**: a Docker/Kubernetes secret file, so the key is not in the process environment (`/proc/*/environ`, `docker inspect`). | not passed (mount a secret and set it) |
| `WEB_ACCOUNTS_HOME` | URL | empty | `https://host[:port][/path]`, no user info, query or fragment; `http://` only for `127.0.0.1` / `[::1]` | with the other three | Account service ("home") for "Sign in with a P2P-AI account" ([features/web-account-sign-in.md](../features/web-account-sign-in.md)). All four `WEB_ACCOUNTS_*` together or none; also needs `WEB_DATA_KEY`. | `https://` only (CWE-319); loopback http is **INSECURE — DEV ONLY**. The website talks to no other host for accounts (CWE-918). | `WEB_ACCOUNTS_HOME` |
| `WEB_ACCOUNTS_CLIENT_ID` | string | empty | 3-64 of `a-z0-9-` | with the other three | This website's id in the home's `ACCOUNTS_WEB_CLIENTS`. | Not a secret. Must not be a built-in native client id. | `WEB_ACCOUNTS_CLIENT_ID` |
| `WEB_ACCOUNTS_REDIRECT_URL` | URL | empty | this website's `https://` URL ending in `/api/auth/account/callback` (loopback http allowed) | with the other three | The callback; must equal the URL registered at the home exactly. | The home only sends codes to this exact URL (CWE-601). | `WEB_ACCOUNTS_REDIRECT_URL` |
| `WEB_ACCOUNTS_GATEWAY_ID` | string | empty | 3-128 of `a-z0-9._:-` | with the other three | The `GATEWAY_ID` of the gateway in `GATEWAY_URL`: the audience of the account users' chat tokens. | Must be that gateway's unique id; a shared id (such as the volunteer default) would make the tokens valid elsewhere. | `WEB_ACCOUNTS_GATEWAY_ID` |
| `MFA_REQUIRE_ADMIN` | bool | `false` | exactly `true` enables | no | Admin-only APIs refuse admins without MFA ([features/mfa.md](../features/mfa.md)). | **`true` in production** once the admins have enrolled (NIST IA-2(1)). | `WEB_MFA_REQUIRE_ADMIN` |
| `WEB_WEBAUTHN_ORIGIN` | URL | empty | the exact origin users open: `https://host[:port]`, no path, query or user info; `http://localhost[:port]` for local tests; no IP addresses | no | Turns on passkeys as a second factor ([features/mfa.md](../features/mfa.md#passkeys-webauthn-2026-12-07)); the RP ID is its host name. Empty = authenticator codes only. Invalid values stop the app at start. | **Set it in production** for a phishing-resistant second factor (NIST SP 800-63B). Fixed by the operator, never taken from the `Host` header (CWE-346). Not a secret. | `WEB_WEBAUTHN_ORIGIN` (`WEBSITE_WEBAUTHN_ORIGIN` in `compose.website.yml`) |
| `MFA_TOTP_ALGORITHM` | enum | `SHA1` | `SHA1`, `SHA256` | no | HMAC for new TOTP enrollments. | `SHA1` for app compatibility (HMAC-SHA-1 is still approved for HMAC, SP 800-131A); `SHA256` only if all users' apps support it. | not passed |
| `PASSWORD_HASH` | enum | `argon2id` (Node >= 24.7), else `scrypt` | `argon2id`, `scrypt`, `pbkdf2` | no | Scheme for new password hashes; old hashes are upgraded at sign-in ([features/password-hashing.md](../features/password-hashing.md)). | `argon2id`; `pbkdf2` (PBKDF2-HMAC-SHA256, 600 000 iterations) on FIPS 140-3 systems. | not passed |
| `SUPPORT_CONTACT` | URL | empty | `https:` or `mailto:`, at most 300 characters; anything else is ignored | no | Operator contact linked from the public `/support` page ([features/support-page.md](../features/support-page.md)). | Not a secret; it is public. The scheme allow-list keeps `javascript:` and similar out of the link (CWE-79). Use a role address, not a person's private email. | `WEB_SUPPORT_CONTACT` |
| `NEXT_OUTPUT_STANDALONE` | `1` | unset | `1` | build time only | Emit `.next/standalone` (the Dockerfile sets it). | Smaller runtime with no dev dependencies (CIS Docker 4.3). | n/a |
| `PORT`, `HOSTNAME` | | `3000`, `0.0.0.0` in the image | | no | Listen address of the standalone server. | Inside the container only; Compose publishes nothing for web except via ingress. | n/a |

Values that must come from a secrets manager or the environment and never from a committed file:
`ADMIN_PASSWORD`, `GATEWAY_ADMIN_KEY`, `GATEWAY_API_KEY`, `WEB_DATA_KEY` (or the file behind `WEB_DATA_KEY_FILE`).

## Annotated example (placeholders only)
```bash
NODE_ENV=production
DB_PATH=/data/p2p.db
# Gateway mode
GATEWAY_URL=https://gateway.internal.example:8443
GATEWAY_ADMIN_KEY=<from secrets manager>
GATEWAY_PER_USER_KEYS=true            # every user gets their own gateway key; refuse chat otherwise
MFA_REQUIRE_ADMIN=true                # after the admins have turned on two-factor authentication
SUPPORT_CONTACT=mailto:operators@example.org   # public, shown on /support
# Optional: Sign in with a P2P-AI account (all four or none; the home lists this exact callback)
WEB_ACCOUNTS_HOME=https://accounts.example.org
WEB_ACCOUNTS_CLIENT_ID=p2p-web
WEB_ACCOUNTS_REDIRECT_URL=https://app.example.org/api/auth/account/callback
WEB_ACCOUNTS_GATEWAY_ID=gw-example-1   # the GATEWAY_ID of GATEWAY_URL's gateway
WEB_DATA_KEY_FILE=/run/secrets/web_data_key   # file holds `openssl rand -base64 32` output
# Sessions and proxy
COOKIE_SECURE=true
SESSION_TTL_SEC=43200                 # 12 h
TRUST_PROXY=true                      # only because an HTTPS reverse proxy overwrites X-Forwarded-For
ALLOW_REGISTRATION=false
# First start only, then remove:
# ADMIN_EMAIL=ops@example.org
# ADMIN_PASSWORD=<from secrets manager, 12+ chars>
```

## Reloading
Restart the process (`docker compose up -d --no-deps web` after changing the environment). No key is
re-read at run time except the data key, which is cached while the environment values are unchanged.
