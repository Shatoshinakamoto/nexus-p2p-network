# Universal account sign-in at the Go gateway (ADR-030 phase A2a)

* **Status:** built 2026-11-17. Phases A2a (pinned homes) and A2b (section 9: the federation hub carries accounts) of
  [universal-accounts-design.md](universal-accounts-design.md). Phase A1, the account service, is
  [account-service.md](account-service.md).
* **Code:** `P2P-AI-Gateways/Go/internal/gateway/accounts_accept.go`, the `auth()` hook in `server.go`,
  `KeyStore.EnsureFromSecret` in `core.go`, and the settings in `config.go` and `admin_ui.go`. A2b:
  `federation_hub_accounts.go`, `acceptAccounts` in `federation_member.go`, and `internal/accounts/hub.go`.
* **Settings:** `GATEWAY_ACCOUNTS_ACCEPT`, `GATEWAY_ACCOUNTS_HOMES`, `GATEWAY_ACCOUNTS_KEY` (or `_FILE`), documented in
  [configuration/gateway-compose.md](../configuration/gateway-compose.md). They are in the gateway's settings schema, so
  the desktop app's **Gateway settings** page lists them with their help text. The secret is set as a file, like the
  other secrets.
* **A2b settings:** `GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME` and `GATEWAY_FEDERATION_HUB_ACCOUNTS_KEY` (or `_FILE`) on
  the hub; `ACCOUNTS_HUB_KEY_FILE` and `ACCOUNTS_AUDIENCES` on the account service
  ([commands/p2p-accounts.md](../commands/p2p-accounts.md)). A member needs no new setting.
* **Next, A3:** the apps sign in (the IDE first).

## 1. Overview

A person who has a universal account can now use any Go gateway that turned this on, with no per-gateway key. The app
asks the account service (the "home") for a 5-minute token for that gateway and sends it like an API key. The gateway
turns the account into its own ordinary **user key**. Rate limits, the monthly cap, usage, model scopes, trust levels
and project ownership therefore work exactly as for a key the operator issued. The operator also sees the key in the
Keys list (named `acct u_…`) and can cap or delete it.

## 2. How it works

```mermaid
sequenceDiagram
  participant App
  participant Home as Account service
  participant GW as Go gateway (GATEWAY_ID = gw-x)
  App->>Home: POST /token refresh_token, resource=gw-x
  Home-->>App: access token (aud gw-x, sub = pairwise id, 5 min)
  App->>GW: request, Authorization: Bearer <token>
  GW->>GW: not a gateway key? looks like a token? verify with the pinned home key
  GW->>GW: scope for this route? (chat / projects:read / projects:write / missions)
  GW->>GW: key secret = HMAC(GATEWAY_ACCOUNTS_KEY, home, sub) -> find or create the user key
  GW-->>App: the normal answer, counted on that key
```

| Route group | Scope needed |
|---|---|
| `POST /v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, `/api/chat`, `/api/generate`, `/api/embed`, `/api/embeddings`, `/api/show`; `GET /v1/models`, `/v1/models/{id}`, `/api/tags`, `/api/ps`, `/api/version`, `/v1/usage`, `/v1/toolkits`, `/v1/toolkits/stats`, `/v1/peers/capabilities`, `/v1/jobs/{id}` | `chat` |
| `GET`/`HEAD` on `/v1/projects…`, `/v1/sessions/…`, `/v1/files…`, `/v1/uploads…`, `/v1/artifacts…`, `/v1/jobs/{id}/files`, `/v1/exports`, `/v1/workspaces…` | `projects:read` |
| any other method on those | `projects:write` |
| `/v1/agents/runs…`, `/v1/agents/bundles`, `/v1/runs` | `missions` |
| everything else (admin, nodes, federation, reach, `/v1/status`, `/api/pull`, any new route) | refused: needs an API key |

Gateway keys are tried first; only a credential that is not a known key and has the token shape goes to the account
check. With `GATEWAY_ACCOUNTS_ACCEPT=off` (the default) nothing changes at all.

## 3. How it is secure

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| Forged token (Spoofing) | Ed25519 signature checked first against the operator-pinned key of each home; fixed header (no `alg:none`, no algorithm switch); closed claim set | CWE-347, NIST SC-13 |
| Token for another gateway replayed here | Audience must equal this `GATEWAY_ID`; start-up refuses `on` with the default id that many gateways share | CWE-294, RFC 9068 |
| Stolen token | 5-minute lifetime; issued-at not in the future; no lifetime over 10 minutes | CWE-613 |
| Account reaches admin or node routes (Elevation) | Route allow-list per scope; unlisted routes refuse account tokens, so a new route stays closed by default; account keys are always role `user` | NIST AC-3, AC-6, CWE-862, CWE-269 |
| Tracking one person across gateways | The home gives each gateway a different subject (pairwise); this gateway only sees its own | CWE-359 |
| Key secret leaks | Derived with HMAC-SHA-256 from a 32+ character secret that must differ from the admin key and enrollment token; it never leaves the gateway, and only its SHA-256 is stored | NIST SP 800-57, CWE-321, CWE-256 |
| Token guessing | Failed tokens count toward the per-IP lockout like failed keys | CWE-307, NIST AC-7 |
| Shared state down (replicas) | No key can be found or made: answer 503, never let the request through | CWE-636 |
| Plain-text tokens on the wire | Homes must be `https`, except a loopback home for development | CWE-319 |
| `GET /v1/sign-in` tells too much (Information disclosure) | Only public values: the gateway id, the addresses of the homes and the scopes. 404 while accounts are off; the per-IP limit applies | CWE-200, CWE-770 |

These are implemented controls, not a compliance assessment.

## 4. How to use it

1. Run an account service ([commands/p2p-accounts.md](../commands/p2p-accounts.md)) and read its public key:
   `curl -s https://accounts.example.org/v1/keys`. Take the `x` value.
2. On the gateway, set a unique id and the three settings (the secret as a file):

   ```dotenv
   GATEWAY_ID=gw-berlin-01
   GATEWAY_ACCOUNTS_ACCEPT=on
   GATEWAY_ACCOUNTS_HOMES=https://accounts.example.org|<x value from /v1/keys>
   GATEWAY_ACCOUNTS_KEY_FILE=/run/secrets/gateway_accounts_key   # 32+ random characters, chmod 600
   ```

3. Restart the gateway. An app that signed in at the home asks for a token with `resource=gw-berlin-01` and uses it
   as the Bearer credential. `scripts/gateway_accounts_e2e.py` does all of this on one machine.

4. With the volunteer setup (added 2026-11-22, ADR-030 A3), `setup.sh` does step 2 for you: pass a gateway id of your
   own and the homes, and it writes the settings and a new key file (`secrets/accounts_key`, kept across `--force`).
   The desktop app offers the same thing as **Account sign-in** under Your own gateway.

   ```sh
   ./setup.sh --gateway-id gw-berlin-01 --accounts-homes 'https://accounts.example.org|<x value from /v1/keys>'
   ```

   See [configuration/volunteer-compose.md](../configuration/volunteer-compose.md) "Account sign-in overlay".

5. An app finds out how to sign in from the gateway's address alone (added 2026-12-26, NSR-8). The route needs no key and
   answers 404 when this gateway takes no accounts:

   ```sh
   curl -s https://gateway.example.org/v1/sign-in
   # {"object":"sign_in","gateway_id":"gw-berlin-01","account_services":["https://accounts.example.org"],"scopes":[...]}
   ```

   The app then signs the person in at one of the `account_services` and asks for a token with
   `resource=<gateway_id>`. 9Router does this with its built-in client id `9router`.

## 5. Dependencies

No new module. The gateway imports the project's own `internal/accounts` package (Go standard library only). The Go
gateway module now pins `toolchain go1.27.4` in `go.mod`: Go 1.26.0 to 1.26.10 have standard library
vulnerabilities that reach the gateway (see the [security log](../SECURITY-LOG.md)). `govulncheck` with Go 1.27.4:
no vulnerabilities (2026-11-17).

## 6. Limitations and known risks

* **A home can sign in anyone it likes**, whether pinned by hand or announced by a hub you joined, so pin only services
  you trust and join only hubs you trust. An operator's pin for an issuer always wins over the hub's announcement.
* **Revocation reaches a gateway through its hub (section 9) or its own feed (section 10)**, within one heartbeat (5 s)
  or one poll (`GATEWAY_ACCOUNTS_FEED_POLL_SEC`, 30 s by default). A pinned home without a hub and without
  `GATEWAY_ACCOUNTS_FEED_KEY` still has no live revocation; tokens then run out within 5 minutes. An operator can always
  delete the `acct u_…` key at once; the next token makes a fresh key.
* **A stale feed refuses sign-ins** (503 `accounts_unavailable`) after `GATEWAY_ACCOUNTS_FEED_MAX_STALE_SEC` (600 s)
  without a good answer from the home. That is the fail-closed choice; `0` keeps accepting tokens while the home is down
  and accepts the risk that a revocation in that window is missed.
* **Changing `GATEWAY_ACCOUNTS_KEY`** gives every account a new key. Usage and projects stay with the old keys, which
  the operator can delete.
* **One signing key per home** in this phase; when a home rotates its key, update `GATEWAY_ACCOUNTS_HOMES`.
* **`GET /v1/sign-in` is what the gateway says about itself, not a proof.** A dishonest gateway could give the id of another
  gateway and so receive a token that works there for up to 5 minutes (CWE-441). An app has to show the gateway id and the
  account service to the person before it opens the sign-in, and should send its token only to the address it asked.
* Only the Go gateway accepts account tokens; it is the one supported gateway.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Start-up: `needs a unique GATEWAY_ID (not the default)` | Set `GATEWAY_ID` to a name only this gateway uses, and ask for tokens with that `resource` |
| Start-up: `the key for ... must be 32 bytes, base64url` | Copy the `x` value from the home's `/v1/keys` exactly |
| 404 `this gateway does not take account sign-ins` from `/v1/sign-in` | `GATEWAY_ACCOUNTS_ACCEPT` is off, or no home is known yet (none pinned and the hub has not answered). Use an API key, or set up section 4 |
| 401 `invalid or missing API key` with a token | The token expired, is for another `GATEWAY_ID`, or comes from a home that is not listed; get a new token for the right `resource` |
| 403 `the sign-in was not granted chat` | The app asked for fewer scopes; sign in again with the needed scope |
| 403 `this route needs an API key` | Account sign-ins cannot use admin, node or federation routes by design |
| 503 `account keys unavailable` | Redis (shared mode) is unreachable; fix it, the gateway fails closed |
| Hub status `accounts.last_error: account service answered 401` | `GATEWAY_FEDERATION_HUB_ACCOUNTS_KEY` differs from the service's `ACCOUNTS_HUB_KEY_FILE`; make them the same |
| Hub status `accounts.last_error: account service unreachable` | The service is down or the URL in `GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME` is wrong; until it is back, no new gateway tokens (with `ACCOUNTS_AUDIENCES=hub`) and no new revocations |
| `/token` answers 400 `invalid_target` "only issues tokens for gateways its hub lists" | The gateway is not an approved hub member with accounts on, or the hub has not synced since the service restarted (5 s) |
| Member's `accounts_audience` stays empty in the hub's member list | The member has `GATEWAY_ACCOUNTS_ACCEPT=off`, is not approved yet, or another member already holds that `GATEWAY_ID` (audit event `accounts_audience_refused`). A changed `GATEWAY_ID` binds after the operator approves the member again |

## 8. Test evidence

* Unit and attack tests (`TestAccount*` in `accounts_accept_test.go`) inside the full Go gateway module run: [first run, 2 schema tests failed and were fixed](../../HistoryTest/runs/2026-11-17_091233Z_gateway_7435590/RUN.md), [pass](../../HistoryTest/runs/2026-11-17_091524Z_gateway_babbfc1/RUN.md).
* Real gateway and real account service, 14 of 14: [run](../../HistoryTest/runs/2026-11-17_091705Z_accounts_babbfc1/RUN.md).
* `govulncheck` with the pinned toolchain, no vulnerabilities: [run](../../HistoryTest/runs/2026-11-17_091716Z_gateway_babbfc1/RUN.md).
* A2b: unit and attack tests (`TestHubAccounts*`, `TestMemberFedAccountsHostile`, `TestMemberAccountHomePinWins`,
  `internal/accounts` `TestHubAPI`, `TestHubConfig`) in the full module run: [pass](../../HistoryTest/runs/2026-11-17_125700Z_gateway_d17b0e0/RUN.md).
* A2b with real processes (account service, hub over HTTPS, member with no pinned home), 13 of 13; the revocation
  reached the member in 4.0 s: [run](../../HistoryTest/runs/2026-11-17_125905Z_accounts_d17b0e0/RUN.md). A2a script still 14 of 14: [run](../../HistoryTest/runs/2026-11-17_125924Z_accounts_d17b0e0/RUN.md); account service smoke
  25 of 25: [run](../../HistoryTest/runs/2026-11-17_125927Z_accounts_d17b0e0/RUN.md).
* `go vet` and `govulncheck` after A2b, no vulnerabilities: [run](../../HistoryTest/runs/2026-11-17_125936Z_gateway_d17b0e0/RUN.md).
* After merging main (request tracing): full module [pass](../../HistoryTest/runs/2026-11-17_130249Z_gateway_4cfc1f1/RUN.md), hub e2e 13 of 13 [run](../../HistoryTest/runs/2026-11-17_130439Z_accounts_4cfc1f1/RUN.md).

## 9. Phase A2b: the federation hub carries accounts

A hub that runs beside an account service now does three things for its members, so a member gateway accepts sign-ins
with only `GATEWAY_ACCOUNTS_ACCEPT=on` and its accounts key, and no `GATEWAY_ACCOUNTS_HOMES` entry.

```mermaid
sequenceDiagram
  participant M as Member gateway (GATEWAY_ID = gw-x)
  participant H as Federation hub
  participant A as Account service (beside the hub)
  M->>H: heartbeat, capacity record {accounts_audience: gw-x}
  H->>H: approved? id free and not the hub's own? bind gw-x to this member
  H-->>M: signed fed_accounts {home: {issuer, key}, revoked: []}
  loop every 5 s
    H->>A: PUT /v1/hub/audiences [gw-x, ... , hub id] (hub key)
    H->>A: GET /v1/hub/revocations?since=t (hub key)
    A-->>H: [(gw-x, pairwise sub, at)]
  end
  H-->>M: next heartbeat: signed fed_accounts {home, revoked: [{sub, at}]}
  M->>M: refuse tokens of sub issued at or before at
```

1. **Announce.** The hub's hello lists the `accounts_v1` feature. A member that accepts sign-ins then adds
   `accounts_audience` (its `GATEWAY_ID`) to its capacity record. Once the member is approved, the hub binds that id to it
   and sends a signed `fed_accounts` command with the home's URL and Ed25519 key. The member checks the home like a
   `GATEWAY_ACCOUNTS_HOMES` entry and trusts it from then on (until it restarts; the hub sends it again on every new
   session).
2. **List.** Every 5 seconds the hub sends the account service the ids of its approved, bound members, plus its own id
   when the hub accepts sign-ins itself. With `ACCOUNTS_AUDIENCES=hub` the service issues gateway tokens only for those
   ids. It issues none at all until the first list arrives after a restart (fail closed).
3. **Revoke.** In the same sync the hub reads revocations (account disabled, deleted or password changed). The service
   answers with one `(gateway id, pairwise subject, time)` triple per listed gateway, so a member only ever sees its own
   subject for the account. The hub queues them for each member's next heartbeat (5 s), and applies its own at once. A
   member refuses any token of that subject issued at or before that time and keeps the entry for 11 minutes, longer
   than any token it accepts. Measured with real processes: 4 seconds from disable to refusal.

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| A forged home is pushed to members (Spoofing) | The home arrives only in a hub-signed `fed_accounts` command (Ed25519, 120 s lifetime, replay cache), verified with the hub key the member pinned; checked again like a pinned home (https, 32-byte key); an operator pin for the same issuer wins | NIST SC-8, SC-13, CWE-345 |
| A member collects another gateway's revocations (Information disclosure) | Audience bound per member, unique, never the hub's own id, fixed while approved (only a new approval frees it); pairwise subjects per gateway; account ids never leave the service | CWE-359, NIST AC-4 |
| Tokens minted for gateways outside the hub | `ACCOUNTS_AUDIENCES=hub`: only listed ids, checked before a refresh token rotates; nothing before the first list | NIST AC-3, CWE-636 |
| Hub key misuse | Separate 32+ character secret, from a 0600 file at the service and a secret file at the hub, different from every other key; it can only list ids and read revocations; constant-time check; failures rate limited; never logged or shown | NIST SP 800-57, AC-6, CWE-208, CWE-307, CWE-321, CWE-532 |
| Flooding (Denial of service) | At most 256 ids, 4096 triples per answer, 256 revocations per command, 1024 waiting per member, 8192 remembered per gateway; 4 MiB answer cap; 10 s timeout; no redirects | CWE-400, CWE-770, CWE-601 |
| Plain-text hub traffic | Service URL https (loopback http only for development); TLS 1.2 minimum; the member link is HTTPS only | CWE-319, NIST SC-8 |

**How to use it.** On the account service, write a 32+ character hub key to a 0600 file and start it with
`ACCOUNTS_HUB_KEY_FILE=/run/secrets/accounts_hub_key ACCOUNTS_AUDIENCES=hub`. On the hub:

```dotenv
GATEWAY_FEDERATION_HUB=on
GATEWAY_FEDERATION_HUB_ACCOUNTS_HOME=https://accounts.example.org|<x value from /v1/keys>
GATEWAY_FEDERATION_HUB_ACCOUNTS_KEY_FILE=/run/secrets/accounts_hub_key   # the same key
# optional: the hub accepts sign-ins itself too
GATEWAY_ACCOUNTS_ACCEPT=on
GATEWAY_ACCOUNTS_KEY_FILE=/run/secrets/gateway_accounts_key
```

On each member: `GATEWAY_ID=<unique id>`, `GATEWAY_ACCOUNTS_ACCEPT=on` and `GATEWAY_ACCOUNTS_KEY_FILE`. Approve the
member at the hub; its id appears as `accounts_audience` in `GET /v1/admin/federation/members`, and
`GET /v1/admin/federation/hub` shows `accounts.last_sync`. `scripts/hub_accounts_e2e.py`
([command](../commands/hub-accounts-e2e.md)) runs all three on one machine.

## 10. PRC-B-39: one ended session, and revocations without a hub

Two gaps closed on 2026-12-12 (P2P-AI roadmap PRC-B-39):

1. **Signing out one app revokes that app's tokens only.** Gateway tokens now carry a pairwise session id
   `sid` = `s_` + 26 base32 characters of HMAC-SHA-256(pairwise key, session id, gateway id), so two gateways cannot
   link the same session and no real session id leaves the service. Every way a session ends (sign-out, the person
   ending it on the account page, refresh-token reuse detection, the per-account session cap) records a session
   revocation. Gateways refuse tokens of that `(sub, sid)` issued at or before that time; the account's other sessions
   keep working. Whole-account revocations (disable, delete, password change) work as before.
2. **A gateway that pins its home without a hub gets revocations too.** The account service offers
   `GET /v1/revocations?since=<unix>` to gateways that hold a feed key; the gateway polls it.

```mermaid
sequenceDiagram
  participant G as Gateway (GATEWAY_ID = gw-x, pinned home)
  participant A as Account service
  loop every GATEWAY_ACCOUNTS_FEED_POLL_SEC (30 s)
    G->>A: GET /v1/revocations?since=t  (Bearer: gw-x feed key)
    A-->>G: {now, aud: gw-x, revocations: [{sub, sid?, at}], more}
    G->>G: apply, remember last good answer
  end
  Note over G: no good answer for MAX_STALE_SEC: refuse this home's tokens (503)
```

Inside a hub, session revocations travel in a separate hub-signed command `fed_acct_sessions`
(`{issuer, revoked: [{sub, sid, at}]}`), so members that do not know it yet refuse only that command and keep
taking `fed_accounts`.

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| A signed-out device's token keeps working (Elevation) | Session revocation per pairwise `sid`, carried by hub or feed | NIST AC-12, IA-11, ASVS V3.3 |
| Linking one person's sessions across gateways (Information disclosure) | `sid` and `sub` are pairwise per gateway; the feed answers only the key's own gateway | CWE-359, NIST AC-4 |
| A feed key is guessed or reused (Spoofing) | One 32+ character key per gateway; the service stores only SHA-256 digests in a 0600 file, compares every entry in constant time, rate limits failures (`feed_refused` audit); the key differs from the admin, hub, accounts and enroll keys | CWE-208, CWE-256, CWE-307, CWE-321, NIST SP 800-57 |
| The home is cut off so revocations stop (Denial of service used as bypass) | Fail closed: tokens of a pinned home whose feed has had no good answer for `GATEWAY_ACCOUNTS_FEED_MAX_STALE_SEC` are refused with 503 | CWE-636, NIST SI-17 |
| A hostile home or hub answer (Tampering) | Feed over https (loopback http for development), TLS 1.2+, no redirects, 10 s timeout, 4 MiB cap, at most 16 pages a poll; only own-audience entries with valid `u_`/`s_` ids and times within the last day; `fed_acct_sessions` exactly `{issuer, revoked}`, issuer must be an accepted home, at most 256 entries of exactly `{sub, sid, at}` | CWE-20, CWE-345, CWE-400, CWE-601, CWE-770 |

**How to use it.** On the account service, for each gateway make a 32+ character key, and write its SHA-256 to an
owner-only file:

```bash
set -euo pipefail
key="$(openssl rand -base64 48 | tr -d '\n')"           # give this to the gateway operator over a safe channel
printf '%s %s\n' gw-x "$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)" >> /etc/p2p-accounts/feed-keys
chmod 600 /etc/p2p-accounts/feed-keys
# start the service with ACCOUNTS_GATEWAY_FEED_KEYS_FILE=/etc/p2p-accounts/feed-keys
```

On the gateway (`GATEWAY_ID=gw-x`, its home in `GATEWAY_ACCOUNTS_HOMES`):

```dotenv
GATEWAY_ACCOUNTS_FEED_KEY_FILE=/run/secrets/accounts_feed_key   # the key itself
GATEWAY_ACCOUNTS_FEED_POLL_SEC=30          # 5..600
GATEWAY_ACCOUNTS_FEED_MAX_STALE_SEC=600    # 60..86400, or 0 = never refuse for staleness
```

`GET /v1/admin/accounts/feed` (admin key) shows per home the last good sync, the last error and how many revocations
were applied.

| Symptom | Cause and fix |
|---|---|
| 503 `accounts_unavailable` with a valid token | The feed has had no good answer for the stale limit; see `/v1/admin/accounts/feed` `last_error` |
| `last_error: account service answered 401` | The key's digest is missing from `ACCOUNTS_GATEWAY_FEED_KEYS_FILE`, or listed under another gateway id |
| Start-up: `GATEWAY_ACCOUNTS_FEED_KEY needs ...` | The feed needs `GATEWAY_ACCOUNTS_ACCEPT=on`, at least one pinned home, a 32+ character key different from the other keys |
| Account service start-up: `a feed key must differ from the admin and hub keys` | Use a new key for each gateway |

Test evidence: [full gateway module, first run failed one stale test expectation](../../HistoryTest/runs/2026-12-12_133847Z_gateway_c6873cf/RUN.md),
[pass after the fix](../../HistoryTest/runs/2026-12-12_134201Z_gateway_7497182/RUN.md),
[race detector](../../HistoryTest/runs/2026-12-12_134438Z_gateway-race_7497182/RUN.md). Tests:
`internal/accounts/session_revoke_test.go`, `internal/gateway/accounts_feed_test.go`.
