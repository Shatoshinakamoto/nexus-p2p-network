# Operator identity on gateway adverts, per-person caps and the rate-limit switch (NR-16, NR-17, NR-18)

Status: **built 2026-12-07, off by default.** Plan: [brainstorm/21](../brainstorm/21-public-gateway-identity-limits-and-master-hosting.md).
Requested by Pheonix on 2026-12-07.

## 1. Overview

Publicly listed gateways and Dev-Orchestrators can be required to name the **signed-in person who runs them** (a
universal account, ADR-030). A directory or the public master can then cap how many gateways and Dev-Orchestrators
**one person** lists at once, on top of the existing cap per **source address**. All of these limits sit behind one
on/off switch.

## 2. How it works

1. The operator signs in once with the desktop app or the p2pai CLI and asks for the scope **`operate`**. That
   sign-in must use a passkey or password plus TOTP; a password alone is refused. That scope
   is never part of a default sign-in, and a gateway token never carries it by default.
2. The refresh token goes into a 0600 file on the gateway machine (`GATEWAY_DISCOVERY_OPERATOR_REFRESH_FILE`).
3. Before each publish round, the gateway (`discovery_operator.go`) trades the refresh token at `<issuer>/token` for a
   5-minute access token. That token has scope `operate`, and its audience is the directories' audience. The gateway
   saves the rotated refresh token first, then sends the access token as `X-P2P-Operator` with the signed advert.
4. The directory (`decentralized/directory/src/operator.ts`, copied into the private master repository, `master/registry`) checks
   that token against the pinned account-service keys, then applies the per-person caps in `store.ts`. The token's
   subject is a **pairwise id** for the directory's audience, so the directory can count one person's gateways but
   cannot link them to that person's use of any gateway.

| Answer | Meaning |
|---|---|
| 401 `operator_required` | `DIRECTORY_OPERATOR=on` and no `X-P2P-Operator` header |
| 401 `operator_required` (Dev-Orchestrator) | a Dev-Orchestrator advert came without a valid operator, even with `DIRECTORY_OPERATOR=off` (ADR-039 M5; `DIRECTORY_ORCH_WITHOUT_OPERATOR=allow` lifts it, dev only) |
| 401 `operator_invalid` | the token is forged, expired, for another audience or issuer, lacks `operate`, or was already used here |
| 429 `operator_limit` | this person already holds `DIRECTORY_MAX_PER_OPERATOR` gateway ids |
| 429 `orchestrator_limit` | this person already holds `DIRECTORY_MAX_ORCH_PER_OPERATOR` Dev-Orchestrators |
| 429 `source_limit` | this address already holds `DIRECTORY_MAX_PER_SOURCE` gateway ids (existing) |

`GET /v1/adverts` also answers `operator_verified`: the advert ids published here with a valid operator token (never
the person's id). Nodes looking for a Dev-Orchestrator pick only those (ADR-039 M5,
[dev-orchestrator.md](dev-orchestrator.md) section 2.7).

A gateway that refreshes an advert it already holds is never refused by a cap it already fits. A gateway moved to
another account is charged to that account and released from the old one. Records release their counts when they
expire.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| One person lists many gateways or Dev-Orchestrators | per-person caps, plus the per-address cap | NIST SC-5, AC-7; CWE-770 |
| Forged token, algorithm confusion | EdDSA only, pinned keys chosen by kid, exact header, signature checked before the claims | CWE-347, CWE-327 |
| Replay of a captured token | issuer, audience, `operate` scope, lifetime at most 10 minutes, and one use per token id after a successful publish (bounded memory) | CWE-294, CWE-613 |
| Linking a person across services | pairwise subject per audience | CWE-359, NIST SP 800-63C |
| Token leak | never stored, listed or logged; the refresh token sits in a 0600 file | CWE-200, CWE-532, CWE-732 |
| Lost session after a refresh | the rotated refresh token is written (fsync, rename) before use; a failed write stops publishing | CWE-636 |
| Token sent to the wrong place | https issuer only, no user info or query; no redirects | CWE-319, CWE-601, CWE-918 |
| Limits switched off by accident | default `on`; a warning at start; the record cap, body cap and timeouts always stay on | NIST CM-6, CWE-400 |
| Oracle on token checks | one refusal code for every bad token | CWE-203 |

Formal compliance needs an assessment. This page records controls, not a certification.

## 4. How to use it

Account service (no new setting). Apps ask for `scope=... operate` when they sign a gateway in. With
`ACCOUNTS_AUDIENCES=hub`, the hub must list the directory audience.

Directory or master registry:

| Setting | Default | Allowed | Description |
|---|---|---|---|
| `DIRECTORY_OPERATOR` | `off` | `off`, `on` | require `X-P2P-Operator` on every publish |
| `DIRECTORY_OPERATOR_ISSUER` | none | up to 256 characters, no spaces | exact `iss` of the account service (needed when on) |
| `DIRECTORY_OPERATOR_AUDIENCE` | none | 3-128 of `a-z 0-9 . _ : -` | this directory's audience (needed when on) |
| `DIRECTORY_OPERATOR_KEYS` | none | 1-8 base64url 32-byte Ed25519 keys, comma-separated | the `x` values the account service's `GET /v1/keys` lists; pin two while rotating |
| `DIRECTORY_MAX_PER_OPERATOR` | 3 | 0-1000 (0 = off) | gateway ids one person holds |
| `DIRECTORY_MAX_ORCH_PER_OPERATOR` | 1 | 0-1000 (0 = off) | Dev-Orchestrators one person holds (ADR-039 O5) |
| `DIRECTORY_ORCH_WITHOUT_OPERATOR` | `refuse` | `refuse`, `allow` | ADR-039 M5: a Dev-Orchestrator advert needs a valid operator token. `allow` is **INSECURE, DEV ONLY** (no per-person cap applies to such hubs) |
| `DIRECTORY_RATE_LIMITS` | `on` | `on`, `off` | **switch** for the per-source token bucket and the per-source and per-person caps. `off` is **INSECURE, DEV ONLY / private networks** |

Gateway (and Dev-Orchestrator):

| Setting | Default | Description |
|---|---|---|
| `GATEWAY_DISCOVERY_OPERATOR` | `off` | `on` sends the operator token with each advert (needs `GATEWAY_DISCOVERY_ADVERTISE=on`) |
| `GATEWAY_DISCOVERY_OPERATOR_ISSUER` | none | account service issuer, https only |
| `GATEWAY_DISCOVERY_OPERATOR_CLIENT` | none | client id the operator signed in with (`p2p-desktop`, `p2pai-cli`, ...) |
| `GATEWAY_DISCOVERY_OPERATOR_AUDIENCE` | none | the directories' audience, for example `p2p-ai-directory` |
| `GATEWAY_DISCOVERY_OPERATOR_REFRESH_FILE` | none | 0600 file with the refresh token; rewritten on every rotation (the gateway needs write access to its folder) |

Example (placeholders):

```sh
# directory / master registry
DIRECTORY_OPERATOR=on
DIRECTORY_OPERATOR_ISSUER=https://accounts.example.org
DIRECTORY_OPERATOR_AUDIENCE=p2p-ai-directory
DIRECTORY_OPERATOR_KEYS=<x from https://accounts.example.org/v1/keys>
DIRECTORY_MAX_PER_SOURCE=5 DIRECTORY_MAX_PER_OPERATOR=3 DIRECTORY_MAX_ORCH_PER_OPERATOR=1 DIRECTORY_RATE_LIMITS=on
# gateway
GATEWAY_DISCOVERY_OPERATOR=on
GATEWAY_DISCOVERY_OPERATOR_ISSUER=https://accounts.example.org
GATEWAY_DISCOVERY_OPERATOR_CLIENT=p2pai-cli
GATEWAY_DISCOVERY_OPERATOR_AUDIENCE=p2p-ai-directory
GATEWAY_DISCOVERY_OPERATOR_REFRESH_FILE=/var/lib/p2p-gateway/operator.rt
```

The admin discovery status (`GET /v1/admin/discovery`) shows `operator: {on, audience, last_error}`. It never shows a
token.

### 4.1 Desktop app: "Sign this gateway in" (added 2026-12-07)

1. Setup (gateway or both role, with **Let nodes from the public network join**): fill in **Operator sign-in: account
   service** (`--operator-issuer`, https) and **Operator sign-in: directory audience** (`--operator-audience`). Setup
   writes `GATEWAY_DISCOVERY_OPERATOR=on`, `_ISSUER` and `_AUDIENCE` to `.env`; the volunteer compose file sets
   `_CLIENT=p2p-desktop` and `_REFRESH_FILE=/data/operator-refresh.token` (the gateway's own data volume).
2. Set up and Start. Until the gateway is signed in, its publish rounds are skipped (fail closed) and the Account page
   says so.
3. Account page, **Sign this gateway in**: the browser opens the account service with scope `operate` only. Sign in
   with a passkey, or password plus authenticator code (a password alone is refused).
4. The desktop app (`core/src/operator.rs`) hands the refresh token to the gateway's admin API,
   `PUT /v1/admin/discovery/operator`, over TLS to the stack's own CA, and forgets it. The gateway keeps it in the
   0600 file and rotates it on every round. The app never stores it (not even in the keychain) and never shows it.
5. **Sign the gateway out** calls `DELETE /v1/admin/discovery/operator`; the gateway's adverts stop naming you.

```sh
./setup.sh --role gateway --public-host gw.example.org --open-enrollment --advertise-to https://dir.example.org \
  --operator-issuer https://accounts.example.org --operator-audience p2p-ai-directory
```

### 4.2 Open federation hubs: a signed-in operator per member (added 2026-12-07)

An open hub (`GATEWAY_FEDERATION_HUB_OPEN=true`) lets any gateway join as a member at public trust, capped only by
`GATEWAY_FEDERATION_HUB_OPEN_MAX` in total. With `GATEWAY_FEDERATION_HUB_OPERATOR=on` every **open** hello must carry
`X-P2P-Operator`, an `operate` token for the hub's audience, and the hub caps member gateways **per person**
(`federation_hub_operator.go`). Members invited with an enrollment token are not affected.

How it works:

1. The member trades its operator refresh token (the same sign-in and file as discovery publishing; the desktop
   app's **Sign this gateway in** fills it) for a fresh token with audience `GATEWAY_FEDERATION_OPERATOR_AUDIENCE`
   before each hello. One signer per gateway serves both uses, so the rotating refresh token has one writer.
2. The hub checks the token offline: EdDSA signature against `GATEWAY_FEDERATION_HUB_OPERATOR_KEYS`, exact issuer and
   audience, lifetime at most 10 minutes, scope `operate`. Each token id is used once; the seen-list holds at most
   4096 unexpired ids and refuses new hellos when full instead of forgetting them (ADR-053).
3. The member record keeps the token's pairwise subject (`operator`, a pseudonym for the hub's audience). A person may
   hold at most `GATEWAY_FEDERATION_HUB_OPERATOR_MAX` (default 3) members that are not revoked; the check runs at hello
   and again under the lock at auth. A member bound to one person cannot be signed in by another. A member that joined
   before the switch was on is bound to the first person who signs it in.

| Hub setting | Default | Meaning |
|---|---|---|
| `GATEWAY_FEDERATION_HUB_OPERATOR` | `off` | `on` requires an operator on open hellos (needs `GATEWAY_FEDERATION_HUB=on`, `_HUB_OPEN=true`) |
| `GATEWAY_FEDERATION_HUB_OPERATOR_ISSUER` | | the account service's https issuer, compared exactly |
| `GATEWAY_FEDERATION_HUB_OPERATOR_AUDIENCE` | | the audience members ask for (3-128 of `a-z 0-9 . _ : -`, not the issuer) |
| `GATEWAY_FEDERATION_HUB_OPERATOR_KEYS` | | 1-8 pinned keys, base64url `x` of the issuer's `/v1/keys`, comma-separated (pin two during a rotation) |
| `GATEWAY_FEDERATION_HUB_OPERATOR_MAX` | `3` | open members per person, 1-100 |

| Member setting | Default | Meaning |
|---|---|---|
| `GATEWAY_FEDERATION_OPERATOR` | `off` | `on` sends the operator token on open hellos (needs `GATEWAY_FEDERATION_OPEN=true` and `GATEWAY_DISCOVERY_OPERATOR_ISSUER`, `_CLIENT`, `_REFRESH_FILE`) |
| `GATEWAY_FEDERATION_OPERATOR_AUDIENCE` | | the hub's audience |

Hub answers to an open hello: 401 `operator_required` (no header), 401 `unauthenticated` (bad, foreign, wrong-scope or
reused token; counts towards the address lockout), 403 `operator_limit` (person at the cap), 403 `permission_denied`
(member bound to another person), 503 `registry_full` (seen-list full; retry in 60 s). The member's admin status shows
`operator_sign_in` (no sign-in yet or the service refused), `operator_required` or `operator_limit`. When the
member's sign-in fails it sends no hello at all (fail closed).

Threats added: one person filling an open hub (per-person cap, CWE-770), a copied token (one use, CWE-294), member key
takeover (binding, CWE-639), a check-then-act race between two joins (re-check under the lock, CWE-367).

## 5. Dependencies

None added. The account service uses the Go standard library. The directory uses `node:crypto` (Ed25519 verify) and
`node:net`.

## 6. Limitations and known risks

* One person with many accounts still gets many sets of caps. Account sign-up has its own per-address limit, and
  `operate` needs a multi-factor sign-in (passkey, or password plus TOTP; added 2026-12-07, `HistoryTest/runs/2026-12-07_065101Z_accounts_258de49`).
* The desktop button "Sign this gateway in" exists since 2026-12-07 (section 4.1). Without the desktop app, the refresh
  token still comes from the CLI sign-in into the refresh file.
* A token can be used at each directory once. If a gateway retries a publish to the same directory within the same
  round, the retry is refused, and the next round fetches a fresh token.
* Open hub joins are checked since 2026-12-07 (section 4.2), opt-in on both sides. The hub counts per person among
  its own members only; a person can still run members at other hubs. The seen-list is in memory, so a hub restart
  forgets used token ids; they expire within 10 minutes and the per-person cap still applies.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Log `discovery: not published, operator sign-in: the account service refused the operator sign-in: invalid_grant` | the sign-in ended or was revoked; sign in again with scope `operate` and replace the refresh file |
| `... must not be readable by group or others` | `chmod 600` the refresh file |
| Directory answers 401 `operator_invalid` | check the issuer, audience and pinned keys match the account service (key rotation: pin both keys) |
| 429 `operator_limit` / `orchestrator_limit` | stop one of your other gateways or Dev-Orchestrators; its advert frees the place when it expires |

## 8. Test evidence

* `P2P-AI-Gateways/Go/internal/accounts/operate_test.go`: the scope is never a default, is refused at the service
  itself and without the grant, and writes the shared vector `decentralized/directory/tests/fixtures/operator-vector.json`.
* `decentralized/directory/tests/operator.test.ts`: 8 tests (ADR-039 M5 added the Dev-Orchestrator refusal and the verified list) covering the vector, forged and replayed tokens, caps, the switch and HTTP.
* `P2P-AI-Gateways/Go/internal/gateway/discovery_operator_test.go`: settings, rotation, fail-closed rounds, no tokens in logs.
* `discovery_operator_admin_test.go` (2026-12-07): admin-only store route, strict body, 0600 file, sign-out, no token in
  answers or logs; `P2P-AI-Desktop/core/src/operator.rs` unit tests (settings allow-list, JSON escaping, status parse,
  scope allow-list); `scripts/test_volunteer_join.py` operator flags. Runs: [2026-12-07_193222Z_gateway_6c644e1](../../HistoryTest/runs/2026-12-07_193222Z_gateway_6c644e1/RUN.md), [2026-12-07_193223Z_desktop_6c644e1](../../HistoryTest/runs/2026-12-07_193223Z_desktop_6c644e1/RUN.md), [2026-12-07_193303Z_volunteer_75e9657](../../HistoryTest/runs/2026-12-07_193303Z_volunteer_75e9657/RUN.md).
* `federation_hub_operator_test.go` (2026-12-07, section 4.2): settings, missing/forged/wrong-audience/wrong-scope/
  replayed tokens, per-person cap, takeover refusal, invited members unaffected, full seen-list refuses then prunes,
  and a real member gateway fetching its token from a TLS account service. Run: see `docs/CHANGELOG.md` (2026-12-07, B3b).
* Runs: see the HistoryTest folders named in `docs/CHANGELOG.md` (2026-12-07, NR-16..NR-18).
