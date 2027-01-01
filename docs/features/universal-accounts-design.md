# Universal accounts on the gateway of gateways (design, ADR-030)

* **Status:** **Accepted 2026-11-17.** The maintainer took the recommended answer to every choice U1 to U6
  (section 9). Phase A1, the Go account service, is built: [account-service.md](account-service.md).
* **Requested by:** Pheonix (IDE plan thread, 2026-11-17): one sign-in for P2P-AI, the agentic IDE and TandemForge,
  kept on the gateway of gateways, with temporary copies on the gateways a user visits that sync back, and git-style
  history. First sketch: [restructure/agentic-ide-plan.md](../restructure/agentic-ide-plan.md) section 13.
* **Decision record:** [ADR-030](../DECISIONS.md) (accepted 2026-11-17).
* **Builds on:** [decentralized-accounts.md](decentralized-accounts.md) (email, password, TOTP on the TypeScript
  gateway), [federation-hub.md](federation-hub.md) (members, Ed25519 identities, signed commands, nested hubs),
  [per-user-gateway-keys.md](per-user-gateway-keys.md), [projects-and-workspaces.md](projects-and-workspaces.md),
  [workspace-snapshots.md](workspace-snapshots.md), [discovery-client-access.md](discovery-client-access.md).

## 1. Overview

Today every gateway has its own users. A person who uses three gateways has three keys (or three email accounts on
gateways that offer them), three sets of projects and three usage counters. The IDE (ADR-029 D4) and TandemForge
(client discovery, E2) work around this with "one key per gateway".

Universal accounts give a person **one account** that every participating gateway accepts:

* **One sign-in** in the web app, the IDE, TandemForge and the desktop app, with email + password + optional TOTP
  (the rules already in `decentralized/gateway/src/accounts.ts`).
* **A home** that keeps the account's truth: profile, devices, quotas, and project history as real git repositories.
* **Visited gateways keep only a temporary copy** of what the work there needs. Changes flow back to the home while
  the user works, the copy is unreadable once the session ends, and it is deleted on a timer even when the user never
  disconnects properly.
* **History**: every synced change is a commit; the user can browse and restore older versions.

Per-gateway keys keep working forever. Universal accounts are an **opt-in** for gateway operators and an extra
sign-in choice for users, never a requirement (CISA Secure by Design: no forced central dependency).

## 2. How it works

```mermaid
flowchart LR
  subgraph Apps
    IDE[IDE] ; TF[TandemForge] ; WEB[Web app] ; DESK[Desktop app]
  end
  subgraph Home["Home: account service (beside a federation hub)"]
    AS[Accounts, devices, sessions] ; GIT[(Project git repos, encrypted at rest)] ; Q[Account-wide quotas]
  end
  subgraph Visited["Visited gateway (member of the hub)"]
    V[Token check: audience = this gateway] ; C[(Temporary copy, encrypted, key in memory only)] ; N[Nodes]
  end
  Apps -- "1. sign in (OIDC code + PKCE)" --> AS
  AS -- "2. access token: 5 min, aud = gateway, pairwise subject" --> Apps
  Apps -- "3. request + token (+ copy key)" --> V
  V --> C --> N
  C -- "4. each change pushed within seconds" --> GIT
  V -- "5. usage report" --> Q
```

### 2.1 The home (U1, U2)

The **account service** is a small Go program (`cmd/p2p-accounts`, proposed) that runs beside a federation hub. The
hub that runs one announces it to its members in the signed member identity it already sends, so members learn the
service URL and its token-signing public key without extra configuration. Any operator may run an account service;
the public network's root hub runs the default one. An account's id is `acct_<26 base32>@<service id>`; a user can
move to another home with an export signed by the old one (section 2.6).

What the home keeps:

| Data | Where | Notes |
|---|---|---|
| Email, password hash, TOTP secret, name | accounts file, owner-only | Rules ported from `accounts.ts`: scrypt (PBKDF2-HMAC-SHA-256 option for FIPS), SP 800-63B lengths and block-list, lockout |
| Devices | per account | Each app install registers a P-256 public key; sign-in from a new device is shown on the others |
| Projects | one bare git repository per project | Encrypted at rest with AES-256-GCM under a key from the operator's KMS or a 0600 key file |
| Quotas and usage | per account | Monthly tokens, storage, projects; visited gateways report usage back |

### 2.2 Signing in to a gateway you visit (U3)

1. The app opens the home's sign-in page in the system browser (OAuth 2.0 for native apps, RFC 8252, loopback
   redirect, PKCE per RFC 7636). The web app uses the same flow with a normal redirect.
2. The home returns a **refresh token** (kept in the OS keychain by the IDE, TandemForge and the desktop app; an
   HttpOnly, Secure, SameSite=Strict cookie for the web app) and short **access tokens**.
3. An access token names **one gateway** as its audience, lives 5 minutes, carries scopes (`chat`, `projects:read`,
   `projects:write`, `missions`) and a **pairwise subject**: the same person looks like a different id to each
   gateway, so gateway operators cannot join their logs to track one user across the network (OIDC Core 8.1).
4. The gateway checks the signature against the home key it learned from the hub, the audience, the expiry and the
   scopes, then treats the request like one made with a user key: its own rate limits, caps and audit apply.
5. Revocation: tokens are short; on password change, device removal or account disable the home also pushes the
   account id to members through the hub heartbeat, and members drop matching sessions at once.

No gateway ever sees the password, the TOTP secret or a long-lived credential (CWE-522, SP 800-63B 7.1).

### 2.3 Temporary copies on a visited gateway (U4)

A gateway needs plain files only while it runs work on them (a mission, workspace tools on a node). So:

1. When the app opens a project on a visited gateway, it creates a random 256-bit **copy key** and sends it with the
   request over TLS. The gateway keeps it **in memory only**.
2. The gateway fetches the files it needs from the home (its own short token, audience = home, scope = that project)
   and stores the copy **encrypted with the copy key** (AES-256-GCM, NIST SP 800-38D, random 96-bit nonce per file).
3. Files are decrypted only into the working folder of the run that needs them, and that folder is removed when the
   run ends.
4. When the session ends, the gateway forgets the copy key. The stored copy is then unreadable even before it is
   deleted (crypto-shredding, NIST SP 800-88 cryptographic erase).
5. A purge timer deletes every copy after its time limit (default 24 hours, the same as the TandemForge gateway
   mission copies), whatever state the user is in.

**Public gateways** (trust `public`) get no stored copy unless the project's owner turns on the per-project switch,
off by default, the same rule as TandemForge's `gateway_missions_public` (client discovery decisions E4, D3).

### 2.4 Sync and conflicts (U5)

The copy is a git working clone. Each change a run makes is committed on a branch named for the visited gateway and
**pushed to the home within seconds**, not only at disconnect. A proper disconnect is just a final push plus the
key drop. If the gateway crashes or the network drops, at most the last few seconds of changes are lost, and nothing
waits on the user to come back.

The home fast-forwards the project's main branch when it can. When two gateways changed the same project, the
second push stays as its own branch (`visit/<gateway>/<time>`) and the user sees "2 versions to merge" in the app,
with the usual diff review. Nothing is ever overwritten silently.

### 2.5 History and quotas (U6)

Projects are real git repositories on the home, so history is commits: browse, diff, restore a file or a whole
version, and export with `git clone` over the home's HTTPS endpoint. Quotas per account: storage (default 1 GiB),
projects (default 50), history kept until the storage cap, then the oldest unreferenced objects are pruned after a
warning. Secret denylist and size caps from TandemForge's mission packing (C4 D1) apply on push.

### 2.6 Moving home, and the accounts that exist today

* **Move**: the old home signs an export (profile, devices, repositories); the new home imports it and the old home
  forwards sign-ins for 30 days. An account that the old home cannot sign for any more (a home that vanished) is
  restored from the user's own last clone in the IDE or TandemForge.
* **Existing accounts**: `DGW_ACCOUNTS` email accounts and P2P-Web accounts can be **linked** (the user signs in to
  both once). Per-gateway keys stay as they are.

### 2.7 Settings a gateway operator turns on (proposed names)

| Variable | Default | Effect |
|---|---|---|
| `GATEWAY_ACCOUNTS_ACCEPT` | `off` | `on`: accept universal account tokens from the home announced by the hub |
| `GATEWAY_ACCOUNTS_HOMES` | (from hub) | Extra pinned homes: `url\|ed25519-key` pairs, for gateways not in a hub |
| `GATEWAY_ACCOUNTS_COPY_DIR` | `<data>/account-copies` | Where encrypted copies live (owner-only) |
| `GATEWAY_ACCOUNTS_COPY_MAX_MB` | `2048` | Total size of all copies; oldest dropped first |
| `GATEWAY_ACCOUNTS_COPY_TTL_HOURS` | `24` | Purge timer per copy |
| `GATEWAY_ACCOUNTS_PUBLIC_COPIES` | `off` | `on`: allow copies for projects whose owner turned on the public switch |

These must appear in the desktop app's gateway setup with hover hints and in the volunteer setup's generated `.env`,
like every other setting (the maintainer noted on 2026-11-17 that settings the compose setups made automatically are
missing from the desktop app; new settings must not repeat that).

## 3. How it is secure (threat model, brief)

| Threat (STRIDE) | Control | Reference |
|---|---|---|
| Stolen token replayed at another gateway (Spoofing) | Audience = one gateway id, 5 min lifetime, signature checked against the hub-announced home key | RFC 9068, CWE-294, NIST IA-2, IA-5 |
| A gateway operator tracks users across gateways (Information disclosure) | Pairwise subject per gateway; usage reports carry the pairwise id | OIDC Core 8.1, NIST SP 800-63C, CWE-359 |
| A gateway operator reads a user's files (Information disclosure) | Copies encrypted with a copy key held in memory; plaintext only in a run's folder; public gateways get none by default | NIST SC-28, SP 800-38D, CWE-312 |
| A crashed gateway leaves files behind | Key lost with the process (copy unreadable); purge timer; size cap | NIST SP 800-88, MP-6, CWE-459 |
| Lost changes or silent overwrite (Tampering) | Continuous push; conflicts kept as branches; diff review before merge | NIST SI-7, CWE-362 |
| Password guessing at the home (Spoofing) | Lockout, per-IP limits, TOTP, the SP 800-63B rules already in `accounts.ts` | NIST AC-7, IA-2(1), CWE-307 |
| Password typed into a gateway's page (phishing by a visited gateway) | Sign-in happens only on the home's own page, opened by the app in the system browser; gateways never show a password field for universal accounts | RFC 8252, CWE-522, ASVS V2 |
| The home is a high-value target | Opt-in, any operator can run one, accounts can move; KMS-held storage key; admin routes behind the hub admin guard; audit log of every sign-in, device change and token issue (account id only) | NIST AC-6, AU-2, AU-3, SC-12, CWE-532 |
| A forged home key is pushed to members | Home key arrives inside the hub's Ed25519-signed member identity or is pinned by the operator | NIST SC-8, SC-13, CWE-345 |
| Secrets pushed into history | Secret denylist and size caps on push; history can be rewritten by the owner for a leaked secret | CWE-200, CWE-540 |
| Quota abuse with many accounts | Sign-up closed by default, per-IP limits, totals cap, per-gateway caps still apply | OWASP API6:2023, CWE-400 |

Algorithms: Ed25519 (FIPS 186-5) for token and export signatures, the key type the hub already uses; ES256 is
offered for FIPS-mode deployments whose validated module lacks EdDSA. AES-256-GCM for data at rest and copies.
TLS 1.2 minimum, 1.3 preferred. Post-quantum note: project history is long-lived, so the storage key wrap should move
to ML-KEM (FIPS 203) when Go's standard library module is validated; tokens are short-lived and need no change.

These are design controls, not a compliance assessment.

## 4. How to use it

Nothing to use yet. When built: a gateway operator sets `GATEWAY_ACCOUNTS_ACCEPT=on`; a user clicks **Sign in with a
P2P-AI account** in any app.

## 5. Dependencies (candidates, none added yet)

| Candidate | Purpose | Status |
|---|---|---|
| Go standard library (`crypto/ed25519`, `crypto/ecdsa`, `crypto/aes`, `crypto/cipher`) | Tokens, encryption | Built (used in `internal/accounts`; no new dependency) |
| System `git` binary, run with an argument list (no shell) | Home repositories | Planned (versus `go-git`, pure Go; to be CVE-checked when picked in phase A4) |
| A JWT / OIDC library | Token format | Deferred (avoided: tokens are a small fixed format we parse ourselves with strict checks; only if U3 later needs full OIDC) |

No live CVE check was run for this design because nothing is added. Each phase checks what it adds.

## 6. Limitations and known risks

* **Encryption at the home is the operator's, not the user's.** The home operator can read projects (like any
  gateway today). End-to-end encryption at the home would stop server-side merges; possible later as a per-project
  option where the IDE or TandemForge does the merge.
* **Plaintext during a run.** A visited gateway's nodes see the files a run needs; that is the same trust as a
  mission today, which is why public gateways get nothing by default.
* **A dead home.** If a home disappears, its accounts can sign in nowhere until restored elsewhere from a user's own
  clone. Mitigation: any operator can run a home, and the apps keep a local clone.
* **Go only at first.** The Python, Rust and TypeScript gateways accept universal accounts only after their ports
  (phase A7).

## 7. Troubleshooting

Not applicable until built.

## 8. Phases (after U1 to U6 are answered)

| Phase | What |
|---|---|
| A0 | This design and ADR-030 |
| A1 | **Built 2026-11-17** ([account-service.md](account-service.md)): account service (Go): accounts with the `accounts.ts` rules, devices, sign-in page, token issue, audit log |
| A2 | A2a **built 2026-11-17** ([gateway-universal-accounts.md](gateway-universal-accounts.md)): Go gateway accepts tokens (`GATEWAY_ACCOUNTS_ACCEPT`). A2b **built 2026-11-17** (same page, section 9): the hub announces the home key in a signed command, passes revocations on through heartbeats (4 s measured), and the home limits audiences to hub members (`ACCOUNTS_AUDIENCES=hub`) |
| A3 | Apps sign in: IDE first, then TandemForge, the web app, the desktop app; desktop app shows the new settings. **Web app built 2026-11-22** ([web-account-sign-in.md](web-account-sign-in.md)); the desktop app's Gateway settings page already shows `GATEWAY_ACCOUNTS_*`, and `setup.sh --accounts-homes` turns them on for a volunteer gateway. **Desktop app built 2026-11-23** ([desktop-account-sign-in.md](desktop-account-sign-in.md)). IDE and TandemForge sign-in still open |
| A4 | Home project repositories, history view, quotas *(Progress 2027-01-01: pure-code quota contract + unit tests in `P2P-AI-Gateways/Go/internal/acctcopy` (`acctcopy_test.go`) enforcing 1 GiB / 50-project defaults; bare git repos and history UI remain open)* |
| A5 | Temporary copies on visited gateways: copy key, continuous push, conflict branches, purge timer *(Progress 2027-01-01: pure-code admission/double-opt-in, crypto-shredding key-drop marker, TTL/LRU purge planner, and `visit/<gateway>/<time>` branch sanitizer + unit tests in `P2P-AI-Gateways/Go/internal/acctcopy` (`acctcopy_test.go`); encrypted git copy runtime wiring remains open)* |
| A6 | Link existing `DGW_ACCOUNTS` and P2P-Web accounts; move home |
| A7 | Other gateway languages; protocol vectors for tokens and copies |

## 9. Choices for the maintainer (answered 2026-11-17: the recommended option, A, for all six)

| # | Question | Options (recommended first) |
|---|---|---|
| U1 | Where does an account live? | **A. An account service beside a hub; any operator may run one; accounts can move.** B. One network-wide service only. C. Each gateway is home to its own users, linked to each other. |
| U2 | What is it written in? | **A. Go, beside the federation hub, gateways and missions.** B. Extend the TypeScript decentralized gateway's accounts. |
| U3 | How do apps sign in? | **A. Standard browser sign-in (OAuth for native apps + PKCE) and 5-minute tokens for one gateway.** B. Our own token format, like the hub's signed commands, with a key pasted in each app. |
| U4 | What does a visited gateway keep? | **A. An encrypted copy whose key is only in memory, gone at session end, purged after 24 h; public gateways none by default.** B. A plain copy deleted after 24 h. C. Nothing stored; every file fetched from the home on each request. |
| U5 | How do changes get back, and conflicts? | **A. Pushed within seconds; a conflict becomes a second version to merge with diff review.** B. Pushed at disconnect only; last write wins per file. C. Only one gateway may write a project at a time. |
| U6 | How is history kept? | **A. Real git repositories per project on the home, with quotas.** B. Extend the workspace snapshots format. |

## 10. Test evidence

Design only. Link check of the changed docs:
[HistoryTest/runs/2026-11-17_083725Z_docs_47622e7](../../HistoryTest/runs/2026-11-17_083725Z_docs_47622e7/RUN.md): 1,742 links checked, 0 missing.
