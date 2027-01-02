# Remote control from a phone or browser (SHP-N9, first slice)

## 1. Overview

A person who started agent runs on a gateway can pair a phone (or any browser), see those runs, and approve or reject
the write calls that wait for them ([agent-runs.md](agent-runs.md#approvals)). Off by default:
`GATEWAY_REMOTE_CONTROL=true` (needs `GATEWAY_AGENT_RUNS=true`). The host side is
[`p2pai remote`](../commands/p2pai-remote.md).

**Not built yet:** push notifications (nothing is sent; the page checks every 3 seconds while it is open), free-text
questions from an agent (agent runs have no ask-the-person tool, so approvals are the only thing to answer), starting or
steering a run, its answer text and events, Autopilot missions, fleet machines, the web app and desktop app, and pairing
by QR code.

## 2. How it works

The gateway serves a small page at `/remote`. The phone has no API key.

```mermaid
sequenceDiagram
  participant H as Host (p2pai, API key)
  participant G as Gateway
  participant P as Phone browser
  H->>G: POST /v1/remote/pairings
  G-->>H: code (5 minutes, one use)
  H-->>P: the person types the code
  P->>G: POST /remote/api/claim
  G-->>P: session cookie, 6-digit number
  P->>G: POST /remote/api/confirm ("Pair this device")
  H->>G: confirm with the number read off the phone
  P->>G: GET /remote/api/state, POST /remote/api/decide
```

| Route | Who | What |
|---|---|---|
| `POST /v1/remote/pairings` | API key (user or admin) | Open a pairing: `pairing_id`, `code`, `expires_at` |
| `GET /v1/remote/pairings`, `GET /v1/remote/devices` | same key | Open pairings, paired devices |
| `POST /v1/remote/pairings/{id}/confirm` | same key | `{check, allow_publish?}` |
| `DELETE /v1/remote/pairings/{id}`, `DELETE /v1/remote/devices/{id}` | same key | Cancel or revoke |
| `GET /remote`, `/remote/remote.js`, `/remote/remote.css` | anyone | The page |
| `POST /remote/api/claim` | anyone with a code | `{code, device_name?}` |
| `POST /remote/api/confirm`, `forget`, `decide`, `GET state` | paired browser | Dual approval, unpair, answer, list |

`state` lists the key's 20 newest runs (state, model, step and tool-call counts) and, for a waiting run, the tool name,
access class and full arguments. `decide` takes `{run_id, approval_id, decision, arguments_sha256}` and follows the same
rules as the API: one decision, before expiry, approve only with the digest of the arguments shown.

## 3. How it is secure

Threats considered: a stranger guessing or shoulder-reading the code, a web page in the phone's browser forging
requests, a model putting markup into tool arguments, a lost phone, a stolen cookie, plain-HTTP sniffing.

| Control | Standard |
|---|---|
| Off by default; every route 404 when off | NIST CM-7, CWE-1188 |
| Both sides confirm; the host types the number the phone shows and no host call ever returns it | CWE-287 |
| Code: 8 characters from the system CSPRNG (about 39 bits), 5 minutes, one use; 5 wrong codes per address and 50 per gateway in 10 minutes, plus the address lock-out; 3 wrong numbers cancel the pairing | CWE-307, CWE-338, NIST AC-7 |
| Session: 32 random bytes in a `__Host-` cookie (HttpOnly, Secure, SameSite=Strict), only its SHA-256 kept; 30 days, 7 days unused | CWE-384, CWE-522, ASVS V3 |
| CSRF: same-origin `Origin`, JSON body, custom header, and the session's token once paired; no CORS | CWE-352 |
| CSP `default-src 'none'` with own script, style and fetch only; page writes text with `textContent` | CWE-79, CWE-1021 |
| The phone acts only on the pairing key's own runs; the key is looked up on every request | CWE-639, CWE-613 |
| **Deny by default:** the phone approves only built-in tools that write project files (no execution, no internet). Exec, internet, connector, tool-share and unknown tools, the ways to push code or open a pull request, need `allow_publish` from the host. Reject is always allowed | NIST AC-3, AC-6, OWASP LLM06 |
| Plain HTTP only from the gateway machine itself; otherwise TLS, or a trusted proxy that says `X-Forwarded-Proto: https` | CWE-319, CWE-348 |
| Audit lines for pairing, revoke, refused and recorded decisions; never codes, tokens or arguments | NIST AU-2, CWE-532 |

This does not make a system compliant with any framework; that needs an assessment.

## 4. How to use it

1. Start the gateway with `GATEWAY_AGENT_RUNS=true`, `GATEWAY_REMOTE_CONTROL=true` and HTTPS the phone trusts
   (`GATEWAY_TLS_CERT` / `GATEWAY_TLS_KEY`, or a TLS proxy listed in `GATEWAY_TRUSTED_PROXIES` that keeps the `Host`
   header and sends `X-Forwarded-Proto`).
2. On the host, with the same API key your runs use: `p2pai remote pair`.
3. On the phone open the printed `https://…/remote` address, type the code, press **Pair this device**.
4. On the host: `p2pai remote confirm rdv_… 123456` (the number on the phone). Add `--allow-publish` only if this phone
   should be able to approve commands, internet access and connector calls too.
5. Lost phone: `p2pai remote list`, then `p2pai remote revoke rdv_…`.

## 5. Dependencies

Go standard library and plain browser JavaScript. No new package; no third-party service or account. `govulncheck` on the
gateway package and the Go client (2027-01-02): no vulnerabilities found.

## 6. Limitations and known risks

- Pairings live in one gateway process: a restart unpairs every phone, and replicas behind a load balancer do not share
  them (use one replica or sticky routing).
- `allow_publish` is all or nothing. A connector read also needs it.
- A write to a project file can still change something that publishes later (a CI workflow, a hook). Read the arguments.
- Anyone who holds the unlocked phone can decide within its scope until it is revoked.
- Someone who floods wrong codes can block new pairings for up to 10 minutes. Paired phones keep working.
- The host needs the key the run was started with; an admin key cannot decide another key's approvals.
- Universal account sign-ins and master-signed grants cannot pair.
- The Docker Compose stack does not pass `GATEWAY_REMOTE_CONTROL` through yet.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `not found` on `/remote` | `GATEWAY_REMOTE_CONTROL` is off |
| `https_required` | Open the HTTPS address; plain HTTP works only on the gateway machine (`http://localhost`) |
| `csrf` | A proxy rewrites `Host`, or the page is open from another address |
| `bad_code` | Typed wrong, older than 5 minutes, or already used: run `pair` again |
| `outside_scope` | Decide on the host, or pair again with `--allow-publish` |
| Paired phone shows the code screen | Revoked, expired, 7 days unused, key deleted, or the gateway restarted |

## 8. Test evidence

Runs: [2027-01-02_121954Z_gateway_cc89d46](../../HistoryTest/runs/2027-01-02_121954Z_gateway_cc89d46/RUN.md), [2027-01-02_122424Z_client-go_cc89d46](../../HistoryTest/runs/2027-01-02_122424Z_client-go_cc89d46/RUN.md), [2027-01-02_122426Z_gateway_cc89d46](../../HistoryTest/runs/2027-01-02_122426Z_gateway_cc89d46/RUN.md), [2027-01-02_122545Z_remote-e2e_cc89d46](../../HistoryTest/runs/2027-01-02_122545Z_remote-e2e_cc89d46/RUN.md).
Verified: Go tests and one
run in headless Chrome on Linux over `http://localhost`. **Not verified:** a real phone, Safari or Firefox, HTTPS with a
real certificate, a TLS proxy, Redis shared state, Windows and macOS.
