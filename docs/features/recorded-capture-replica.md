# Recorded-capture replica and passive web checks (offline lab, B5)

Added 2026-12-12 as the first part of batch B5 of the tool-integrations plan. The idea of a "practice environment
from a recorded web app" comes from REA (morluto/rea, MIT). No REA code is used; this is our own Go implementation.

## 1. Overview

Dynamic lab tools (fingerprinting, header and cookie-flag checks, crawlers, fuzzers) need a running web app. The
offline security lab ([offline-security-lab.md](offline-security-lab.md)) has no network, and running the person's
real app inside it is a separate, heavier path (the target-app runner of the ARTEX engine, PR 720).

A **replica** is the lighter alternative:

1. The person opens their own app in a browser and saves what it loaded as a HAR file ("Save all as HAR with
   content").
2. The person uploads the file as a lab input.
3. The lab serves exactly what was recorded, from memory, on `127.0.0.1` only.

Nothing in the app is executed, and nothing leaves the lab. Requests the capture does not cover get a fixed 404.

What is built now:

- `internal/labreplica`: the HAR loader and the replay server.
- `p2plab replica`: serve or summarise a capture ([commands/p2plab.md](../commands/p2plab.md)).
- `scripts/lab_replica_e2e.py`: records a live app with a real browser, then replays it with no network.

Built with B5 part 2 (2026-12-12, PR 725; it did not need to wait for the ARTEX engine PR):

- A lab scan profiles `.har` inputs. The built-in **passive web checks** (`p2plab-web`, section 2.1) read every
  recording, and the lab starts the replica by itself on `127.0.0.1:<free port>` for the first recording.
- The replica is the `{url}` target of the dynamic catalogue tools, which keep their per-run approval
  (`approve_tools`, [offline-security-lab.md](offline-security-lab.md) section 2.2). Today that is WhatWeb.

## 2. How it works

```mermaid
flowchart LR
  B[Person's browser] -- "Save all as HAR" --> H[app.har]
  H -- lab input (file_id) --> L[Load: validate, keep one origin, drop credentials]
  L --> C[(Capture in memory)]
  C --> R[Replica on 127.0.0.1]
  T[Lab tools / browser in the lab] -- HTTP --> R
  R -- recorded answer or fixed 404 --> T
```

**Loading** (`har.go`, `Load`):

- Reads at most `--max-mb` (default 64 MiB) and decodes only the fields it needs. Request headers and request
  cookies are never decoded.
- Picks the origin: the `--origin` values, else the host of the first HTML page, else the most frequent host.
  Entries for every other host are dropped and counted.
- Keeps an entry when it has:
  - an http or https URL without user info;
  - a method that is an upper-case token;
  - a status from 200 to 599;
  - a path of at most 4096 bytes without CR, LF or NUL;
  - a body that decodes (plain text, or strict base64) within the body cap (4 MiB).
- Response headers: keeps only an allow-list of content and security headers:
  - Content-Type, Cache-Control, ETag, Location;
  - CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy;
  - COOP/COEP/CORP and CORS;
  - WWW-Authenticate, Server, X-Powered-By, Set-Cookie.
- Drops header names that are not RFC 9110 tokens, values with CR, LF or NUL, and HTTP/2 pseudo-headers.
- `Set-Cookie` values become `REDACTED`. The attributes (Path, HttpOnly, Secure, SameSite) are kept, because cookie
  flags are what scanners check.
- `Location` stays when it is relative. A same-origin absolute URL becomes a path, and any other host is dropped.

**Replaying** (`serve.go`):

- Matches the exact method, raw path, sorted query and request-body SHA-256 first, then the same without the body.
- When the same request was recorded several times, the answers play in recorded order and the last one repeats.
  So "list, create, list" replays the same way.
- HEAD answers like GET without a body.
- Everything else gets `404 not in the recorded capture`.
- Paths are matched exactly, so traversal probes such as `/a/../b` miss instead of being normalised into a hit.
- Every answer carries `X-P2P-Replica: 1`.

**Summary** (`Summary`, `p2plab replica --summary`): origins, entry count, and one row per method and path with
statuses, content type and query parameter names. It also lists what was dropped and why, and how many cookies were
redacted.

**In a lab scan** (`internal/lab/replica_run.go`, `lab.go`): the profiler finds up to 4 `.har` files (each within the
loader's size cap). The first by name is loaded and served on `127.0.0.1:0` in the `p2plab` process for the whole
scan and stopped before the report is written. The tool plan says "runs against the recorded-capture replica of
app.har on loopback (http://127.0.0.1:PORT/)". If the replica cannot start, the reason is a tool error and dynamic
tools stay off.

### 2.1 Passive web checks (`p2plab-web`)

Pure functions over the loaded recording (`internal/lab/webpassive.go`): nothing is sent and nothing runs, so they
need no approval and run in the static phase. Each rule becomes one finding with up to 5 example locations and a
count. Evidence holds methods, paths, header names, cookie names, flags and host names only.

| Rule | Severity | CWE | What it flags |
|---|---|---|---|
| `web-no-csp` | warning | CWE-693 | HTML page without Content-Security-Policy |
| `web-csp-unsafe-inline` | warning | CWE-693 | script-src (or default-src) allows `'unsafe-inline'` without a nonce or hash |
| `web-csp-unsafe-eval` | note | CWE-693 | CSP allows `'unsafe-eval'` |
| `web-csp-wildcard-script` | warning | CWE-693 | scripts from `*`, `http:`, `https:` or `data:` |
| `web-no-clickjacking-protection` | warning | CWE-1021 | HTML page with neither X-Frame-Options nor CSP frame-ancestors |
| `web-no-referrer-policy` | note | CWE-200 | HTML page without Referrer-Policy |
| `web-no-hsts` | warning | CWE-319 | HTTPS page without Strict-Transport-Security |
| `web-mixed-content` | warning | CWE-319 | HTTPS page referencing a plain-http resource (loopback hosts ignored) |
| `web-directory-listing` | warning | CWE-548 | an "Index of /" page |
| `web-no-nosniff` | note | CWE-693 | HTML, JavaScript or JSON without `X-Content-Type-Options: nosniff` |
| `web-version-disclosure` | note | CWE-200 | `Server` or `X-Powered-By` with a version number |
| `web-cookie-no-secure` | warning | CWE-614 | cookie set over HTTPS without Secure |
| `web-cookie-no-httponly` | warning | CWE-1004 | cookie without HttpOnly |
| `web-cookie-samesite` | note | CWE-1275 | cookie without SameSite=Lax/Strict (or None without Secure) |
| `web-cors-wildcard-credentials` | error | CWE-942 | `Access-Control-Allow-Origin: *` with credentials |
| `web-cors-null-origin` | warning | CWE-942 | `Access-Control-Allow-Origin: null` |
| `web-verbose-error` | warning | CWE-209 | a 5xx body with a stack trace or SQL error (the kind is reported, never the text) |
| `web-credential-in-url` | warning | CWE-598 | a credential-like query parameter name (token, api_key, password, ...); never its value |
| `web-sensitive-file` | warning | CWE-538 | `.git`, `.env`, `.htpasswd`, backups, database files, `phpinfo.php`, `server-status` and similar served with 2xx/3xx |

Expressions are RE2 (linear time); bodies are read up to 64 KiB per response.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The HAR holds the person's session cookies, bearer tokens or API keys | Request headers and cookies are never decoded. Response `Set-Cookie` values are replaced by `REDACTED`. The e2e test checks that a random cookie value recorded by a real browser appears nowhere in the replay or the summary. | CWE-522, CWE-532, CWE-200 |
| The replica is reachable from outside the lab | `LoopbackAddr` refuses every address that is not a loopback IP literal or `localhost`, before the file is read. In the lab the namespace has only `lo` anyway. | CWE-1327, NIST SC-7 |
| The lab impersonates third-party sites recorded in the capture | Only the chosen origin is replayed. Cross-origin `Location` headers are dropped. | CWE-346 |
| Header injection from a hand-edited HAR | Only token names and values without CR, LF or NUL; allow-listed headers only. A fuzz test checks every loaded header. | CWE-113, CWE-93 |
| Hostile or huge HAR files | Byte, entry, body, header and origin caps. Strict base64. Fixed-struct JSON decoding, with no generic deserialisation. Fixed error texts that never quote the file. | CWE-400, CWE-770, CWE-502, CWE-209 |
| A symlink in the workspace points the replica at another file | `--har` must be a regular file (`Lstat`). | CWE-59 |
| Tools send hostile requests to the replica | The replica only looks requests up in memory. It never forwards, fetches or runs anything. Request bodies are read up to 1 MiB for hashing. The server has header, read, write and idle timeouts. | CWE-918, CWE-400 |
| Summaries leak data to the model | Parameter names only; no values, no bodies. | CWE-200 |
| A runaway replica | `--max-wall-s` (default 1 hour, at most 24 hours), and SIGINT/SIGTERM stop it. In a lab scan it lives only as long as the scan. | CWE-400 |
| The passive checks put recorded values in the report | Evidence is built from names, paths and flags only; query values, cookie values and body text never reach a finding. A test checks that the fake values of the test recording appear in no finding or report file. | CWE-532, CWE-200 |
| A dynamic tool is pointed elsewhere | `{url}` is only ever the replica's `http://127.0.0.1:PORT/`; a static tool may not use `{url}`; dynamic tools need the owner's per-run approval. | NIST SC-7, AC-6 |

The replica serves recorded response bodies to tools inside the lab. A body can contain data the person recorded,
such as an access token in a JSON answer. That stays inside the lab, and the lab's reports go through the existing
redaction (`internal/lab/redact.go`). Record a test account, not a real one (section 6).

## 4. How to use it

1. Open your own app in Chrome, Edge or Firefox, open the developer tools' Network panel, tick "Preserve log", use
   the pages you want tested, then choose "Save all as HAR with content". Use a test account.
2. See what the capture covers:
   ```sh
   p2plab replica --har ./my-app.har --summary | jq '.origins, .dropped, .endpoints[].path'
   ```
3. Serve it on loopback (inside the lab, or on your own computer to try it):
   ```sh
   p2plab replica --har ./my-app.har --origin app.example:8443 --addr 127.0.0.1:18080 --max-wall-s 600
   # first line: {"listening":"http://127.0.0.1:18080","origins":["app.example:8443"],"entries":42}
   curl -si http://127.0.0.1:18080/ | head
   ```
4. In a lab, upload the `.har` as an input (`file_id`). The passive checks run by themselves. To also fingerprint
   the replica with WhatWeb, add `"approve_tools": ["whatweb"]` to `POST /v1/labs` (the gateway operator must allow
   it with `GATEWAY_OFFLINE_LAB_APPROVABLE=whatweb`):
   ```sh
   curl -s https://gateway.example/v1/labs -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
     -d '{"inputs":[{"name":"app.har","file_id":"file-..."}],"approve_tools":["whatweb"],
          "authorization":{"statement":"own_code","note":"recorded with a test account"}}'
   ```
   `p2plab plan` in a folder holding the `.har` shows what would run and why, without starting anything.

## 5. Dependencies

Go standard library only. The e2e script uses Python's standard library and the container's pre-installed Node
Playwright with Chromium (test only, not shipped). No new dependency was added, so no CVE lookup was needed.

## 6. Limitations and known risks

- **The replica answers only what was recorded.** Fuzzers and crawlers mostly see 404s for paths that were never
  visited, so it tests headers, cookies, recorded pages and recorded API answers, not server logic. Server-side
  flaws such as SQL injection need the real app (the ARTEX target-app runner) or a static scan.
- **No state.** A POST whose body was not recorded gets the recorded answer for that method and path. Recorded
  sequences replay in order.
- **Response bodies are replayed as recorded** and may hold data from the recording session. Use a test account.
- **WebSockets, server-sent events and HTTP/2 push** are not replayed.
- **One replica per lab:** only the first recording (by name) is served to dynamic tools; the passive checks read
  up to 4 recordings.
- **Passive checks see only what was recorded:** a header that the app sets on a page you did not visit is not
  checked. Missing headers on API responses (JSON) are only checked for `nosniff`.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `the replica listens on loopback only` (exit 2) | `--addr` was not 127.0.0.1, ::1 or localhost. |
| `the HAR path is not a regular file` | The path is missing, a folder or a link. Pass the file itself. |
| `the capture is larger than the limit` | Raise `--max-mb` (at most 256) or record fewer pages. |
| `the capture is not a HAR (JSON) file` | The file is not JSON, or is cut short. Save it again from the browser. |
| `the capture has no usable entry for the chosen origin` | `--origin` names a host that has nothing recorded, or every entry was dropped. Run `--summary` without `--origin` to see what is there. |
| Pages load but images are missing | The HAR was saved without content. Use "Save all as HAR **with content**". |

## 8. Test evidence

- `internal/labreplica` unit tests (7) and `FuzzLoad`; `cmd/p2plab` replica tests (3).
- `scripts/lab_replica_e2e.py` ([commands/lab-replica-e2e.md](../commands/lab-replica-e2e.md)): a live local app
  is recorded by Chromium, then replayed inside `unshare -rn` with only loopback up. The checks are:
  - the same title and the same JSON-driven list render;
  - the CSP is replayed;
  - the session cookie arrives as `REDACTED`;
  - an unknown path gets the replica's 404;
  - an outside address is unreachable;
  - the random cookie value appears nowhere.
- B5 part 2 (lab wiring, passive checks, WhatWeb against the replica): `internal/lab/b5_test.go`, including an
  end-to-end `p2plab scan` of a HAR target with an approved fake WhatWeb that fetches the replica, and the real
  WhatWeb 0.5.5 against the replica. Runs:
  [2026-12-12_192358Z_lab-b5_4dcc5c6](../../HistoryTest/runs/2026-12-12_192358Z_lab-b5_4dcc5c6/RUN.md) and, after a
  REA parser fix, [2026-12-12_192734Z_lab-b5_b0ab465](../../HistoryTest/runs/2026-12-12_192734Z_lab-b5_b0ab465/RUN.md)
  (pass: 92 passed, 0 failed, 5 skipped, the pre-existing platform skips).
- HistoryTest runs (commit 5ca5db5f, cloud):

| Run | What | Result |
|---|---|---|
| [2026-12-12_160104Z_labreplica_5ca5db5](../../HistoryTest/runs/2026-12-12_160104Z_labreplica_5ca5db5/RUN.md) | `go test` for `internal/labreplica`, `cmd/p2plab`, `internal/lab`, `internal/sandbox` | pass: 76 passed, 0 failed, 5 skipped (pre-existing platform skips) |
| [2026-12-12_160118Z_labreplica-fuzz_5ca5db5](../../HistoryTest/runs/2026-12-12_160118Z_labreplica-fuzz_5ca5db5/RUN.md) | `FuzzLoad`, 60 s | pass |
| [2026-12-12_160220Z_labreplica-e2e_5ca5db5](../../HistoryTest/runs/2026-12-12_160220Z_labreplica-e2e_5ca5db5/RUN.md) | `scripts/lab_replica_e2e.py`, real Chromium, replay in `unshare -rn` | pass: 12/12 checks |
