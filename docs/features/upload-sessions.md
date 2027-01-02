# Resumable upload sessions, quarantine and downloads (Go gateway)

Code: `P2P-AI-Gateways/Go/internal/uploads/` (session manager, type policy, the Office and OpenDocument check in
`documents.go`, clamd client) and `P2P-AI-Gateways/Go/internal/gateway/uploads_api.go` (routes, scan queue), `attachments.go` and
`attachments_api.go` (file states, hardened download). Design context:
[files-workspaces-agents-mcp-design.md](files-workspaces-agents-mcp-design.md), slice A.

## 1. Overview

Before this change the gateway accepted files only as one multipart request of at most
`GATEWAY_MAX_ATTACHMENT_BYTES` (8 MiB), held in memory, with no type checking, no quotas and no
way to resume. Upload sessions add:

- large files (default up to 1 GiB) sent in fixed-size parts that can be retried and sent in any order;
- a SHA-256 for every part and for the whole file;
- per-key and gateway-wide byte quotas and a cap on open sessions;
- a file-type allow-list checked against the actual content, for both upload routes;
- quarantine: with a ClamAV scanner configured, files are only served after a clean scan;
- downloads with `Range`, `HEAD`, `ETag` and conditional requests, so clients can resume downloads too.

## 2. How it works

```mermaid
sequenceDiagram
    participant C as Client
    participant G as Gateway (/v1/uploads)
    participant M as Upload manager (staging dir)
    participant S as Attachment store
    participant V as clamd (optional)
    C->>G: POST /v1/uploads {filename, bytes, sha256}
    G->>M: Create (quota, type by name)
    G-->>C: 201 {id, part_size, part_count}
    loop each part, any order, retries allowed
        C->>G: PUT /v1/uploads/{id}/parts/{n} + X-Content-SHA256
        G->>M: stream exactly part_size bytes, verify digest
    end
    C->>G: POST /v1/uploads/{id}/complete
    G->>M: assemble, verify size + SHA-256, sniff type
    M->>S: rename assembled file into the store
    G-->>C: 200 {status: completed, file_id, file{state, scan_status}}
    S-->>V: quarantined file scanned in the background
    V-->>S: clean -> available / infected -> rejected (bytes deleted)
```

### Routes (all need `Authorization: Bearer <api key>`)

| Method | Path | Body / headers | Success | Purpose |
|---|---|---|---|---|
| `POST` | `/v1/uploads` | JSON `filename` (required), `bytes` (integer, 1..max), `sha256` (64 hex), `purpose` (default `chat_input`), `session_id` (optional) | 201 session | Open a session |
| `GET` | `/v1/uploads/{id}` | none | 200 session | Received parts, expiry, state |
| `PUT` | `/v1/uploads/{id}/parts/{n}` | raw bytes, exactly the expected size; header `X-Content-SHA256` | 200 session | Upload part `n` (1-based) |
| `POST` | `/v1/uploads/{id}/complete` | none | 200 session with `file` | Verify and store; idempotent |
| `DELETE` | `/v1/uploads/{id}` | none | 200 | Abort and delete staged data |
| `POST` | `/v1/files` | multipart field `file` | 201 file | Small files in one request, type-checked and counted against the quota ([section 9](#9-files-in-one-request)) |
| `GET`, `HEAD` | `/v1/files/{id}/content` | optional `Range`, `If-None-Match`, `If-Range`, `If-Modified-Since` | 200, 206, 304, 416 | Download |

Part `n` must be exactly `part_size` bytes, except the last, which is `bytes - (part_count - 1) * part_size`.

Session object: `id`, `object: "upload"`, `filename` (sanitized), `purpose`, `bytes`, `sha256`, `part_size`,
`part_count`, `parts` (`[{part, bytes, sha256}]`), `bytes_received`, `status` (`open`, `completing`,
`completed`, `failed`), `created_at`, `expires_at`, and when set `session_id`, `file_id`, `error`.

File objects gain `state` (`available`, `quarantined`, `rejected`) and `scan_status` (`not_scanned`, `pending`,
`clean`, `infected`, `error`). Files stored before this change report `available` / `not_scanned`.

### Errors

| Status | `code` | When |
|---|---|---|
| 400 | `invalid_request` | Bad JSON, name, size, digest format, purpose, session id, part number, or a part shorter than expected |
| 401 | `unauthenticated` | Missing or wrong key |
| 404 | `not_found` | Unknown, expired or another key's session or file |
| 409 | `upload_incomplete` | Complete before every part arrived |
| 409 | `conflict` | A part already stored with a different digest, or completing a failed session |
| 409 | `busy` | A part write or completion is in progress (`Retry-After: 1`) |
| 409 | `attachment_not_ready` | Download or chat use of a quarantined or rejected file |
| 413 | `too_large` | File over the limit, or a body over its expected size |
| 415 | `unsupported_media_type` | Extension not allowed, or content does not match it |
| 422 | `checksum_mismatch` | Part digest wrong (retry the part), or whole-file digest wrong (session becomes `failed`) |
| 429 | `quota_exceeded` / `rate_limit_exceeded` | Byte quota, open-session cap, or key rate limit |
| 429 | `concurrency_limit` | `POST /v1/files` only: this key already sends 8 files at once (`Retry-After: 2`) |
| 503 | `overloaded` | `POST /v1/files` only: the gateway receives as many files as it may at once, or cannot write to its staging folder |

### Storage layout

```text
$GATEWAY_ATTACHMENT_DIR/
  index.json                 file records (0600)
  <file id>                  file content (0600), id = 32 random hex characters
  staging/                   GATEWAY_UPLOAD_DIR default (0700)
    sessions.json            upload session index (0600)
    <session id>/<n>.part    received parts (0600)
    <session id>.assemble    only during completion
    file-*.tmp               a file of POST /v1/files while it arrives (0600)
    artifact-*.tmp, export-*.tmp, node-delta-*   files the gateway itself is building (0600)
```

Expired sessions are swept every minute. At start the gateway removes staging directories and assembly files
that no open session owns, and a session interrupted during completion goes back to `open`. Files with one of the
temporary names above that are older than an hour were left by a gateway that stopped in the middle; they are removed
at start and every 30 minutes.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Reading or changing another key's uploads or files | Owner check on every call; foreign ids answer 404 like missing ones | OWASP API1:2023, CWE-639, NIST AC-3 |
| Path traversal through names | Names are sanitized metadata; storage names are random ids and integers; ids are matched against `^[0-9a-f]{32}$` before use | CWE-22 |
| Disk or memory exhaustion | Server-chosen part size, exact part sizes, `MaxBytesReader`, part-count cap, per-key quota (stored + reserved), gateway staging quota, open-session cap, session TTL, streaming (no whole-file buffering) | CWE-400, CWE-770, NIST SC-5, OWASP API4:2023 |
| Truncated or corrupted data | Required SHA-256 per part and for the file, computed from the bytes read back from disk | NIST SI-7 |
| Conflicting or racing writes | Parts written to private temp files, renamed under a lock only if no part exists; different digest = 409; completion refused while a part is in flight | CWE-367 |
| Disguised or active content | Extension allow-list bound to content sniffing; no HTML/SVG/XML and no macro-enabled Office formats; Office and OpenDocument files are checked whole (see below); downloads always `attachment`, `nosniff`, `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; sandbox` | CWE-434, CWE-79, CWE-829, OWASP ASVS V12.1, V12.2, V12.5 |
| Malware | Optional clamd scan; quarantined and rejected files are never served or sent to nodes; scanner errors keep files quarantined; infected bytes deleted (the scanned file is closed before the deletion, which Windows needs; fixed 2026-11-09) | NIST SI-3, CWE-636, CWE-459 |
| Leaking internals | Fixed error strings; no paths, owner ids or OS errors in responses | CWE-209 |
| Audit | Completion rejections, scan failures and infected files logged by id (never names or content); signature names sanitized | NIST AU-2, AU-3, CWE-117, CWE-532 |
| Crash during upload | Atomic index writes; orphan cleanup at start; corrupt index stops the gateway instead of starting empty | CWE-636 |

### Office and OpenDocument files

`.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods` and `.odp` are ZIP archives, so sniffing only proves "a ZIP". The gateway
checks the whole file before it stores one, on every route that stores files (upload sessions, `POST /v1/files`,
generated artifacts and node workspace deltas), in `internal/uploads/documents.go`:

| Check | Refused when | Reference |
|---|---|---|
| Archive structure | The End Of Central Directory record does not end the file (appended data, a ZIP polyglot); more than 10000 entries; a ZIP-encrypted entry; a method other than stored or deflated; an absolute, `..`, backslash, `:` or control-character name; two names equal without regard to case | CWE-434, CWE-436, CWE-22 |
| The type fits the extension | OOXML: no `[Content_Types].xml`, no main part (`word/document.xml`, `xl/workbook.xml`, `ppt/presentation.xml`), or the main part not declared with the macro-free document type of the extension (a template, a macro-enabled file or another type renamed). OpenDocument: the first entry is not a stored `mimetype` holding the type of the extension, or `content.xml` or `META-INF/manifest.xml` is missing | CWE-434 |
| Macros and controls | A VBA project (`vbaProject*`, `vbaData.xml`), a macro-enabled, VBA or ActiveX content type, an `activeX/` part, an OpenDocument `Basic/` or `Scripts/` library | CWE-829, OWASP ASVS V12.2 |
| Embedded programs | An OLE object (`embeddings/*.bin`), which can wrap a program that runs on a double-click; embedded documents (`embeddings/*.xlsx`, a chart's data) are fine | CWE-829 |
| Content fetched on open | Any relationship with `TargetMode="External"` that is not a hyperlink: remote templates, linked OLE objects (the delivery of CVE-2022-30190), linked pictures (which can leak Windows credentials to a UNC path), frames | CWE-829, CWE-918 |
| XML | A DTD or entity declaration in `[Content_Types].xml` or a `.rels` part, or XML that is not well-formed; the parser (`encoding/xml`) never loads external entities | CWE-611, CWE-776 |
| Bombs | `[Content_Types].xml` and `.rels` parts are the only parts decompressed: each at most 1 MiB and 8 MiB in all, checked against the declared size first and cut one byte over it; every CRC-32 is verified | CWE-409, CWE-400 |

A refused document gets the same 415 `file type not allowed` as any other type mismatch. For upload sessions,
`POST /v1/files` and deltas the gateway logs the fixed reason, quoted (for example `uploads: session … rejected at
completion (unsupported_media_type: "file type not allowed: the document contains macros or ActiveX controls")`),
never the file name or content. Password-protected Office files are OLE containers, not ZIP
archives, so sniffing refuses them; password-protected OpenDocument files pass the check (their parts are encrypted
inside the archive) and text extraction reports them as `encrypted`.

Part uploads are not charged to the per-key request rate limit, because a 1 GiB file is 128 requests. They are
bounded by the session itself and by the per-IP limiter; create and complete are rate limited and count against
the monthly quota check as before.

These are engineering controls, not a compliance claim; formal compliance needs an assessment.

## 4. How to use it

### Configuration (gateway environment)

| Variable | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_UPLOAD_DIR` | absolute path | `<GATEWAY_ATTACHMENT_DIR>/staging` | must be on the same filesystem as the attachment dir for atomic finalizing | no | Staging for parts. Keep it on the gateway's private data volume (0700). |
| `GATEWAY_UPLOAD_MAX_FILE_BYTES` | integer | `1073741824` (1 GiB) | 1 .. part size x 10000 | no | Largest file per session. Lower it for small hosts. |
| `GATEWAY_UPLOAD_PART_BYTES` | integer | `8388608` (8 MiB) | 65536 .. 67108864 | no | Fixed part size. Each part must arrive within the 30 s server read timeout, so 8 MiB needs about 2.3 Mbit/s. |
| `GATEWAY_UPLOAD_SESSION_TTL_SEC` | number | `86400` | 60 .. 604800 | no | Unfinished sessions and their parts are deleted after this. |
| `GATEWAY_UPLOAD_OWNER_QUOTA_BYTES` | integer | `10737418240` (10 GiB) | >= max file bytes | no | Stored files plus open reservations per API key. Also applies to `POST /v1/files`. |
| `GATEWAY_UPLOAD_STAGING_QUOTA_BYTES` | integer | `21474836480` (20 GiB) | >= max file bytes | no | Sum of declared sizes of all open sessions. Keep it below the free space of the volume (completion briefly needs the file twice). |
| `GATEWAY_UPLOAD_MAX_OPEN_SESSIONS` | integer | `8` | >= 1 | no | Open sessions per key. |
| `GATEWAY_UPLOAD_ALLOWED_EXTENSIONS` | comma list | all built-in | subset of `.asm .c .cc .cjs .clj .cmake .conf .cpp .cs .csv .cxx .dart .diff .docx .dts .dtsi .ex .exs .f90 .gif .go .gradle .graphql .h .hcl .hpp .hs .hxx .ini .ino .java .jl .jpeg .jpg .js .json .jsonl .jsx .kt .kts .ld .log .lua .m .md .mjs .mk .ml .mod .move .mp3 .nft .nim .nix .odp .ods .odt .patch .pdf .png .pptx .proto .py .r .rb .rs .rules .s .scala .service .sol .sql .sv .swift .tf .toml .ts .tsv .tsx .txt .v .vhd .vhdl .vy .wav .webp .xlsx .yaml .yml .zig .zip` | no | Narrows the allow-list; an unknown extension stops start-up. |
| `GATEWAY_SCAN_CLAMD_ADDR` | `unix:/abs/path` or `tcp:host:port` | empty (no scanning) | those two forms | no, recommended in production | Turns on quarantine. Use a unix socket or a private network; clamd's `StreamMaxLength` must be at least the max file size or large files stay quarantined with `scan_status: error`. |
| `GATEWAY_MAX_ATTACHMENT_BYTES` | integer | `8388608` | >= 1024 | no | Largest file of the one-request `POST /v1/files` route ([section 9](#9-files-in-one-request)). Many large files at once need staging space: at most 32 arrive at the same time, fewer when 32 of them would not fit into `GATEWAY_UPLOAD_STAGING_QUOTA_BYTES`. |

None of these values are secrets. All are validated at start; an invalid value stops the gateway.

Example (`.env` fragment, safe placeholders):

```dotenv
# Uploads up to 512 MiB in 8 MiB parts, 5 GiB per key, documents and images only.
GATEWAY_UPLOAD_MAX_FILE_BYTES=536870912
GATEWAY_UPLOAD_PART_BYTES=8388608
GATEWAY_UPLOAD_OWNER_QUOTA_BYTES=5368709120
GATEWAY_UPLOAD_ALLOWED_EXTENSIONS=txt,md,csv,json,pdf,png,jpg,jpeg
# Quarantine until clamd (sidecar on a private network) says clean.
GATEWAY_SCAN_CLAMD_ADDR=tcp:clamd:3310
```

### Upload a file with curl

```bash
set -euo pipefail
GW=https://gateway.example.com
KEY_FILE=~/.p2p/api-key            # file holding your API key, mode 0600
FILE=report.pdf
SIZE=$(stat -c %s "$FILE")
SHA=$(sha256sum "$FILE" | cut -d' ' -f1)

# 1. Open a session; the answer gives part_size and part_count.
S=$(curl -sS --fail-with-body -H "Authorization: Bearer $(cat "$KEY_FILE")" -H 'Content-Type: application/json' \
  -d "{\"filename\":\"$FILE\",\"bytes\":$SIZE,\"sha256\":\"$SHA\"}" "$GW/v1/uploads")
ID=$(jq -r .id <<<"$S"); PS=$(jq -r .part_size <<<"$S"); PC=$(jq -r .part_count <<<"$S")

# 2. Send each part with its own digest (retry a part freely; the same bytes are accepted again).
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
split -b "$PS" -d -a 5 "$FILE" "$TMP/p"
n=1
for p in "$TMP"/p*; do
  curl -sS --fail-with-body -X PUT -H "Authorization: Bearer $(cat "$KEY_FILE")" \
    -H "X-Content-SHA256: $(sha256sum "$p" | cut -d' ' -f1)" --data-binary @"$p" \
    "$GW/v1/uploads/$ID/parts/$n" >/dev/null
  n=$((n+1))
done

# 3. Complete; prints the stored file record.
curl -sS --fail-with-body -X POST -H "Authorization: Bearer $(cat "$KEY_FILE")" "$GW/v1/uploads/$ID/complete" | jq .file
```

To resume after an interruption, `GET /v1/uploads/{id}` lists the parts already stored; send only the missing ones.

### Download, resume a download, check the state

```bash
curl -sS -H "Authorization: Bearer $(cat "$KEY_FILE")" "$GW/v1/files/$FILE_ID" | jq '{state, scan_status}'
curl -sS -C - -o report.pdf -H "Authorization: Bearer $(cat "$KEY_FILE")" "$GW/v1/files/$FILE_ID/content"   # resumes with Range
curl -sSI -H "Authorization: Bearer $(cat "$KEY_FILE")" "$GW/v1/files/$FILE_ID/content"                     # size, ETag = sha256
```

Use the file in chat as before: `"attachments": ["<file id>"]` in `POST /v1/chat/completions`. A quarantined or
rejected file is refused with 409 `attachment_not_ready`.

### Run clamd next to the gateway (optional)

Run ClamAV's official image (`clamav/clamav`, pin a digest) on a network only the gateway joins, with no published
port, and set `GATEWAY_SCAN_CLAMD_ADDR=tcp:clamd:3310`. Raise `StreamMaxLength` in `clamd.conf` to the max file
size. A Compose profile for this is not part of this change.

## 5. Dependencies

No new third-party dependency. The upload manager, type policy, document check and clamd client use only the Go
standard library (`crypto/sha256`, `crypto/rand`, `net/http`, `net`, and `archive/zip` and `encoding/xml` for
documents). clamd itself is an optional external service run by the
operator. CVE status: `govulncheck ./...` result recorded in [../SECURITY-LOG.md](../SECURITY-LOG.md), 2026-11-08 entry.

## 6. Limitations and known risks

- Single replica by default: sessions and files live on one gateway's volume (design D1). Behind several replicas, turn
  on shared upload storage (section 8) or route all `/v1/uploads` and `/v1/files` traffic for a key to one replica.
- Owner is the API key (design D2). Projects share files between keys ([projects-and-workspaces.md](projects-and-workspaces.md)); the web app's shared service key still owns all web uploads.
- Content sniffing proves the bytes are the right kind (text vs PDF vs image), not that they are well formed or safe
  to parse; parsers on nodes must still treat files as hostile.
- The Office and OpenDocument check reads only the archive's directory, `[Content_Types].xml` and the `.rels` parts.
  It does not look into the document XML itself, so field codes (DDE, `INCLUDEPICTURE` with a URL), OpenDocument
  links (`xlink:href` to a remote file) and OpenDocument event bindings to macros installed in LibreOffice still
  pass; Office and LibreOffice ask before they run or update those. It refuses some legitimate files: documents with
  OLE objects (embedded Visio drawings, packaged files) or linked pictures. Save them without the object, or narrow
  `GATEWAY_UPLOAD_ALLOWED_EXTENSIONS` to leave documents out entirely.
- Files inside an uploaded `.zip` are not checked one by one; a node that unpacks it gets them as they are.
- Without `GATEWAY_SCAN_CLAMD_ADDR`, files are not scanned (`scan_status: not_scanned`). Enable it for untrusted users.
- A scan that fails (for example a file larger than clamd's `StreamMaxLength`) leaves the file quarantined until a
  restart retries it; there is no admin re-scan route yet.
- Completion briefly needs the file's size twice on disk (parts plus assembled file).
- Chat still reads a referenced file whole and gzips it into the node request, so chat attachments remain bound by
  `GATEWAY_MAX_ATTACHMENT_BYTES`. Large files become useful to nodes with signed file references (design D8).
- Retention: files stay until deleted unless `GATEWAY_FILE_RETENTION_SEC` is set ([retention-and-data-deletion.md](retention-and-data-deletion.md)).

## 7. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Gateway exits with `upload sessions: invalid upload index` | `staging/sessions.json` damaged | Inspect it; if it cannot be repaired, move the `staging` directory aside (open sessions are lost, stored files are not affected) |
| Gateway exits with `GATEWAY_UPLOAD_*: ...` | Out-of-range setting | See the allowed ranges above |
| 400 `part N must be exactly X bytes` | Wrong split size | Use `part_size` from the create answer; only the last part is shorter |
| 422 on a part | Digest header does not match the body | Recompute the part's SHA-256 (lowercase hex) and resend |
| 422 on complete, session `failed` | Declared file SHA-256 was wrong | Start a new session with the right digest |
| 415 on complete | Content does not match the extension (for example a renamed binary) | Upload the real file type, or rename it correctly |
| 415 for a `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods` or `.odp` file | The whole-file check refused it: the gateway log names the reason (for example `the document contains macros or ActiveX controls`, `the document loads external content`, `the document is not of the type its extension names`) | Save it as a macro-free document of the right type (Word: *Save As* `.docx`, not `.docm`), remove OLE objects and linked pictures, or check that the extension matches the program that wrote it |
| 415 for a password-protected Word, Excel or PowerPoint file | Office encrypts the whole file into an OLE container, which is not a ZIP | Remove the password before uploading (text extraction cannot read encrypted documents anyway) |
| 415 for a Markdown or text file that starts with an HTML tag | The sniffer sees HTML (for example a `.md` file whose first line is `<div>`), which is not allowed | Start the file with text, or upload it as a `.txt` inside a `.zip` |
| 429 `quota_exceeded` | Stored plus pending bytes over the key quota, or too many open sessions | Delete files or abort sessions (`DELETE /v1/uploads/{id}`) |
| File stays `quarantined` with `scan_status: error` | clamd unreachable or file over `StreamMaxLength` | Check `GATEWAY_SCAN_CLAMD_ADDR` and clamd's config, then restart the gateway to rescan |
| Large part fails with a connection reset | Part did not arrive within the 30 s read timeout | Lower `GATEWAY_UPLOAD_PART_BYTES` |

## 8. Shared upload storage for several replicas (2026-12-12, `GATEWAY_UPLOAD_SHARED`, PRC-A-02 / PRC-B-09)

**Overview.** With `GATEWAY_UPLOAD_SHARED=on`, every gateway replica mounts the same `GATEWAY_ATTACHMENT_DIR` (and
`GATEWAY_UPLOAD_DIR`, by default its `staging/` folder) on a ReadWriteMany volume (NFS, CephFS, EFS, Azure Files, or
one host's directory for replicas on that host). A session created on one replica takes parts on any replica, is
completed on any replica, and its file is listed, downloaded and deleted on any replica.

**How it works.** The bytes were already files on the volume; what must not diverge are the two JSON indexes
(`staging/sessions.json` and `index.json`). Each index gets a lock and a version counter in Redis
(`shared_files.go`, package `internal/sharedindex`):

```mermaid
sequenceDiagram
  participant A as replica A
  participant R as Redis
  participant V as shared volume
  A->>R: SET P:files:uploads:lock <token> NX PX 15000 (renewed every 5 s while held)
  A->>R: GET P:files:uploads:ver (reload sessions.json if it moved)
  A->>V: write sessions.json.<random>.tmp
  A->>R: lock still <token>? (Lua)
  A->>V: rename into sessions.json
  A->>R: INCR P:files:uploads:ver, release lock (Lua compare-and-delete)
```

Reads check the version (one small Redis read) and reload only when another replica changed the index. A part write
records a writer lease in the session (90 s, renewed every 30 s while the body streams) and a completion records a
completion lease (30 min), so another replica treats the session as busy (no abort, purge, sweep or second completion)
until the work ends or the lease expires (a replica died mid-write). Until 2026-12-12 the writer lease was a single
15-minute lease, so a replica killed mid-part blocked completion on the others for 15 minutes (PC-RS-1, completed at
903 s); now a dead writer frees the session within 90 s. A renewal only extends a lease that still exists, and the
finishing write re-checks its lease under the lock, so a lapsed lease never stores a part into a completed or aborted
session. Test: `TestSharedUploadWriterLeaseRenewsAndLapsesSoon`. Start-up orphan cleanup runs under the lock and leaves another replica's assembly
file and part temp files alone.

**How it is secure.**

| Threat | Control | Reference |
|---|---|---|
| Two replicas overwrite each other's index (lost updates, a file or quota reservation forgotten) | One writer deployment-wide (Redis lock), index reloaded when its version moved | CWE-362, NIST SC-5 |
| A replica paused past its lock replaces a newer index | Lock checked again right before the rename; a lost lock fails the write and the in-memory copy is reloaded | CWE-367 |
| A part write or completion on one replica raced by an abort on another | Writer and completion leases in the index; they expire if the replica dies | CWE-367, CWE-636 |
| Redis down | No write (the client gets 409 busy with `Retry-After: 1`); reads use the last loaded copy | CWE-636 |
| Another owner's session or file | Unchanged object-level checks on every replica; foreign ids are 404 | CWE-639, OWASP API1 |
| Data in Redis | Only lock tokens and counters; no names, owners, digests or contents | CWE-200 |
| Shared volume permissions | Files and folders stay 0600/0700; mount the volume only into the gateway containers | NIST AC-3, CWE-276 |

**How to use it.**
```bash
# Every replica: the same Redis and the same ReadWriteMany volume at the same path.
export GATEWAY_REDIS_URL='rediss://gateway:<password>@redis.internal:6380/0'
export GATEWAY_ATTACHMENT_DIR=/data/attachments      # shared volume
export GATEWAY_UPLOAD_SHARED=on
```
Check: create a session on one replica (`POST /v1/uploads`) and send `GET /v1/uploads/<id>` to another: both answer.

| Setting | Type | Default | Allowed | Required | Description and security impact |
|---|---|---|---|---|---|
| `GATEWAY_UPLOAD_SHARED` | boolean | `false` | `true`, `1`, `yes`, `on` | no | Shared indexes as above. Refused without `GATEWAY_REDIS_URL` (fail closed). Use only with a volume all replicas mount at the same path, and Redis over TLS with an ACL user. |

**Dependencies.** No new ones: Go standard library and `github.com/redis/go-redis/v9` (already pinned in `go.mod`).

**Limitations.** One writer at a time per index: index writes are serialized deployment-wide (fine for upload
rates; a very large deployment would want per-session records in Redis or an object store, not built). The malware
scan queue and the ZIP export slots are per replica (a file left pending is scanned again by every replica at start;
the verdict is the same). The volume must give rename atomicity and close-to-open consistency (NFSv4, CephFS, EFS do).

**Troubleshooting.** 409 `busy` on every write: Redis is unreachable or a lock is stuck (it frees within 15 s).
A replica refusing to start with `shared upload storage`: it could not take the lock or read an index at start.

**Test evidence.** `internal/uploads/manager_shared_test.go` (two managers on one root: no lost updates, leases make
sessions busy and expire, completion lease keeps the assembly file, fail closed, lost lock never replaces the index)
and `internal/gateway/shared_files_test.go` (two replicas: upload parts alternating, complete on one, download and
delete on the other, owner checks, concurrent uploads on both lose nothing, Redis lock renew/lost/release, config):
[run](../../HistoryTest/runs/2026-12-12_132714Z_gateway_3ec0670/RUN.md) (81 passed, race detector), [whole module](../../HistoryTest/runs/2026-12-12_132751Z_gateway_3ec0670/RUN.md). Writer lease renewal:
[run](../../HistoryTest/runs/2026-12-12_203957Z_gateway_af32330/RUN.md). PC-RS-1 on the owner's PC (one host, two
containers, Docker volume, Redis 7.4 over TLS + ACL): 17/17,
[record](../../HistoryTest/runs/2026-12-12_204307Z_gateway_ecb0cbf/RUN.md). A run on a real shared NFS/SMB volume with
two hosts is PC-RS-1a on the PC list.

## 9. Files in one request

**Overview.** `POST /v1/files` takes one file of at most `GATEWAY_MAX_ATTACHMENT_BYTES` as an ordinary web form
(`multipart/form-data`). Code: `file_upload.go`. Since 2026-12-22 the gateway reads the form itself instead of using
the standard library's form reader.

**How it works.** The form is read part by part. The first part named `file` that has a file name goes straight into a
new file in the staging folder (random name, mode 0600) and is hashed on the way. Then the same checks run as for an
upload session (name, type against content, whole-file check of documents, quota), and the file is **moved** into the
attachment store. Whatever happens before that (a wrong type, a full quota, a client that disconnects), the file is
removed before the answer goes out. Nothing is written to the system's temporary folder.

| Limit | Value | Answer when it is passed |
|---|---|---|
| File | `GATEWAY_MAX_ATTACHMENT_BYTES` | 413 `too_large` |
| Whole body | the file limit plus 1 MiB | 413 `too_large` |
| Parts in one form | 32 | 400 `invalid_request` |
| Text fields `purpose`, `session_id` | 1 KiB each on the wire; their own rules are stricter | 400 `invalid_request` |
| Time to send the body | 30 s, counted from the moment the upload gets its turn | 400 or a closed connection |
| Uploads at the same time | 8 per key (admin keys: no limit of their own), 32 for the gateway, fewer when 32 files of the largest size would not fit into the staging quota | the upload waits up to 10 s for its turn, then 429 `concurrency_limit` or 503 `overloaded` with `Retry-After: 2` |

**How it is secure.**

| Threat | Control | Reference |
|---|---|---|
| Copies of uploads fill the disk or the container's memory | the file is moved or removed on every path; a bounded number of unfinished uploads; crash leftovers swept | CWE-459, CWE-400, CWE-770, NIST SC-5, SI-12 |
| Copies made by an earlier version | removed once at start and once an hour later: only regular files, no links, with the exact name form, owned by the gateway's user and older than an hour; the log says how many | CWE-459, CWE-59 |
| A form with thousands of parts or huge fields | the limits above, checked while reading | CWE-770 |
| An upload that was cut off | a file is stored only when the boundary line that ends it has arrived whole | CWE-354 |
| The container's `/tmp` | limited to 64 MiB, `noexec`, `nosuid`, `nodev` in every shipped setup ([docker-compose.md](../configuration/docker-compose.md)) | CIS Docker 5.10, CWE-400 |

**How to use it.**

```bash
curl -sS --fail-with-body -H "Authorization: Bearer $(cat "$KEY_FILE")" \
  --form-string purpose=chat_input -F "file=@report.pdf" "$GW/v1/files" | jq '{id, state}'
```

Use upload sessions (section 4) for larger files and slow connections.

**Limitations.** The clean-up of old copies needs the same user account as the older gateway; copies that belong to
another account stay and are the operator's to remove. A container's `/tmp` is empty after a restart anyway.

**Test evidence.** `file_upload_test.go` (every refusal leaves no file, disconnects, slots, start-up clean-up) and
`internal/uploads/manager_test.go` (`TestSweepTemp`); recorded runs are linked from the entry of 2026-12-22 in
[SECURITY-LOG.md](../SECURITY-LOG.md).
