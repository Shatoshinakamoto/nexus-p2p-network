# File buckets: storage for apps, kept by peers

Rows DSV-04 and DSV-06 of [DECENTRALIZED-SERVICES-PLAN.md](../roadmap/DECENTRALIZED-SERVICES-PLAN.md).
Routes: [gateway.md](../api/gateway.md). Settings: [gateway-compose.md](../configuration/gateway-compose.md).
Who keeps the copies: [peer-hosting.md](peer-hosting.md). Formats: [peer-hosting-formats.md](../files/peer-hosting-formats.md).

## 1. Overview

An app with an API key of a gateway keeps files in named buckets over HTTP. The gateway encrypts every file, and computers that
the operator chose keep the copies. Nobody needs an account at a storage company, and the computers that keep the copies cannot
read them. Off unless the operator turns it on.

## 2. How it works

```mermaid
flowchart LR
  A[App with an API key] -->|PUT, GET, list| G[Gateway]
  B[Browser with a signed link] -->|upload or download| G
  G -->|encrypted blocks| D[(Folder of the gateway)]
  G -->|encrypted blocks, TLS with both keys| P1[Provider 1]
  G -->|encrypted blocks| P2[Provider 2]
  P1 -.->|a lost block comes back, checked by its hash| G
```

1. **Bucket.** It belongs to the API key that made it. Names are your own: another key can use the same name.
2. **Upload.** The file is cut into blocks of 1 MiB. Each is encrypted before it is written to disk. The file appears under its
   name only when all of it has arrived, so a reader sees the old file or the new one, never a mixture.
3. **Copies.** A background task sends new blocks and the encrypted list of files to the providers, as many copies as
   `p2phost provider copies` says. It drops what was deleted, and it asks for random blocks to see that they are there.
4. **Resumable upload.** The routes speak [tus 1.0.0](https://tus.io/protocols/resumable-upload), so existing upload libraries
   work. After a broken connection or a restart of the gateway the upload goes on where it was, for 24 hours. An upload that a
   signed link started ends with the link.
5. **Signed link.** One address that allows one thing with one file until a time: read it, or upload it once.
6. **Folders** are a view of names with `/`, as in other bucket stores.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| An app reads another app's files | Buckets are looked up by key and name together; another key's bucket answers 404 | CWE-639, OWASP API1:2023 |
| A provider reads a file or its name | AES-256-GCM, one random key per file; the list of names is encrypted too | CWE-311, NIST SC-28 |
| A provider changes a block | Its hash and its tag must be right, or the block is fetched elsewhere | CWE-345, NIST SI-7 |
| Someone makes or changes a link | A link is an AES-256-GCM token with a key only the gateway has; it ends after at most 7 days | CWE-345, NIST SC-13 |
| A link stays alive too long | It ends with its time, with the API key that made it, or all at once with `DELETE .../links`. Uploads that it started end with it, also in the middle, and their space is free again | CWE-613 |
| A token leaks through a log | It travels in the query, which the gateway's access log leaves out; answers say `Referrer-Policy: no-referrer`; upload tokens are stored as hashes | CWE-532, CWE-598 |
| An uploaded page runs scripts on the gateway's address | Only pictures, sound, video and plain text are shown, all else is a download; `nosniff` and a sandbox policy without scripts | CWE-79, CWE-434 |
| Another site uses a visitor's rights | Only routes without a key answer other origins, and never with credentials | CWE-942 |
| Storage or connections run out | Limits per file, key and gateway, 5 GiB of free disk, 100 open uploads per key, one per link and 1,000 for all links of a key, 256 transfers at once (128 for one key, 2 for one link), 60 s without a byte ends a transfer | CWE-400, CWE-770 |
| Uploads with malware | With `GATEWAY_SCAN_CLAMD_ADDR`, a file appears only after a clean result; no result means refused | NIST SI-3, CWE-636 |

**The gateway's operator can read the files,** because the gateway has the keys. For files that not even an operator may read,
encrypt them in your app, or use `p2phost put` on your own computer.

## 4. How to use it

Operator:

```bash
# in the gateway's settings
GATEWAY_BUCKETS=true
GATEWAY_BUCKETS_DIR=/data/buckets
# who keeps copies; without a provider the only copy is on the gateway
p2phost provider add PROVIDER_KEY@relay --home /data/buckets
p2phost provider relay "RELAY_URL" --home /data/buckets
```

The gateway prints `owner_key` at the start; every provider enters it in `owners`. **Copy `owner.secret` of that folder to a
safe place.** With it and the list of providers, `p2phost recover --home DIR` brings all buckets back on a new computer.

App:

```bash
API="https://gateway.example.org"; AUTH="Authorization: Bearer $P2P_API_KEY"
curl -sS -H "$AUTH" -d '{"name":"photos"}' "$API/v1/buckets"
curl -sS -H "$AUTH" -H "Content-Type: image/jpeg" -T cat.jpg "$API/v1/buckets/photos/files/2026/cat.jpg"
curl -sS -H "$AUTH" "$API/v1/buckets/photos/files?folders=true"
curl -sS -H "$AUTH" -o cat.jpg "$API/v1/buckets/photos/files/2026/cat.jpg"

# a link that lets anybody read the file for ten minutes
curl -sS -H "$AUTH" -d '{"file":"2026/cat.jpg","expires_in":600}' "$API/v1/buckets/photos/links"
# a link that lets a visitor's browser upload one picture of at most 5 MB, without your key
curl -sS -H "$AUTH" -d '{"file":"in/1.jpg","method":"PUT","max_bytes":5000000}' "$API/v1/buckets/photos/links"
```

An upload link takes a `PUT` with the file, or a `POST` that starts a resumable upload. It never replaces a file unless the
link was made with `"replace": true`. A link has one unfinished upload at a time: a new start takes the place of one that nobody sends now.

## 5. Dependencies

No new one. The engine is `P2P-AI-Nodes/Go/bucketstore`, used by the gateway as a package. CVE status: see the security log of
2026-12-26.

## 6. Limitations and known risks

- **One gateway.** It does not work with `GATEWAY_REDIS_URL`; the start is refused, because each replica would have other files.
- **The gateway keeps a whole copy.** Providers add safety, not space. Moving old files off the gateway is not built.
- **Copies follow a moment later.** `GET /v1/admin/buckets` shows how many buckets wait. A gateway that is lost before that
  loses those changes.
- **Not the S3 protocol.** Programs that speak only S3 cannot use it.
- A bucket holds at most 250,000 blocks and a list of 15 MiB, which is about 240 GB in large files, or some ten thousands of small ones.
- Storage in buckets has no price yet (DSV-80). The operator pays with their own disk and their providers.
- Deleting is a request to the providers. A changed program may keep the encrypted blocks, which nobody can open.

## 7. Troubleshooting

| You see | Meaning and what to do |
|---|---|
| 404 `buckets_off` | The operator has not turned buckets on |
| The gateway does not start, "buckets" in the message | The folder is missing, belongs to somebody else, or another program holds it |
| 403 `public_buckets_off` | Use a signed link, or ask the operator for `GATEWAY_BUCKETS_PUBLIC` |
| 403 `link_not_valid` | The link has ended, its API key was deleted, or a character is missing |
| 403 `permission_ended` | The link or the API key ended while the file was on its way. Ask for a new link and start again |
| 423 `upload_busy` | This link has an upload that is being sent right now |
| 409 `wrong_offset` | Ask with `HEAD` where the upload is, and go on there |
| 422 `file_refused`, 503 `file_not_checked` | The malware scanner refused the file, or it did not answer |
| 507 `storage_quota`, `storage_full` | The key's or the gateway's storage is used up |
| `waiting` stays above 0 in the admin answer | `p2phost push --home DIR` names the provider that fails. Stop the gateway first: one program at a time holds the folder |

## 8. Test evidence

`P2P-AI-Nodes/Go/internal/peerhost/bucket_test.go` and `P2P-AI-Gateways/Go/internal/gateway/buckets_http_test.go`. Runs: [engine](../../HistoryTest/runs/2026-12-26_140231Z_node-go_3ca9080/RUN.md), [gateway](../../HistoryTest/runs/2026-12-26_140245Z_gateway_3ca9080/RUN.md). After the repairs of 2026-12-26: [node programs](../../HistoryTest/runs/2026-12-26_182748Z_node-go_b6c7939/RUN.md), [gateway](../../HistoryTest/runs/2026-12-26_183108Z_gateway_b6c7939/RUN.md).
