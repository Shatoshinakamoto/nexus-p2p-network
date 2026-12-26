# p2pshare

Seed community sharing packages from a Go node and hold provider leases on them, within the operator's caps. Row
CSH-16 of [COMMUNITY-SHARING-HUB.md](../roadmap/COMMUNITY-SHARING-HUB.md); feature page
[community-hub.md](../features/community-hub.md) section 10. Source: `P2P-AI-Nodes/Go/cmd/p2pshare/main.go`, library
`P2P-AI-Nodes/Go/sharestore`.

The block store folder has the same layout as nexus-engine's `nexus-share --store` (one file per block, named by its
CID), and the key file is the same PKCS#8 Ed25519 form as `nexus-share`'s `share-ed25519.pk8`. A node can share one
folder and one key between the two tools.

`serve` obeys the computer's [limits file](../configuration/lend-limits.md) (`P2P_LEND_LIMITS`): outside it, and when the day's upload is
used, callers get "busy".

## Synopsis

```
p2pshare keygen --key FILE
p2pshare import --store DIR --car FILE [--max-bytes N]
p2pshare check  --store DIR --manifest FILE
p2pshare lease  --store DIR --key FILE --leases DIR --manifest FILE [--manifest FILE]...
                [--days N] [--max-packages N] [--node HEX] [--gateway URL] [--allow-http]
p2pshare serve  --store DIR [--listen ADDR] [--allow-remote] [--max-inflight N]
p2pshare publisher-proof --key FILE --gateway-id ID --challenge C
```

Privileges: an ordinary user. It needs no administrator rights and should never run as root (CWE-250).

## Environment

| Variable | Meaning |
|---|---|
| `P2PSHARE_API_KEY_FILE` | file holding the gateway API key, used only by `lease --gateway`; refused when group or others can read it (not checked on Windows) |
| `NEXUS_REQUIRE_PQ` | `1`/`true`: manifests and leases without a post-quantum (ML-DSA-65) signature are refused |

## keygen

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--key` | path | required | new key file; created with mode 0600 and never overwritten |

Prints `{"provider_key": "<64 hex>"}`. The private key is never printed.

## import

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--store` | path | required | block store folder (created 0700; refused when it is a symbolic link) |
| `--car` | path | required | the package's `content.car` (as `nexus-share pack` wrote it) |
| `--max-bytes` | integer | 20000000000 | store byte cap; the import stops with `store_full` when a block would pass it |

Every block is checked against its CID on import and again when written. Prints `root_cid`, `blocks`, `store_bytes`.

## check

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--store` | path | required | block store folder |
| `--manifest` | path | required | signed `manifest.json`; must verify |

Prints `complete`, `missing` (block count), `pointer_only`.

## lease

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--store` | path | required | block store folder |
| `--key` | path | required | provider key (PKCS#8 Ed25519, mode 0600) |
| `--leases` | path | required | folder of this node's leases, `<manifest-cid>.lease.json` (created 0700) |
| `--manifest` | path, repeatable | required | signed manifests to consider |
| `--days` | 1-30 | 7 | length of a new lease |
| `--max-packages` | 1-100000 | 100 | most packages leased at once (lowest manifest CID first) |
| `--node` | 64 hex | none | swarm node key peers should dial |
| `--gateway` | URL | none | post each new lease to `<URL>/v1/hub/leases` (needs `P2PSHARE_API_KEY_FILE`) |
| `--allow-http` | flag | off | **INSECURE, DEV ONLY**: allow an `http://` gateway; the API key then travels in clear text (CWE-319) |

Only packages whose whole content is held and re-hashes get a lease. A current lease from the same key is kept until
it is within two days of its end, then renewed. Pointer-only packages are skipped. Prints `signed`, `kept`,
`incomplete`, `over_cap`, `skipped` and, with `--gateway`, the HTTP status of each post. Redirects are never followed,
so the API key never reaches another host.

## serve

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--store` | path | required | block store folder |
| `--listen` | host:port | 127.0.0.1:7740 | listen address |
| `--allow-remote` | flag | off | needed for a non-loopback address; put TLS and access control in front (a reverse proxy) |
| `--max-inflight` | 1-256 | 8 | uploads at once; above it GET requests answer `busy` |

`POST /v1/share/exchange` takes one request of nexus-share's block exchange protocol (exchange.rs: HAVE of up to 256
CIDs, or GET of one block; body at most 16.7 KB) and answers the binary answer (`application/octet-stream`). Other
methods answer 405, a larger body 413. Timeouts: 5 s headers, 15 s read, 60 s write.

## publisher-proof

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--key` | path | required | publisher key (PKCS#8 Ed25519, mode 0600); nexus-share's `share-ed25519.pk8` works |
| `--gateway-id` | `[A-Za-z0-9._:-]{1,128}` | required | the gateway id that `POST /v1/contributor/challenge` returned |
| `--challenge` | `p2pcb1_` + 43 characters | required | the single-use challenge it returned |

Prints `{challenge, publisher_key_hex, signature_hex}`, the body for `POST /v1/contributor/publishers` (CSH-17,
feature page section 11). The signature covers the gateway id and the challenge, so it works once, on that gateway.

## Exit codes and output

0 done, 1 runtime failure (message on stderr), 2 bad usage or configuration. Output is one JSON object on stdout.

## Examples

```bash
# basic: a new key, then seed a package packed by nexus-share
p2pshare keygen --key ~/.p2pshare/key.pk8
p2pshare import --store ~/.p2pshare/blocks --car pkg/content.car

# common: lease everything that is complete, 14 days, at most 50 packages
p2pshare lease --store ~/.p2pshare/blocks --key ~/.p2pshare/key.pk8 --leases ~/.p2pshare/leases \
  --manifest pkg/manifest.json --days 14 --max-packages 50

# advanced: post new leases to a gateway's community hub and serve blocks on loopback behind a TLS proxy
P2PSHARE_API_KEY_FILE=~/.p2pshare/gw.key p2pshare lease ... --gateway https://gw.example.org
p2pshare serve --store ~/.p2pshare/blocks --listen 127.0.0.1:7740 --max-inflight 16
```

## Security

- `--allow-http` and `--allow-remote` are the only flags that widen exposure; keep both off outside a lab.
- Key and API key files must be owner-only; they are never printed or logged (CWE-532, CWE-732).
- A denied or busy peer learns nothing it should not; blocks are re-hashed on every read (CWE-345).
