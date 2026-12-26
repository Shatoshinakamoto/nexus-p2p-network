# Peer hosting: files and formats

What `p2phost` writes and sends. Code: `P2P-AI-Nodes/Go/internal/peerhost`. Feature: [peer-hosting.md](../features/peer-hosting.md).
**Test vectors for other languages:** `P2P-AI-Nodes/Go/internal/peerhost/testdata/vectors.json`. A change that alters them breaks
every published site, so it needs a new format name instead.

## Head: `nexus-site-head-v1`

`{"head": "TEXT", "sig": "BASE64"}`, at most 4 KiB. `sig` is Ed25519 over `NEXUS-SITE-HEAD-v1`, a zero byte and the exact
bytes of `TEXT`. `TEXT` is JSON without spaces, with these names in this order; any other spelling is refused:

| Name | Meaning |
|---|---|
| `format` | `nexus-site-head-v1` |
| `kind` | `site` (public) or `vault` (private list) |
| `id` | `s` and the public key in lower-case base32 without `=` (53 characters). It must be the signing key's |
| `seq` | Release number, 1 or more; a provider never goes back |
| `at`, `until` | Unix seconds; at most 400 days apart; at most 5 minutes in the future |
| `list` | The CIDs of the release's blocks, at most 16 |
| `size` | Bytes of the site's files; 0 for a vault |

## Release: `nexus-site-v1`

JSON: `format`, `files` sorted by path without doubles (at most 20,000 files, 20 GiB), and optionally `not_found` or
`fallback`, which name a file of the list. A file has `path`, `size`, `type` (from a fixed table) and `blocks` of 256 KiB, the
last one shorter. A path is relative, has no `..`, `\`, `:`, control or invisible characters, and at most 512 bytes.

## Private files

- **Block:** AES-256-GCM of 1 MiB. Every file has its own random key. The nonce is the block's position and a mark on the last
  one, which is safe because a key encrypts one file once.
- **List:** names, sizes, keys and CIDs of the files, encrypted with a key made from the owner's secret and a random salt of 32
  bytes (HKDF-SHA256, RFC 5869), and signed as a head of kind `vault`.

## In the owner's folder

| File | Content |
|---|---|
| `owner.secret` | 32 random bytes in hex. **Every key is made from it.** Mode 0600; back it up |
| `providers.json` | Providers, copies, relays |
| `sites/NAME.json` | One site: its address, the newest head and the last 50 releases |
| `vault.json` | The list of private files **with their keys**, in clear text. Mode 0600 |
| `blocks/` | Blocks of your sites and encrypted files |

## In the provider's folders

| Place | Content |
|---|---|
| `STATE/provider.key` | The provider's Ed25519 key, mode 0600 |
| `STATE/holds/` | One file per claim: who, head, blocks |
| `STATE/seen.json` | The highest release number per site, kept after the site is gone |
| `STATE/sent.json` | Bytes sent today |
| `FOLDER/nexus-blocks/` | One file per block, named by its CID |

All are written to a new file first and then renamed. Do not edit them by hand: a changed block is thrown away, a changed
claim is refused at the next start.
