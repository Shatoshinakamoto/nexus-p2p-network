# `relays.json`: the signed relay list (SHP-N4)

## What it is

The relays a node listens on and a dialer tries, signed by one publisher
([features/relay-directory.md](../features/relay-directory.md)). The project ships none: you make your own, or take one
from a publisher you trust.

- **Location:** any path, given with `--relays-file`.
- **Written by:** `p2preach relays sign` (never by hand: any change breaks the signature).
- **Read by:** `p2preach serve`, `dial` and `relays show`, at start and then every 30 s (`serve` also on `SIGHUP`).
- **Secret:** no. It holds public values only; it is written 0644. The publisher's **key file** is secret (0600).

## Format

JSON, at most 16 KiB. Unknown keys, repeated relays and data after the object are errors.

```json
{
  "format": "p2p-ai-relay-list-v1",
  "publisher": "<base64 Ed25519 public key>",
  "version": 3,
  "issued_at": 1797926400,
  "expires_at": 1800518400,
  "relays": [
    {
      "name": "relay1.example.org",
      "address": "relay1.example.org:8443",
      "spki_sha256": "<64 lowercase hex>"
    }
  ],
  "sig": "<base64 Ed25519 signature>"
}
```

| Key | Type | Allowed | Meaning and security |
|---|---|---|---|
| `format` | string | `p2p-ai-relay-list-v1` | Any other value is refused |
| `publisher` | string | canonical base64, 32 bytes | Whose list this is. Only the key given with `--relays-key` decides (CWE-347) |
| `version` | integer | 1 to 2^53-1 | Must rise with every list. A lower one than ever seen is refused (CWE-294) |
| `issued_at` | integer | Unix seconds, at most 10 min ahead of the reader's clock | When it was signed |
| `expires_at` | integer | after `issued_at`, at most 366 days | From then on the list is refused, also by a running agent |
| `relays` | array | 1 to 16 | In the order a dialer tries them |
| `relays[].name` | string | lower-case host name or IP address, unique | The relay's own `--name`. Registrations are signed for it |
| `relays[].address` | string | `host:port`, canonical, unique; public unless `--allow-private-relay` | Where to connect (CWE-918) |
| `relays[].spki_sha256` | string | 64 lowercase hex | SHA-256 of the relay certificate's public key, from `p2preach relays pin` or the relay's start log. Required (CWE-295) |
| `sig` | string | base64, 64 bytes | Signature over the text below |

Signed text (each line ends with a newline; `<n>` is the number of relays):

```
P2P-AI-RELAY-LIST-V1
<publisher>
<version>
<issued_at>
<expires_at>
<n>
<name> <address> <spki_sha256>        one line per relay, in list order
```

The **draft** that `relays sign` reads is just `{"relays": [ ... ]}` with the same three keys per relay.

## The seen file: `relays.json.seen`

Remembers which versions this machine has accepted, one line each: `<publisher> <version> <SHA-256 of the signed text>`.
It is made by `serve` and `dial` (0600), only ever appended to, and shared safely by both. Another place:
`--relays-seen FILE`. It is refused when it is damaged, a link, or writable by group or others. Do not delete it: without
it an old list would be accepted again until it expires.

## Entries

The project adds no entries. For your own list, note for every relay who runs it, why it is there and since when, for
example next to your draft (the signed file has no comment field).

## Changing it safely

1. Edit the draft. Check each pin on the relay itself (`p2preach relays pin`), not over an unverified connection.
2. `p2preach relays sign ... --out relays.json` raises the version. It refuses to replace another publisher's list.
3. `p2preach relays show --file relays.json --publisher KEY`, then copy the file to the machines.

Whoever holds the publisher key approves changes. Keep it off the relays and, if you can, off machines that run agents.

## Risks of a wrong list

A wrong pin or name makes that relay unusable, nothing worse. A relay you do not trust can refuse service and see which
nodes are online, but not the traffic. A very long `--valid` lets someone keep a machine on an old list for longer.
