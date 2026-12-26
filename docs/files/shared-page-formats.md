# Shared pages: files and formats

What `p2phost page` writes and sends. Code: `P2P-AI-Nodes/Go/internal/shareddoc` and `internal/peerhost/pages.go`, `guests.go`.
Feature: [shared-pages.md](../features/shared-pages.md). Do not edit these files by hand.

## In the owner's folder: `pages/ID/`

| File | Content |
|---|---|
| `page.json` | **Secrets of this page**, in clear text, mode 0600: the door secret, your member secret, and for the owner the page key and the members' secrets. Also the member list and the newest known copies |
| `doc.json` | The page itself, in clear text, mode 0600 |
| `doc.lock`, `page.lock` | Held while a program changes the page |
| `blocks/` | Sealed blocks of the member list and copies |

`ID` is `s` and the public half of the page key in base32, like the address of a site.

## What a provider stores

Two kinds of records, both as a signed head of kind `vault` ([peer-hosting-formats.md](peer-hosting-formats.md#head-nexus-site-head-v1))
with blocks sealed by AES-256-GCM, each under a key of its own from a random salt.

| Record | Signed by | Opened with | Content |
|---|---|---|---|
| `nexus-page-members-v1` | the page key | the door secret | `page`, `seq`, `members` (`id`, `name`, `role`, `keys`: the reading keys, wrapped for this member), `peers`, `relays` |
| `nexus-page-copy-v1` | the member's key | a reading key | `page`, `by` (the member), `doc` |

## The document: `nexus-shared-doc-v1`

`{"format", "seen", "items"}`. `seen` holds the highest change number known from each device. Each item has a place (`p`, with the
number `pt` and device `pb` of the move) and its versions `v`: number `t`, device `b`, content `d`. An item without versions is
removed: its name and place stay, its text does not. The item `title` is the title. The content of a block is `kind` (`p`, `h1`,
`h2`, `h3`, `li`, `ol`, `todo`, `quote`, `code`, `rule`), `text`, `indent` (0 to 6) and `done`.

A copy whose text is not exactly what this program would write for the same content is refused.

## Invite code

`nexus-page1.` and base64url of JSON: page id, door secret, member secret, providers, relays. At most 16 KiB. **It is a key:** see the
[feature page](../features/shared-pages.md#6-limitations-and-known-risks).

## Guests of an owner: `STATE/guests.json`

At the provider: which page keys may use which owner's space, and how much. Requests of an owner over the same TLS session with both keys:

| Request | Meaning | Refusals |
|---|---|---|
| `PUT /v1/peer/guests/KEY` with `{"max_bytes": N}` | Let KEY store up to N bytes in my space | 403 `not_an_owner`, `guests_not_sold`; 400 `bad_request`; 409 `key_in_use`; 507 `too_many_guests`; 500 `write_failed` |
| `DELETE /v1/peer/guests/KEY` | End it; what KEY stored is dropped | 404 `no_guest` |

A guest cannot bring guests. Added 2026-12-26 for DSV-30.
