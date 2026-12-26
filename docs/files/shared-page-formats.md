# Shared pages: files and formats

What `p2phost page` writes and sends. Code: `P2P-AI-Nodes/Go/internal/shareddoc` and `internal/peerhost/pages.go`, `guests.go`.
Features: [shared-pages.md](../features/shared-pages.md), [shared-tables.md](../features/shared-tables.md), [shared-canvas.md](../features/shared-canvas.md). Do not edit these files by hand.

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

### Tables and canvases

`page.json` and the member list name the kind (`page`, `table`, `canvas`); one without a kind is refused. In a table and a canvas an item has
`is` and named fields instead of `kind` and `text`: `{"is":"row","f":{"COLUMN":{"v":"Bob"}}}`. All values are texts. A field that was
written by an earlier change than its item carries that change (`t`, `b`), so two people's changes of different fields join. A field that is
not in these lists, or whose value does not check, is left out.

#### Tables

| `is` | Fields |
|---|---|
| `col` | `name`, `type` (`text`, `number`, `date`, `check`, `choice`, `link`), `options` (one on each line) |
| `row` | One for each column, named after the column's id |
| `view` | `name`, `kind` (`table`, `board`, `calendar`, `gallery`), `group`, `date`, `hide` (ids with commas), `sort` (id, with `-` in front for falling), `filter` (lines of `COLUMN is\|not\|has\|less\|more TEXT` or `COLUMN empty\|filled`) |
| `form` | `title`, `note`, `cols`, `need` (ids with commas), `open` (`yes`) |

#### Canvases

| `is` | Fields |
|---|---|
| `shape` | `kind` (`rect`, `ellipse`, `text`, `note`, `line`, `arrow`, `draw`, `frame`), `x`, `y`, `w`, `h`, `points` (`x,y x,y`, from the corner), `text`, `fill`, `stroke`, `width` (1, 2, 4, 8), `size` (`s`, `m`, `l`, `xl`) |
| `comment` | `x`, `y`, `text`, `name`, `at` (Unix seconds), `to` (the comment it answers), `done` (`yes`) |

Colours are the thirteen names in `canvas.go`, or `none`. The order of the items is what lies on top of what.

## Form code and answers

`nexus-form1.` and base64url of JSON: page id, form id, public key, name of the inbox, providers, relays and the questions. At most 64 KiB.
It opens neither the table nor an answer. An answer is JSON with the cells, padded to a multiple of 1 KiB and sealed with HPKE
(ML-KEM-768 with X25519, HKDF-SHA256, AES-256-GCM) with `NEXUS-FORM-v1`, page and form as its context. A provider keeps it as a block.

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

## Inboxes of forms: `STATE/inboxes/NAME.json`

At the provider: who owns the inbox and which sealed answers wait. The name is 64 hex digits that only the owner's secret and the form code
give. Added 2026-12-26 for DSV-31.

| Request | Who | Meaning | Refusals |
|---|---|---|---|
| `PUT /v1/peer/inboxes/NAME` | owner on the list | Make it, or list what waits | 403 `not_an_owner`, `inboxes_not_sold`; 409 `key_in_use`; 507 `too_many_inboxes` (64) |
| `POST /v1/peer/inboxes/NAME` | anybody with the name | Drop in one sealed answer, at most 64 KiB | 404 `no_inbox`; 413 `too_big`; 429 `too_many_answers`; 503 `closed`, `busy`; 507 `inbox_full` |
| `POST /v1/peer/inboxes/NAME/taken` | its owner | These answers are stored, drop them | 400 `bad_request`; 404 `no_inbox` |
| `DELETE /v1/peer/inboxes/NAME` | its owner | Drop it with everything in it | 404 `no_inbox` |

A wrong name and an inbox of somebody else get the same refusal.
