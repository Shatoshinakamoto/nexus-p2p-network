# Shared pages: write together without a server

Rows DSV-30 and DSV-16 of the [plan](../roadmap/DECENTRALIZED-SERVICES-PLAN.md). Commands: [`p2phost page`](../commands/p2phost.md#shared-pages).
Files and formats: [shared-page-formats.md](../files/shared-page-formats.md).

## 1. Overview

A shared page is a title and blocks: texts, three sizes of headings, lists, numbered lists, tasks, quotes, code and lines. Several
people write it, each on their own computer, also offline. Computers of people you chose ([peer hosting](peer-hosting.md)) keep
sealed copies, so members do not need to be online at the same time. No server decides who is right.

Since 2026-12-26 there are two more kinds, with the same members, codes and providers: [tables](shared-tables.md) with views and forms,
and a [canvas](shared-canvas.md) to draw on. A CSV file or a Markdown file can be the start.

## 2. How it works

```mermaid
flowchart LR
  A[Ann, owner] -->|signed member list and her sealed copy| P[Provider 1]
  A --> Q[Provider 2]
  B[Bob, may write] <-->|reads all copies, stores his own| P
  C[Cem, may read] -->|reads all copies| Q
```

1. **Everybody has the whole page** and changes it at once. Nothing waits for the network.
2. **Sync** gets the copies of the other members from every provider, joins them with the own one, and stores the result as the own
   copy. A copy is stored only when it says something that no known copy says, so an unchanged page causes no traffic.
3. **Joining** gives everybody the same page in the end, in whatever order copies arrive:
   - Two people change **different** blocks: both changes are there.
   - Two people change **the same** block without knowing of each other: both texts are shown until somebody picks one.
   - One removes a block and another changes it: the changed block stays.
   - Two people move the same block: the later move counts.
4. **Members.** The owner makes an invite code for each person, who may write or only read. A code belongs to one person.
5. **Space.** Everything is stored in the **owner's** space at the providers. The owner's program registers the page there itself.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A provider reads the page | Copies and the member list are sealed with AES-256-GCM before they leave the computer. A provider sees one key per page, sizes and times, not names or text | CWE-311, NIST SC-8, SC-28 |
| Somebody else writes in it | Every copy is signed by its member. It counts only when the owner's signed list says that this member may write | CWE-862, NIST AC-3 |
| A provider shows an old copy | A copy or list with a lower number than a known one is ignored | CWE-294 |
| A copy is shown as part of another page | Page and writer are named inside the seal | CWE-345 |
| A removed member reads new text | A new reading key, which that person does not get. See the limits in section 6 | CWE-613 |
| A member sends a huge or broken copy | Closed format, one accepted spelling, caps on blocks, versions and sizes; a bad copy is left out and named | CWE-20, CWE-770 |
| A wrong clock wins every time | A copy with a time more than 10 minutes ahead is refused | CWE-345 |
| Text that acts as code | The app shows text as text. The exported web page has no script and encodes everything; links may only be `http`, `https` and `mailto` | CWE-79 |
| An invite code leaks through the process list | Codes go through standard input and output, never through arguments | CWE-214 |
| Somebody uses the owner's space at a provider | Only an owner on the provider's list may let a page in; its bytes count as the owner's; at most 64 pages for each owner | CWE-770, NIST AC-3 |

## 4. How to use it

You need one provider at least: **Storage and sites** in the desktop app, or `p2phost provider add`.

**In the desktop app:** the page **Shared pages**.

1. Choose what it is, enter a title and your name, and press **Start page**. Under *Start from text or Markdown* you can paste a text first.
2. Write. **Enter** starts a new block. `# `, `- `, `1. `, `[] ` and `> ` at the start of a block change its kind. The arrows move
   it. The app saves by itself and syncs when you open the page, after a change and every 30 seconds.
3. Under **Members**, enter a name, choose whether this person may write, and press **Make an invite code**. Give it to this person
   only, over a way that you trust. They paste it under **Join a page**.
4. *Written at the same time* under a block shows the text of somebody else. Choose one.
5. **Save as Markdown**, **Save as web page**, **Copy as Markdown** and **Make a website of it** use the page elsewhere. A website is public, and it does not follow later
   changes until you make it again.

**On the command line:**

```bash
p2phost page new --title "Trip" --as Ann --file notes.md     # prints the id of the page
p2phost page invite --page ID --name Bob                     # prints the code; --role reader for reading only
printf '%s' "$CODE" | p2phost page join                      # Bob's computer
echo '[{"do":"add","block":{"kind":"todo","text":"book the hotel"}}]' | p2phost page edit --page ID
p2phost page sync                                            # all pages; good for a scheduled task
p2phost page export --page ID --out trip.html
```

## 5. Dependencies

No new one: Go standard library and packages of this module; the desktop app uses what it already had. CVE status: see the
[security log](../SECURITY-LOG.md) of 2026-12-26, batch 4.

## 6. Limitations and known risks

- **An invite code is a key.** Whoever has it is that member. A code from a stranger also makes your computer contact the addresses
  in it. Take codes only from people you know.
- **Every member can delete the stored copies** of the page at the providers, also one who may only read, because all members open the
  same door there. The others then store theirs again at the next sync.
- **A removed member** keeps what they could read before, and still has the key of that door. They cannot read new text, but they can
  still delete stored copies and open new member lists: names, roles and providers. Start a new page when that matters.
- **The owner** knows the secrets of the members of this page and could write in their name. Members have to trust the owner.
- **No history and no undo** of older texts yet, and no cursors of the others: changes arrive with a sync, not letter by letter.
- **Backup:** `owner.secret` alone does not bring pages back. Copy the folder `pages/` too, or keep an invite code for yourself.
- **A provider that asks for money** does not take shared pages, because its bill names the owner's key only.
- A provider that the owner takes off the list keeps the last sealed copies until it deletes them.
- Limits: 64 members, 10,000 blocks, 64 KiB for one block, 12 MiB for the page, 256 MiB of the owner's space for a page and provider.
- Comments on a page and pictures are not built yet; a [canvas](shared-canvas.md) has comments.

## 7. Troubleshooting

| You see | Meaning and what to do |
|---|---|
| *Changes wait to be sent* | No provider has your last change yet. It stays on this computer; try **Sync now** |
| *No provider yet* | The owner has no provider. Add one under **Storage and sites** |
| `not_an_owner` | The provider does not have the owner's key on its list |
| `guests_not_sold` | This provider asks for money. Choose a free one for pages |
| `too_many_guests` | This provider already keeps 64 pages of the owner |
| `owner_full` | The owner's space there is used up |
| A member's copy cannot be used | It is broken, or that computer's clock is wrong. The page goes on without it |
| *You are no longer a member* | The owner took you off the list. You can keep, export or delete your copy |

## 8. Test evidence

`internal/shareddoc/doc_test.go` (400 random orders of changes and joins, hostile copies, a fuzz test), `internal/peerhost/pages_test.go`
(several people and providers, roles, two computers of one person, hostile providers, guests), `cmd/p2phost/page_test.go`, and the
desktop tests `shared-pages.test.ts`, `ui-smoke.mjs` and `hosting_cmds.rs` (with the real program). Runs:
[node programs with the race detector](../../HistoryTest/runs/2026-12-26_160810Z_node-go_ff2c40f/RUN.md) (one unrelated package failed because of that run's set-up and [passed again](../../HistoryTest/runs/2026-12-26_161115Z_node-go_ff2c40f/RUN.md)), [desktop commands with the real program](../../HistoryTest/runs/2026-12-26_161119Z_desktop_ff2c40f/RUN.md), [page in a browser](../../HistoryTest/runs/2026-12-26_161134Z_desktop_ff2c40f/RUN.md), [Windows builds under Wine](../../HistoryTest/runs/2026-12-26_161428Z_node-go_ff2c40f/RUN.md).
