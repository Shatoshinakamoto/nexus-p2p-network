# Shared tables, views and forms

Row DSV-31 of the [plan](../roadmap/DECENTRALIZED-SERVICES-PLAN.md). A table is a [shared page](shared-pages.md) of another kind:
members, invite codes, sync, providers and their protection are the same and are explained there. This page has what is different.
Commands: [`p2phost page`](../commands/p2phost.md#shared-pages). Formats: [shared-page-formats.md](../files/shared-page-formats.md#tables).

## 1. Overview

A table has columns with a type, rows, and any number of views: a table, a board, a calendar or a gallery of the same rows. A form
lets people who are not members send a row. It works offline and no company holds it.

## 2. How it works

- **Cells join one by one.** Two people who change different cells of a row at the same time both keep their change. For the same
  cell the later change counts; it is not shown twice, unlike a text in a page.
- **Types:** text, number, date, yes or no, choice, link. A value that does not fit its type is kept, marked, and never lost.
- **Views** sort, hide columns, and show only rows for which up to 20 conditions are true. A view belongs to the table, so all
  members see the same views. The program works out the rows, the same for the app, the command line and an export.
- **CSV** goes in as a new table (comma, semicolon or tab, the first line has the names) and out as a whole table or one view.

```mermaid
flowchart LR
  O[Owner] -->|form code, by any way| E[Eve, no member]
  E -->|answer sealed for the owner| P[Inbox at a provider]
  O -->|sync: take, open, add as a row, store, then empty| P
  O -->|the table with the new row| M[Members]
```

**Forms.** Anybody with writing rights makes a form and chooses the columns it asks for. The owner gives out its code. An answer waits
sealed at the providers until the owner's computer syncs; it becomes a row, and is taken out of the inbox only after the table is stored.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A provider or another member reads an answer | Sealed with HPKE (RFC 9180) from the Go standard library: ML-KEM-768 with X25519, HKDF-SHA256, AES-256-GCM. Only the owner can derive the private key | CWE-311, NIST SC-8, SC-13 |
| An answer is moved to another form, or sent again | Table and form are part of the seal; a row is named after the answer's hash, so it comes in once, also after it was removed | CWE-345, CWE-294 |
| Somebody floods an inbox | 60 answers a minute, 1,000 answers and 16 MiB that wait, 64 KiB for one, all inside the owner's space. Taking answers stops at 9,000 parts or 6 MiB of table | CWE-770 |
| Hostile values | Closed list of fields, a check for each, only the columns that the form asks for. The app and the web page show text, never markup | CWE-20, CWE-79 |
| A CSV cell that a spreadsheet runs as a formula | A cell that starts like a formula gets a `'` in front | CWE-1236 |
| Links that act | Only `http`, `https` and `mailto` count as a link | CWE-601 |
| Providers link two answers of one person | A new key for each answer, and its length rounded up to 1 KiB. They still see the network address | CWE-359 |
| A member pins a value for ever with a false number | A cell cannot claim a later number than the change that carries it | CWE-345 |

Formal compliance with any of these standards needs an assessment; this table says only what the code does.

## 4. How to use it

**In the desktop app**, page **Shared pages**: choose *A table* under **Start something new**. **Columns**, **This view** and **Forms**
open the settings. The number in front of a row opens the row. On a board the list under a card moves it. For a form: **Add a form**,
choose what it asks for, **Open form**, **Copy form code**. Somebody else pastes the code under **Fill in a form**.

**On the command line:**

```bash
p2phost page new --kind table --title Guests --as Ann --file guests.csv
echo '[{"do":"add","is":"form","fields":{"title":"Sign up","cols":"COL1,COL2","need":"COL1","open":"yes"}}]' | p2phost page edit --page ID
p2phost page form --page ID --form FORM_ID                          # syncs and prints the code
printf '{"code":"%s","cells":{"COL1":"Eve"}}' "$CODE" | p2phost page fill   # anybody, without cells it shows the form
p2phost page export --page ID --out guests.csv --part VIEW_ID
```

## 5. Dependencies

No new one: Go 1.27.5 standard library (`crypto/hpke`, `encoding/csv`). CVE status: [security log](../SECURITY-LOG.md), 2026-12-26, batch 5.

## 6. Limitations and known risks

- **An answer does not prove who sent it.** Treat a name in it as a claim. Whoever has the code can send answers and can fill the
  inbox; then make a new form.
- **A form needs the app or the program.** A form in a web browser for everybody is not built yet.
- **The owner's computer has to sync** before answers are in the table. Until then they wait at the providers.
- A provider that asks for money has no inboxes, because its bill cannot name them yet.
- No drag and drop on a board (the list under a card does it, also by keyboard), no formulas, no links between tables, no files in cells.
- 10,000 parts in all (columns, rows, views, forms), 100 columns, 10,000 characters in a cell, 12 MiB for the table.

## 7. Troubleshooting

| You see | Meaning and what to do |
|---|---|
| *Answers need a provider* | Add one under **Storage and sites** |
| `inboxes_not_sold` | This provider asks for money. Choose a free one for forms |
| `inbox_full` | Too many answers wait, or the owner's space is used up. The owner has to sync |
| `too_many_answers` | More than 60 in a minute. Try again later |
| `no_inbox` | The form is closed or deleted, or that provider never had it |
| An orange value | It does not fit the type of its column |

## 8. Test evidence

`internal/shareddoc/record_test.go`, `internal/peerhost/tables_test.go` (two members, forms with several providers, hostile answers, inbox
rules), `cmd/p2phost/page_test.go`, desktop `shared-table.test.ts`, `ui-smoke.mjs` and `hosting_cmds.rs`.

Runs: all node packages with the race detector ([run](../../HistoryTest/runs/2026-12-26_175702Z_node-go_352eaea/RUN.md)); desktop [with the real program](../../HistoryTest/runs/2026-12-26_175952Z_desktop_352eaea/RUN.md),
[core](../../HistoryTest/runs/2026-12-26_180000Z_desktop_352eaea/RUN.md), [interface logic](../../HistoryTest/runs/2026-12-26_180007Z_desktop_352eaea/RUN.md) and [interface in a browser](../../HistoryTest/runs/2026-12-26_180009Z_desktop_352eaea/RUN.md); Windows builds under [Wine](../../HistoryTest/runs/2026-12-26_180240Z_node-go_352eaea/RUN.md), where
two tests fail that fail only under Wine.
