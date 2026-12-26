# Desktop app: pick instead of type, a short page list, and search

**Added 2026-12-26** (roadmap row UIX-30 of the project's easy-to-use interface plan). Code:
[`easy.ts`](../../P2P-AI-Desktop/app/src/easy.ts), [`pickers.tsx`](../../P2P-AI-Desktop/app/src/components/ui/pickers.tsx),
[`SearchBox.tsx`](../../P2P-AI-Desktop/app/src/components/SearchBox.tsx).

## 1. Overview

Many fields used to need an exact model name, digest, path or number. The app usually knows the likely answers, so those
fields now offer them. Typing still works everywhere, and a typed value is never replaced.

## 2. How it works

| Where | What it offers |
|---|---|
| Model fields (Load a model, Why this node?, Coding agents, Models to serve, built-in sandbox) | The names in the gateway's catalog, on its nodes and in this computer's Ollama, with where each was seen. Read when a list is first opened; a part that cannot be read is left out |
| Digest | The catalog's pin and this computer's copy of the chosen model |
| Join files, keys, federation tokens, certificates, GGUF files | **Browse** opens the system's own file window; a new file gets a suggested name |
| Hours, monthly tokens, context window, Windows VM size, shared capacity | Less and more buttons inside the limits, and usual values |
| Gateway settings | Pick a setting, then one of its values; **Use these values** puts a preset into the draft. Nothing is saved before **Save to this setup**, and the gateway checks it first |

**Pages.** The sidebar is in groups. A new window shows the everyday pages; **15 more pages** (the number depends on what the
computer does) shows every page, and Settings has the same choice. Nothing is switched off: **Search** (Ctrl+K) finds every page and task.
Home starts with what people come to do and opens the page for it.

```mermaid
flowchart LR
  F[A field] -- first opened --> R[Read-only commands: catalog, nodes, Ollama]
  R --> L[List of choices, as text]
  L --> F
  B[Browse] --> W[System file window, run by Rust]
  W -- path only --> F
  F --> C[Rust checks the value again when it is used]
```

## 3. How it is secure

| Threat | Control |
|---|---|
| A page reads or lists files (NIST AC-6) | Browse runs the system's own window in Rust and returns one path. The page has no file or dialog permission |
| A page asks for another kind of file (CWE-20) | `file_filter` in `main.rs` takes six kinds from an allow-list and refuses the rest |
| A person's name puts a folder into a new file's path (CWE-22) | The suggested name keeps letters, digits, dot, dash and underscore. Rust checks it again, and the command that writes still refuses a file that exists |
| A hostile model or node name (CWE-79) | Shown as React text only; the Content-Security-Policy is unchanged |
| A long list from a gateway (CWE-400) | At most 300 entries |
| A pasted value adds a second setting (CWE-93) | A line break in a picked value becomes a space; secrets are not offered, and Rust refuses them |
| The search covers a question that guards an action (NIST AC-3) | Ctrl+K does nothing while a confirmation is open |

Standards used as guides: OWASP ASVS V5, NIST SP 800-53 AC-3, AC-6 and SI-10. This is not a compliance claim.

## 4. How to use it

Press the arrow beside a field, or the Down key, to see its choices. Up, Down, Enter and Escape work as in any list.
Press **Browse** for a file. Press Ctrl+K and type a word such as `key`, `model` or `log` to open a page.

## 5. Dependencies

None added. The file window uses `rfd`, which the app already had for **Choose folder**.

## 6. Limitations and known risks

* A digest is offered only for a model that the catalog or this computer's Ollama already has.
* Addresses of gateways, relays and account services are still typed: the app has no list of them it could vouch for.
* The system's file windows were compiled and unit-tested here, but not opened on a real desktop yet.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| A model list is empty | Start the setup, or start Ollama; then reopen the page. The name can be typed meanwhile |
| A page is missing from the sidebar | Press the "more pages" line under the list, or use Search |
| "the file window could not open" | Type or paste the full path; on Linux the window needs GTK 3 |

## 8. Test evidence

Unit tests: [`easy.test.ts`](../../P2P-AI-Desktop/app/tests/easy.test.ts) and the file-window test in `src-tauri/src/main.rs`.
Browser: `npm run ui-smoke` ([command page](../commands/desktop-app.md)). Runs: [desktop CI job](../../HistoryTest/runs/2026-12-26_133357Z_desktop_df00e5e/RUN.md),
  [browser test](../../HistoryTest/runs/2026-12-26_133403Z_desktop_df00e5e/RUN.md).
