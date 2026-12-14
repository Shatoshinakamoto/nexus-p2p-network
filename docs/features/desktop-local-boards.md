# Desktop: editable "My boards" (PRC-G-28 / G-17)

## 1. Overview
The Gateway view had only the read-only gateway **Task boards** panel ([desktop-boards-page](desktop-boards-page.md)). **My boards** adds goal, task and roadmap boards the person edits: add, rename, move and complete cards, delete cards and boards, rename and reorder columns. The idea (one plan, an ordered focus list) is credited to FocusQueue in [CREDITS.md](../../CREDITS.md); it has no licence, so no code or text was copied.

## 2. How it works
`P2P-AI-Desktop/app/src/localBoards.ts` holds pure logic (store type, validation, edit functions). `src/components/LocalBoards.tsx` renders it under the gateway panel in `pages/Nodes.tsx`. The store is one JSON text in the webview's `localStorage` (key `p2p-ai.local-boards.v1`, in the app's data folder, same approach as licence profiles). Schema `v: 1`. This is separate from gateway boards, which stay on the gateway and are not edited here.

## 3. How it is secure
- Edit mode is opt-in (unchecked at each start); in view mode no edit controls render and `apply` refuses writes.
- Validation on load (CWE-20): version check, allow-listed kind, types checked, duplicate ids replaced, malformed store becomes empty.
- Caps (CWE-400): 200 chars per text, 200 cards and 12 columns per board, 20 boards, 256 KiB total; size checked before `JSON.parse`; a save over the cap is refused.
- Control characters removed (CWE-117); text rendered as React text only (CWE-79).
- No network call, no IPC, no new dependency. Deleting a board asks first.

## 4. How to use it
Gateway view, **My boards**: tick **Edit mode**, name a board, pick goal/task/roadmap, **Add board**; use **Add** per column, then Complete, Rename, the move select, Delete, and the column arrows.

## 5. Dependencies
None added (React 19.3.1 and the app's ui components already present). No live CVE lookup needed for this change.

## 6. Limitations and known risks
localStorage is per computer and per webview profile: no sync, no export yet. Anyone able to run script in the webview could rewrite it (validated on load, but content can be changed). Card text is plain, no links.

## 7. Troubleshooting
"Not saved: too large or storage is unavailable": delete cards or boards; a store over 256 KiB or in another schema version loads as empty.

## 8. Test evidence
`tests/local-boards.test.ts` (6 tests, run in `npm test`). A screen check on Windows is open as PRC-G-28b on [page G](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12-G.md); HistoryTest archiving is for the owner's run (not created here).
