/**
 * components/LocalBoards.tsx -- "My boards": editable goal, task and roadmap boards kept on this computer
 * (PRC-G-28 / G-17; docs/features/desktop-local-boards.md). Idea credited to FocusQueue in CREDITS.md.
 *
 * Purpose: view boards read-only by default; an opt-in "Edit mode" checkbox enables add, rename, move, complete,
 * delete and column reorder. Logic and validation live in ../localBoards.ts.
 * Trust boundary: the stored text is re-validated on load; everything is rendered as React text, never HTML (CWE-79).
 * No network calls and no IPC: the store is the webview's localStorage, which lives in the app's data folder.
 * Security: edits are impossible unless edit mode is on (the controls are not rendered); deletes ask first (CWE-352
 * style accidental action guard); caps are enforced by localBoards.ts (CWE-400).
 * Dependencies: react 19.3.1, the app's ui components, ../localBoards.ts.
 */
import { useState } from "react";
import * as B from "../localBoards.ts";
import { Badge, Button, Checkbox, Panel, Select, TextInput } from "./ui/index.tsx";

const storage = (): B.StorageLike | null => { try { return typeof localStorage === "undefined" ? null : localStorage; } catch { return null; } };

export function LocalBoardsPanel() {
  const [store, setStore] = useState<B.Store>(() => B.loadStore(storage()));
  const [edit, setEdit] = useState(false);
  const [sel, setSel] = useState("");
  const [name, setName] = useState("");
  const [kind, setKind] = useState<B.BoardKind>("task");
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState("");

  // Applies an edit only in edit mode, then saves; a refused save (cap or storage) keeps the old state.
  const apply = (next: B.Store) => {
    if (!edit) return;
    if (B.saveStore(storage(), next)) { setStore(next); setMsg(""); } else setMsg("Not saved: too large or storage is unavailable.");
  };
  const board = store.boards.find((b) => b.id === sel) ?? store.boards[0] ?? null;

  return (
    <Panel title="My boards" note="Goal, task and roadmap boards kept only on this computer (nothing is sent anywhere). Turn on Edit mode to change them. Separate from the gateway's boards above.">
      <div className="flex flex-wrap items-end gap-2">
        <Checkbox label="Edit mode" checked={edit} onChange={(e) => setEdit(e.target.checked)} />
        {store.boards.length > 0 && (
          <Select aria-label="Board" value={board?.id ?? ""} onChange={(e) => setSel(e.target.value)}>
            {store.boards.map((b) => <option key={b.id} value={b.id}>{b.name} ({b.kind})</option>)}
          </Select>
        )}
        {edit && (
          <>
            <TextInput aria-label="New board name" placeholder="New board name" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
            <Select aria-label="Board kind" value={kind} onChange={(e) => setKind(e.target.value as B.BoardKind)}>
              {B.KIND_LIST.map((k) => <option key={k} value={k}>{k}</option>)}
            </Select>
            <Button onClick={() => { apply(B.addBoard(store, name, kind)); setName(""); }}>Add board</Button>
            {board && <Button onClick={() => { if (window.confirm(`Delete board "${board.name}" and its cards?`)) apply(B.deleteBoard(store, board.id)); }}>Delete board</Button>}
          </>
        )}
      </div>
      {msg && <p className="mt-2 text-[13px] text-muted">{msg}</p>}
      {store.boards.length === 0 && <p className="mt-2 text-[13px] text-muted">No boards yet. Turn on Edit mode to add one.</p>}
      {board && (
        <div className="mt-3 grid grid-cols-[repeat(auto-fill,minmax(220px,1fr))] gap-2" aria-label={`Columns of ${board.name}`}>
          {board.columns.map((c, ci) => (
            <section key={c.id} className="rounded-md border border-line p-2 text-[13px]" aria-label={c.title}>
              <div className="flex items-center gap-1 font-medium">
                <span>{c.title}</span><Badge round tone="muted">{c.cards.length}</Badge>
                {edit && (
                  <span className="ml-auto flex gap-1">
                    <Button aria-label={`Move column ${c.title} left`} disabled={ci === 0} onClick={() => apply(B.moveColumn(store, board.id, c.id, -1))}>{"<"}</Button>
                    <Button aria-label={`Move column ${c.title} right`} disabled={ci === board.columns.length - 1} onClick={() => apply(B.moveColumn(store, board.id, c.id, 1))}>{">"}</Button>
                    <Button aria-label={`Rename column ${c.title}`} onClick={() => { const t = window.prompt("Column name", c.title); if (t) apply(B.renameColumn(store, board.id, c.id, t)); }}>Rename</Button>
                  </span>
                )}
              </div>
              <ul className="mt-2 space-y-1">
                {c.cards.map((k) => (
                  <li key={k.id} className="rounded border border-line px-2 py-1">
                    <div className={`whitespace-pre-wrap break-words ${k.done ? "text-muted line-through" : ""}`}>{k.text}</div>
                    {edit && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        <Button onClick={() => apply(B.toggleCard(store, board.id, k.id))}>{k.done ? "Reopen" : "Complete"}</Button>
                        <Button onClick={() => { const t = window.prompt("Card text", k.text); if (t) apply(B.renameCard(store, board.id, k.id, t)); }}>Rename</Button>
                        <Select aria-label={`Move ${k.text} to`} value={c.id} onChange={(e) => apply(B.moveCard(store, board.id, k.id, e.target.value))}>
                          {board.columns.map((o) => <option key={o.id} value={o.id}>{o.title}</option>)}
                        </Select>
                        <Button onClick={() => apply(B.deleteCard(store, board.id, k.id))}>Delete</Button>
                      </div>
                    )}
                  </li>
                ))}
              </ul>
              {edit && (
                <div className="mt-2 flex gap-1">
                  <TextInput aria-label={`New card in ${c.title}`} placeholder="New card" maxLength={B.MAX_TEXT} value={draft[c.id] ?? ""} onChange={(e) => setDraft({ ...draft, [c.id]: e.target.value })} />
                  <Button onClick={() => { apply(B.addCard(store, board.id, c.id, draft[c.id] ?? "")); setDraft({ ...draft, [c.id]: "" }); }}>Add</Button>
                </div>
              )}
            </section>
          ))}
        </div>
      )}
    </Panel>
  );
}
