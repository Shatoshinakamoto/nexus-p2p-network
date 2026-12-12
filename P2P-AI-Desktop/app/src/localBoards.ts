/**
 * localBoards.ts -- the editable "My boards" store (goal, task and roadmap boards; PRC-G-28 / G-17).
 *
 * Purpose: pure, UI-free logic for boards the person keeps on this computer: columns holding cards, with add,
 * rename, move, complete, delete and column reorder. The idea (one plan, an ordered focus list) is credited to
 * FocusQueue in CREDITS.md; no code or text was copied (it has no licence).
 * Inputs / trust boundary: the stored JSON text comes from the webview's localStorage, which anything running in the
 * same origin could change, so every load is re-validated field by field and fails closed to an empty store.
 * Typed text is treated as plain text.
 * Security controls: allow-listed kind, schema version check (CWE-20); size caps on text length, cards, columns,
 * boards and total bytes (CWE-400); control characters stripped from text (CWE-117); ids regenerated when not
 * unique; no network, no HTML, no eval (CWE-79, CWE-95). Writes happen only through saveStore when edit mode is on
 * (enforced by the panel).
 * Dependencies: none (TypeScript only).
 */

/** Stored schema version; a store with any other value is ignored, never guessed at. */
export const SCHEMA = 1;
export const KIND_LIST = ["goal", "task", "roadmap"] as const;
export type BoardKind = (typeof KIND_LIST)[number];
export const MAX_TEXT = 200;
export const MAX_CARDS = 200; // per board
export const MAX_COLUMNS = 12; // per board
export const MAX_BOARDS = 20;
export const MAX_BYTES = 256 * 1024; // whole stored text
export const STORE_KEY = "p2p-ai.local-boards.v1";

export interface Card { id: string; text: string; done: boolean }
export interface Column { id: string; title: string; cards: Card[] }
export interface Board { id: string; name: string; kind: BoardKind; columns: Column[] }
export interface Store { v: number; boards: Board[] }

/** The parts of Storage this module uses (localStorage, or a test double). */
export interface StorageLike { getItem(k: string): string | null; setItem(k: string, v: string): void }

/** Plain text only: control characters become spaces, trimmed, cut to MAX_TEXT (CWE-117, CWE-400). */
export function cleanText(x: unknown, max = MAX_TEXT): string {
  return typeof x === "string" ? x.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, max) : "";
}

let counter = 0;
/** A fresh id; unique within a session and (with the clock) across sessions. Not a secret. */
export function newId(): string { counter += 1; return `${Date.now().toString(36)}-${counter.toString(36)}`; }

export const emptyStore = (): Store => ({ v: SCHEMA, boards: [] });

/** A new board with the usual columns for its kind. */
export function newBoard(name: string, kind: BoardKind): Board {
  const cols = kind === "roadmap" ? ["Now", "Next", "Later"] : kind === "goal" ? ["Goals", "In progress", "Reached"] : ["To do", "Doing", "Done"];
  return { id: newId(), name: cleanText(name, 80) || "Untitled", kind, columns: cols.map((t) => ({ id: newId(), title: t, cards: [] })) };
}

/**
 * Parses stored text into a valid store.
 * @param raw stored JSON text or null.
 * @returns a validated store; the empty store when raw is missing, too big, malformed or a different version.
 * Security: size checked before JSON.parse (CWE-400); every field type-checked and capped (CWE-20); duplicate ids
 * are replaced so a crafted file cannot make two cards act as one.
 */
export function parseStore(raw: string | null): Store {
  if (!raw || raw.length > MAX_BYTES) return emptyStore();
  let j: unknown;
  try { j = JSON.parse(raw); } catch { return emptyStore(); }
  if (!j || typeof j !== "object") return emptyStore();
  const o = j as Record<string, unknown>;
  if (o.v !== SCHEMA || !Array.isArray(o.boards)) return emptyStore();
  const seen = new Set<string>();
  const uid = (x: unknown) => { let id = cleanText(x, 64); if (!id || seen.has(id)) id = newId(); seen.add(id); return id; };
  const boards: Board[] = [];
  for (const b of o.boards.slice(0, MAX_BOARDS)) {
    if (!b || typeof b !== "object") continue;
    const bb = b as Record<string, unknown>;
    if (!KIND_LIST.includes(bb.kind as BoardKind) || !Array.isArray(bb.columns)) continue;
    const columns: Column[] = [];
    for (const c of bb.columns.slice(0, MAX_COLUMNS)) {
      if (!c || typeof c !== "object") continue;
      const cc = c as Record<string, unknown>;
      const cards: Card[] = [];
      for (const k of (Array.isArray(cc.cards) ? cc.cards : []).slice(0, MAX_CARDS)) {
        if (!k || typeof k !== "object") continue;
        const kk = k as Record<string, unknown>;
        const text = cleanText(kk.text);
        if (text) cards.push({ id: uid(kk.id), text, done: kk.done === true });
      }
      columns.push({ id: uid(cc.id), title: cleanText(cc.title, 60) || "Column", cards });
    }
    if (columns.length > 0) boards.push({ id: uid(bb.id), name: cleanText(bb.name, 80) || "Untitled", kind: bb.kind as BoardKind, columns });
  }
  return { v: SCHEMA, boards };
}

/** Loads from storage; null storage gives the empty store. */
export function loadStore(s: StorageLike | null): Store {
  try { return parseStore(s ? s.getItem(STORE_KEY) : null); } catch { return emptyStore(); }
}

/** Saves; false when the text would exceed MAX_BYTES or storage refuses (nothing is written then). */
export function saveStore(s: StorageLike | null, st: Store): boolean {
  if (!s) return false;
  const text = JSON.stringify(st);
  if (text.length > MAX_BYTES) return false;
  try { s.setItem(STORE_KEY, text); return true; } catch { return false; }
}

const cardCount = (b: Board) => b.columns.reduce((n, c) => n + c.cards.length, 0);
const mapBoard = (st: Store, id: string, f: (b: Board) => Board): Store => ({ ...st, boards: st.boards.map((b) => (b.id === id ? f(b) : b)) });
const mapCol = (b: Board, id: string, f: (c: Column) => Column): Board => ({ ...b, columns: b.columns.map((c) => (c.id === id ? f(c) : c)) });

/** Adds a board (ignored past MAX_BOARDS). */
export function addBoard(st: Store, name: string, kind: BoardKind): Store {
  return st.boards.length >= MAX_BOARDS ? st : { ...st, boards: [...st.boards, newBoard(name, kind)] };
}
export const deleteBoard = (st: Store, id: string): Store => ({ ...st, boards: st.boards.filter((b) => b.id !== id) });

/** Adds a card to the end of a column; empty text or a full board is ignored. */
export function addCard(st: Store, boardId: string, colId: string, text: string): Store {
  const t = cleanText(text);
  return mapBoard(st, boardId, (b) => (!t || cardCount(b) >= MAX_CARDS ? b : mapCol(b, colId, (c) => ({ ...c, cards: [...c.cards, { id: newId(), text: t, done: false }] }))));
}
/** Renames a card; empty text is ignored. */
export function renameCard(st: Store, boardId: string, cardId: string, text: string): Store {
  const t = cleanText(text);
  if (!t) return st;
  return mapBoard(st, boardId, (b) => ({ ...b, columns: b.columns.map((c) => ({ ...c, cards: c.cards.map((k) => (k.id === cardId ? { ...k, text: t } : k)) })) }));
}
/** Toggles complete; completing moves nothing (the person may move it to a Done column). */
export function toggleCard(st: Store, boardId: string, cardId: string): Store {
  return mapBoard(st, boardId, (b) => ({ ...b, columns: b.columns.map((c) => ({ ...c, cards: c.cards.map((k) => (k.id === cardId ? { ...k, done: !k.done } : k)) })) }));
}
export function deleteCard(st: Store, boardId: string, cardId: string): Store {
  return mapBoard(st, boardId, (b) => ({ ...b, columns: b.columns.map((c) => ({ ...c, cards: c.cards.filter((k) => k.id !== cardId) })) }));
}
/** Moves a card to a column at an index (clamped); unknown ids leave the store unchanged. */
export function moveCard(st: Store, boardId: string, cardId: string, toCol: string, index = Number.MAX_SAFE_INTEGER): Store {
  return mapBoard(st, boardId, (b) => {
    const card = b.columns.flatMap((c) => c.cards).find((k) => k.id === cardId);
    if (!card || !b.columns.some((c) => c.id === toCol)) return b;
    const cols = b.columns.map((c) => ({ ...c, cards: c.cards.filter((k) => k.id !== cardId) }));
    return { ...b, columns: cols.map((c) => { if (c.id !== toCol) return c; const i = Math.max(0, Math.min(c.cards.length, Math.trunc(index))); const cards = c.cards.slice(); cards.splice(i, 0, card); return { ...c, cards }; }) };
  });
}
/** Renames a column. */
export function renameColumn(st: Store, boardId: string, colId: string, title: string): Store {
  const t = cleanText(title, 60);
  return t ? mapBoard(st, boardId, (b) => mapCol(b, colId, (c) => ({ ...c, title: t }))) : st;
}
/** Moves a column one place left (-1) or right (+1); ends stay put. */
export function moveColumn(st: Store, boardId: string, colId: string, dir: -1 | 1): Store {
  return mapBoard(st, boardId, (b) => {
    const i = b.columns.findIndex((c) => c.id === colId), j = i + dir;
    if (i < 0 || j < 0 || j >= b.columns.length) return b;
    const cols = b.columns.slice(); [cols[i], cols[j]] = [cols[j], cols[i]];
    return { ...b, columns: cols };
  });
}
