/**
 * components/SearchBox.tsx -- Ctrl+K (or the Search button): finds a page or a task by any word and opens it (UIX-30).
 *
 * Purpose: every page stays one search away, also the ones the simple view leaves out of the sidebar.
 * Trust boundary: none; it searches the app's own page and task texts. The typed text is matched as plain words
 * (easy.ts search, CWE-1333) and never leaves the window.
 * Accessibility: a native modal <dialog> (focus is kept inside and returned on close), and the WAI-ARIA combobox keys.
 * Dependencies: react 19.3.1.
 */
import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { search } from "../easy.ts";
import type { PageId, Role } from "../view.ts";
import { cx } from "./ui/index.tsx";

export function SearchBox({ role, onGo, onClose }: { role: Role; onGo: (p: PageId) => void; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  const hits = search(role, q);
  useEffect(() => { ref.current?.showModal(); }, []);
  useEffect(() => { document.getElementById(`search-${at}`)?.scrollIntoView({ block: "nearest" }); }, [at]);
  const open = (i: number) => { const h = hits[i]; if (h) { onGo(h.page); onClose(); } };
  const keys = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (hits.length > 0) setAt((i) => (i + (e.key === "ArrowDown" ? 1 : hits.length - 1)) % hits.length);
    } else if (e.key === "Enter") { e.preventDefault(); open(at); }
  };
  return (
    <dialog ref={ref} aria-label="Search" onClose={onClose} onClick={(e) => { if (e.target === ref.current) onClose(); }}
      className="mx-auto mb-auto mt-[12vh] w-[min(560px,92vw)] rounded-xl border border-line bg-panel p-0 text-fg shadow-lg">
      <div className="flex flex-col">
        <input autoFocus value={q} maxLength={100} placeholder="What do you want to do?" aria-label="Search pages and tasks"
          role="combobox" aria-expanded="true" aria-controls="search-list" aria-activedescendant={hits[at] ? `search-${at}` : undefined}
          onChange={(e) => { setQ(e.target.value); setAt(0); }} onKeyDown={keys}
          className="border-0 border-b border-line bg-transparent px-4 py-3.5 text-[15px] text-fg outline-none" />
        <ul id="search-list" role="listbox" aria-label="Results" className="m-0 max-h-[50vh] list-none overflow-y-auto p-1.5">
          {hits.map((h, i) => (
            <li key={h.key} id={`search-${i}`} role="option" aria-selected={i === at} onClick={() => open(i)}
              className={cx("cursor-pointer rounded-lg px-3 py-2", i === at ? "bg-accent-soft" : "hover:bg-hover")}>
              <span className="block text-[13px] font-medium">{h.title}</span>
              <span className="block truncate text-xs text-muted">{h.text}</span>
            </li>
          ))}
        </ul>
        {hits.length === 0 && <p role="status" className="m-0 px-4 pb-4 text-[13px] text-muted">Nothing matches. Try one word, for example key, model or log.</p>}
      </div>
    </dialog>
  );
}
