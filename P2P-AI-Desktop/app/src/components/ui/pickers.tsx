/**
 * components/ui/pickers.tsx -- fields that offer choices and still take typing (UIX-30).
 *
 * Purpose: ComboInput (a text field with a list), NumberInput (the same with less and more buttons) and PathInput (a path
 * with the system's own file window). Used instead of a bare text box wherever the app knows likely answers.
 * Trust boundary: choices can come from the gateway or a node; they are React text (CWE-79), and Rust checks every value.
 * Security: PathInput gets only a path from the system's window (a Rust command, ipc.pickFile); no page can read files
 * (NIST AC-6). The list is placed through the CSSOM, which the CSP `style-src 'self'` allows; no inline style text.
 * Accessibility: the WAI-ARIA combobox pattern (arrow keys, Enter, Escape, aria-activedescendant); the small buttons are
 * for the pointer and out of the tab order, because the arrow keys do the same.
 * Dependencies: react 19.3.1, lucide-react 1.66.0.
 */
import { useContext, useEffect, useId, useLayoutEffect, useRef, useState, type InputHTMLAttributes, type KeyboardEvent } from "react";
import { ChevronDown, Minus, Plus } from "lucide-react";
import { filterChoices, lastItem, pickInto, stepNumber, type Choice } from "../../easy.ts";
import * as ipc from "../../ipc.ts";
import { Button, FieldId, cx } from "./index.tsx";

type Base = Omit<InputHTMLAttributes<HTMLInputElement>, "value" | "onChange" | "list" | "type"> & {
  value: string;
  onChange: (text: string) => void;
};
const side = "grid w-8 shrink-0 cursor-pointer place-items-center border-0 border-l border-line bg-transparent text-muted hover:bg-hover hover:text-fg disabled:cursor-not-allowed disabled:opacity-50";

/**
 * A text field with a list of choices.
 * @param choices what the list offers; anything else can be typed
 * @param onOpen called when the list opens, to load choices only when they are wanted
 * @param multi the field holds a comma-separated list; a pick adds to it
 * @param stepper adds less and more buttons (NumberInput)
 */
export function ComboInput({ value, onChange, choices, onOpen, multi, stepper, className, disabled, onKeyDown, onBlur, id, ...rest }: Base & {
  choices: readonly Choice[]; onOpen?: () => void; multi?: boolean; stepper?: (dir: 1 | -1) => void;
}) {
  const fieldId = useContext(FieldId);
  const listId = useId();
  const box = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const [open, setOpen] = useState(false);
  const [typing, setTyping] = useState(false); // the list narrows only after the person typed, never on opening
  const [at, setAt] = useState(-1);
  const [, setMoved] = useState(0); // drawn again after a scroll, which places the list again
  const shown = open ? filterChoices(choices, typing ? (multi ? lastItem(value) : value) : "") : [];
  const visible = open && shown.length > 0;

  const show = () => { if (disabled) return; onOpen?.(); setTyping(false); setAt(-1); setOpen(true); };
  const pick = (c: Choice) => { onChange(multi ? pickInto(value, c.value, typing) : c.value); setOpen(false); input.current?.focus(); };

  // The list is `fixed`, so a scrolling table cannot cut it off; it opens upwards when there is more room there.
  useLayoutEffect(() => {
    if (!visible || !box.current || !list.current) return;
    const r = box.current.getBoundingClientRect();
    const below = window.innerHeight - r.bottom;
    const up = below < 200 && r.top > below;
    const s = list.current.style;
    s.left = `${r.left}px`;
    s.minWidth = `${r.width}px`;
    s.maxWidth = `${Math.max(r.width, Math.min(460, window.innerWidth - r.left - 8))}px`;
    s.maxHeight = `${Math.max(96, Math.min(280, (up ? r.top : below) - 12))}px`;
    s.top = up ? "auto" : `${r.bottom + 4}px`;
    s.bottom = up ? `${window.innerHeight - r.top + 4}px` : "auto";
  });
  useEffect(() => {
    if (!visible) return;
    // When the page moves, the list is placed again beside its field; it closes once the field is out of the window.
    const follow = (e: Event) => {
      if (e.target instanceof Node && list.current?.contains(e.target)) return; // scrolling inside the list
      const r = box.current?.getBoundingClientRect();
      if (!r || r.bottom < 0 || r.top > window.innerHeight) setOpen(false);
      else setMoved((n) => n + 1);
    };
    window.addEventListener("scroll", follow, true);
    window.addEventListener("resize", follow);
    return () => { window.removeEventListener("scroll", follow, true); window.removeEventListener("resize", follow); };
  }, [visible]);
  useEffect(() => { if (visible && at >= 0) list.current?.children[at]?.scrollIntoView({ block: "nearest" }); }, [visible, at]);

  const keys = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      if (choices.length === 0 && !onOpen) { if (stepper) { e.preventDefault(); stepper(e.key === "ArrowUp" ? 1 : -1); } return; }
      e.preventDefault();
      if (!visible) { show(); return; }
      setAt((i) => (e.key === "ArrowDown" ? (i + 1) % shown.length : i <= 0 ? shown.length - 1 : i - 1));
    } else if (e.key === "Enter" && visible && at >= 0 && shown[at]) { e.preventDefault(); pick(shown[at]); }
    else if (e.key === "Escape" && open) { e.preventDefault(); e.stopPropagation(); setOpen(false); }
    else onKeyDown?.(e);
  };

  return (
    <div ref={box} className={cx("flex min-h-9 w-full min-w-0 items-stretch overflow-hidden rounded-lg border border-line bg-panel focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-accent", disabled && "opacity-50", className)}
      onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false); }}>
      <input
        {...rest} id={id ?? (rest["aria-label"] ? undefined : fieldId)} ref={input} spellCheck={false} autoComplete="off" disabled={disabled} value={value}
        role="combobox" aria-expanded={visible} aria-controls={visible ? listId : undefined} aria-autocomplete="list"
        aria-activedescendant={visible && at >= 0 ? `${listId}-${at}` : undefined}
        className="combo-text min-w-0 flex-1 border-0 bg-transparent px-2.5 text-[13px] text-fg"
        onChange={(e) => { onChange(e.target.value); if (!open) onOpen?.(); setTyping(true); setAt(-1); setOpen(true); }}
        onKeyDown={keys} onBlur={onBlur}
      />
      {(choices.length > 0 || onOpen) && (
        <button type="button" tabIndex={-1} className={side} disabled={disabled} aria-label="Show choices" title="Show choices"
          onMouseDown={(e) => e.preventDefault()} onClick={() => { input.current?.focus(); if (visible) setOpen(false); else show(); }}>
          <ChevronDown size={15} aria-hidden="true" />
        </button>
      )}
      {stepper && ([[-1, "Less", Minus], [1, "More", Plus]] as const).map(([dir, label, Icon]) => (
        <button key={label} type="button" tabIndex={-1} className={side} disabled={disabled} aria-label={label} title={label}
          onMouseDown={(e) => e.preventDefault()} onClick={() => { setOpen(false); stepper(dir); }}><Icon size={14} aria-hidden="true" /></button>
      ))}
      {visible && (
        <ul ref={list} id={listId} role="listbox" aria-label="Choices" className="fixed z-40 m-0 list-none overflow-y-auto rounded-lg border border-line bg-panel p-1 shadow-lg">
          {shown.map((c, i) => (
            <li key={c.value} id={`${listId}-${i}`} role="option" aria-selected={i === at}
              className={cx("cursor-pointer rounded-md px-2.5 py-1.5 text-[13px] font-normal", i === at ? "bg-accent-soft text-accent" : "text-fg hover:bg-hover")}
              onMouseDown={(e) => e.preventDefault()} onClick={() => pick(c)}>
              <span className="block break-all">{c.label ?? c.value}</span>
              {c.note && <span className="line-clamp-2 text-xs text-muted">{c.note}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** A number with less and more buttons and likely values. The text is kept as typed; the caller checks it. */
export function NumberInput({ value, onChange, choices = [], min, max, step, ...rest }: Omit<Base, "min" | "max" | "step"> & { choices?: readonly Choice[]; min?: number; max?: number; step?: number }) {
  return <ComboInput {...rest} inputMode="decimal" value={value} onChange={onChange} choices={choices} stepper={(dir) => onChange(stepNumber(value, dir, { min, max, step }))} />;
}

/**
 * A file path with the system's own window.
 * @param save name of the new file to suggest; without it the window opens an existing file
 * @param onPick called with a path the window gave, for a caller that saves typed text only on leaving the field
 * @param onProblem shows why the window did not open
 */
export function PathInput({ value, onChange, kind, save, title, onProblem, onPick, className, disabled, ...rest }: Base & { kind: ipc.FileKind; save?: string; title: string; onProblem: (text: string) => void; onPick?: (path: string) => void }) {
  const fieldId = useContext(FieldId);
  const browse = async () => {
    const r = save === undefined ? await ipc.pickFile(kind, title) : await ipc.pickSaveFile(kind, title, save);
    if (!r.ok) onProblem(r.error);
    else if (r.value) { onChange(r.value); onPick?.(r.value); } // null: the person cancelled, so the field keeps what it had
  };
  return (
    <div className={cx("flex w-full min-w-0 gap-2", className)}>
      <input {...rest} id={rest["aria-label"] ? undefined : fieldId} spellCheck={false} disabled={disabled} value={value} onChange={(e) => onChange(e.target.value)}
        className="box-border min-h-9 min-w-0 flex-1 rounded-lg border border-line bg-panel px-2.5 font-mono text-[13px] text-fg disabled:opacity-50" />
      <Button disabled={disabled} onClick={() => void browse()}>Browse</Button>
    </div>
  );
}
