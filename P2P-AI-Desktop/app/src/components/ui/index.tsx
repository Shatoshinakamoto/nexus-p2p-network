/**
 * components/ui/index.tsx -- the app's own small component set (Tailwind CSS 4 styling over native elements and
 * Radix UI primitives), kept in this repository so every line is reviewed like our own code (ADR-027, decision D1).
 *
 * Purpose: Button, Panel, Field, TextInput, Select, Checkbox, Badge, Hint (hover hint) and Notice, used by every page.
 * Trust boundary: children and props are rendered as React text and attributes only; no component takes HTML
 * (no dangerouslySetInnerHTML anywhere, CWE-79, ASVS V5.3.3).
 * Accessibility: real <button>, <label>, <input> and <select>; visible focus from styles.css; Hint opens on hover and
 * on keyboard focus (WCAG 1.4.13, 2.1.1).
 * Dependencies: react 19.3.1; @radix-ui/react-tooltip 1.4.1 for Hint (positioning, focus and dismiss handling).
 */
import * as Tooltip from "@radix-ui/react-tooltip";
import { createContext, useContext, useId } from "react";
import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from "react";

/** Joins class names, skipping empty ones. */
export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

type Variant = "default" | "primary" | "danger";

/** A button; always type="button" unless given, so no button submits a form by accident. */
export function Button({ variant = "default", className, type, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }) {
  return (
    <button
      type={type ?? "button"}
      className={cx(
        "inline-flex min-h-9 items-center justify-center gap-2 whitespace-nowrap rounded-lg border px-3 text-[13px] font-medium",
        "cursor-pointer disabled:cursor-not-allowed disabled:opacity-50",
        variant === "primary" && "border-accent bg-accent text-on-accent hover:brightness-110",
        variant === "danger" && "border-line bg-panel text-err hover:bg-hover",
        variant === "default" && "border-line bg-panel text-fg hover:bg-hover",
        className,
      )}
      {...rest}
    />
  );
}

/** A card with an optional heading and note. */
export function Panel({ title, note, children, className, actions }: { title?: string; note?: ReactNode; children?: ReactNode; className?: string; actions?: ReactNode }) {
  return (
    <section className={cx("flex flex-col gap-3 rounded-xl border border-line bg-panel p-[18px]", className)}>
      {(title || actions) && (
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          {title && <h2 className="m-0 text-[15px] font-semibold">{title}</h2>}
          {actions}
        </div>
      )}
      {note && <p className="m-0 text-[13px] leading-relaxed text-muted">{note}</p>}
      {children}
    </section>
  );
}

/** The id a Field gives its control. A control with its own aria-label (several in one Field) leaves it alone. */
export const FieldId = createContext<string | undefined>(undefined);

/**
 * A label above its control, with an optional hover hint. The label points at the control by id instead of wrapping it,
 * so the buttons beside a picker never become part of the field's name for a screen reader (WCAG 1.3.1, 4.1.2).
 */
export function Field({ label, hint, children, className }: { label: ReactNode; hint?: string; children: ReactNode; className?: string }) {
  const id = useId();
  const body = (
    <div className={cx("flex flex-col gap-1.5 text-[13px] font-medium", className)}>
      <label htmlFor={id} className={cx("flex items-center gap-1.5", hint && "cursor-help")}>{label}</label>
      <FieldId value={id}>{children}</FieldId>
    </div>
  );
  return hint ? <Hint text={hint}>{body}</Hint> : body;
}

const control = "box-border min-h-9 w-full rounded-lg border border-line bg-panel px-2.5 text-[13px] text-fg disabled:opacity-50";

/** A text, number or password input. */
export function TextInput({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  const id = useContext(FieldId);
  return <input id={rest["aria-label"] ? undefined : id} spellCheck={false} className={cx(control, className)} {...rest} />;
}

/** A text box of several lines. It takes the id of its Field, so the label names it (WCAG 1.3.1). No markup is read. */
export function TextArea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  const id = useContext(FieldId);
  return <textarea id={rest["aria-label"] ? undefined : id} className={className} {...rest} />;
}

/** A native select (keyboard and screen reader support for free). */
export function Select({ className, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  const id = useContext(FieldId);
  return <select id={rest["aria-label"] ? undefined : id} className={cx(control, className)} {...rest} />;
}

/** A checkbox with its label to the right. */
export function Checkbox({ label, hint, checked, disabled, onChange, extra }: {
  label: ReactNode; hint?: string; checked: boolean; disabled?: boolean; onChange: (checked: boolean) => void; extra?: ReactNode;
}) {
  const body = (
    <label className={cx("flex min-h-9 items-start gap-2.5 pt-2 text-[13px] font-medium", hint && "cursor-help")}>
      <input
        type="checkbox"
        className="mt-px size-4 accent-[var(--accent)]"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
      />
      <span>{label}</span>
      {extra}
    </label>
  );
  return hint ? <Hint text={hint}>{body}</Hint> : body;
}

type Tone = "ok" | "warn" | "err" | "info" | "accent" | "muted";
const tones: Record<Tone, string> = {
  ok: "bg-ok-soft text-ok", warn: "bg-warn-soft text-warn", err: "bg-err-soft text-err",
  info: "bg-info-soft text-info", accent: "bg-accent-soft text-accent", muted: "bg-well text-muted",
};

/** A small coloured label. */
export function Badge({ tone = "muted", children, round }: { tone?: Tone; children: ReactNode; round?: boolean }) {
  return <span className={cx("inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-medium", round ? "rounded-full" : "rounded-md", tones[tone])}>{children}</span>;
}

/**
 * A hover and focus hint (the options list's `hint` text).
 * Security: the hint is rendered as text (CWE-79). The Provider sits once in App.
 */
export function Hint({ text, children }: { text: string; children: ReactNode }) {
  return (
    <Tooltip.Root delayDuration={300}>
      <Tooltip.Trigger asChild><div>{children}</div></Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          side="top"
          align="start"
          sideOffset={6}
          collisionPadding={12}
          className="z-50 max-w-[340px] rounded-lg bg-fg px-3 py-2 text-[12px] leading-snug text-bg shadow-lg"
        >
          {text}
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}
export const HintProvider = Tooltip.Provider;

/** The message bar at the top of a page (results and errors of the last action). */
export function Notice({ kind, text, onClose }: { kind: "info" | "error"; text: string; onClose: () => void }) {
  return (
    <div role={kind === "error" ? "alert" : "status"} className={cx("flex items-start gap-2.5 rounded-[10px] px-3.5 py-3 text-[13px] leading-normal", kind === "error" ? "bg-err-soft" : "bg-accent-soft")}>
      <span className="flex-1 whitespace-pre-line break-words">{text}</span>
      <Button className="min-h-7 px-2" onClick={onClose}>Dismiss</Button>
    </div>
  );
}
