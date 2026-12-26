/**
 * builtinModels.ts -- pure helpers for the BuiltinSandbox Ollama model quick-picker (UIX-05, CCR-3).
 * Merges a picked local model into a comma-separated model list without duplicating entries.
 */
import type { LocalModel } from "./ipc.ts";

/** Formats a discovered Ollama model for a `<select>` option label. */
export function formatLocalModelOption(m: Pick<LocalModel, "name" | "parameter_size" | "quantization">): string {
  const meta = [m.parameter_size, m.quantization].filter((s) => s && s.trim() !== "").join(", ");
  return meta ? `${m.name} (${meta})` : m.name;
}

/** Appends `picked` to a comma-separated model list unless empty or already present. */
export function appendModelName(current: string, picked: string): string {
  const clean = picked.trim();
  if (!clean) return current;
  const items = current.split(",").map((s) => s.trim()).filter((s) => s !== "");
  if (items.includes(clean)) return items.join(", ");
  return [...items, clean].join(", ");
}

/** Removes `target` from a comma-separated model list. */
export function removeModelName(current: string, target: string): string {
  const clean = target.trim();
  return current.split(",").map((s) => s.trim()).filter((s) => s !== "" && s !== clean).join(", ");
}
