/**
 * useModels.ts -- the model names and digests a picker offers, read when a list is first opened (UIX-30).
 *
 * Purpose: one place that asks the gateway's catalog, its attached nodes and this computer's Ollama. Each part may fail
 * on its own (a node-only computer has no gateway), which leaves its names out without an error: typing always works.
 * Trust boundary: every name comes from another program; it is shown as text and checked in Rust when used (CWE-20, CWE-79).
 * Dependencies: react 19.3.1, ipc.ts (read-only commands), easy.ts.
 */
import { useCallback, useRef, useState } from "react";
import type { ModelSources } from "./easy.ts";
import * as ipc from "./ipc.ts";

/**
 * @param dir the open setup folder
 * @param gateway true when this setup has its own gateway to ask
 * @returns the sources found so far, and `load`, to pass as a picker's onOpen
 */
export function useModels(dir: string, gateway: boolean): { sources: ModelSources; load: () => void } {
  const [sources, setSources] = useState<ModelSources>({});
  const asked = useRef("");
  const load = useCallback(() => {
    const key = `${dir}|${gateway}`;
    if (!dir || asked.current === key) return; // once per setup folder, not on every opening of the list
    asked.current = key;
    setSources({});
    const put = (part: ModelSources) => { if (asked.current === key) setSources((s) => ({ ...s, ...part })); };
    void ipc.localNode(dir).then((r) => { if (r.ok) put({ local: r.value.models ?? [] }); });
    if (!gateway) return;
    void ipc.gatewayModels(dir).then((r) => { if (r.ok) put({ catalog: r.value.models }); });
    void ipc.listNodes(dir).then((r) => { if (r.ok) put({ nodes: r.value.nodes }); });
  }, [dir, gateway]);
  return { sources, load };
}
