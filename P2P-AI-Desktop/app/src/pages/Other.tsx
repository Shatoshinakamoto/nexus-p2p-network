/**
 * pages/Other.tsx -- Home, Settings and the planned pages.
 *
 * Purpose: Home shows the Docker and Ollama check and this setup's containers as a table (its own list since R2, not
 * the shared Setup log), after the tasks people come to do (UIX-30). Settings holds the theme and how many pages the
 * sidebar lists. Planned pages say what they will show, with no sample data presented as real.
 * Trust boundary: container rows come from Rust (names allow-listed, text bounded) and are rendered as React text (CWE-79).
 * Dependencies: react 19.3.1, the app's ui components, ipc.ts.
 */
import { useCallback, useEffect, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import { pageDef, type PageId, type ThemePref } from "../view.ts";
import { goalsFor, type Level } from "../easy.ts";
import { Button, Panel } from "../components/ui/index.tsx";
import { HostLine } from "./Setup.tsx";
import { ContainerTable } from "./Containers.tsx";

export function HomePage({ go }: { go: (p: PageId) => void }) {
  const app = useApp();
  const dir = app.dir.trim();
  // Home keeps its own container list. It used to show the shared Setup log, so after Show command it showed the
  // command instead of what runs (found on the PC, 2026-11-16; fixed in redesign R2).
  const [rows, setRows] = useState<ipc.ContainerRow[] | null>(null);
  const refresh = useCallback(async () => {
    if (!dir) return;
    const r = await ipc.containers(dir);
    if (!r.ok) return app.fail(r.error);
    setRows(r.value);
  }, [dir]);
  useEffect(() => { void refresh(); }, [refresh]);
  const running = rows ? rows.filter((c) => c.state === "running").length : 0;
  return (
    <>
      <Panel title="What do you want to do?">
        <div className="grid grid-cols-[repeat(auto-fill,minmax(230px,1fr))] gap-2.5">
          {goalsFor(app.role).map((g) => (
            <button key={g.title} type="button" onClick={() => go(g.page)} className="flex cursor-pointer flex-col gap-1 rounded-lg border border-line bg-panel px-3.5 py-3 text-left hover:bg-hover">
              <span className="text-[13px] font-semibold text-fg">{g.title}</span>
              <span className="text-xs leading-snug text-muted">{g.text}</span>
            </button>
          ))}
        </div>
      </Panel>
      <Panel title="This computer"><HostLine /></Panel>
      <Panel
        title="Running now"
        note={dir ? `Setup folder: ${dir}${rows ? ` · ${running} of ${rows.length} container(s) running` : ""}` : "Open a setup folder on the Setup page first."}
        actions={<div className="flex gap-2"><Button onClick={() => void refresh()} disabled={!dir}>Refresh</Button><Button onClick={() => go("containers")} disabled={!dir}>Logs</Button><Button onClick={() => go("setup")}>Open Setup</Button></div>}
      >
        {rows && <ContainerTable rows={rows} />}
      </Panel>
    </>
  );
}

export function SettingsPage({ pref, setPref, level, setLevel }: { pref: ThemePref; setPref: (p: ThemePref) => void; level: Level; setLevel: (l: Level) => void }) {
  const choices: [ThemePref, string][] = [["system", "Follow the system"], ["light", "Light"], ["dark", "Dark"]];
  const levels: [Level, string][] = [["simple", "Everyday pages"], ["all", "Every page"]];
  return (
    <>
    <Panel title="Pages in the sidebar" note="Everyday pages keeps the list short. Nothing is switched off: Search (Ctrl+K) opens every page in both views.">
      <div role="radiogroup" aria-label="Pages in the sidebar" className="flex flex-wrap gap-2">
        {levels.map(([v, label]) => (
          <Button key={v} role="radio" aria-checked={level === v} variant={level === v ? "primary" : "default"} onClick={() => setLevel(v)}>{label}</Button>
        ))}
      </div>
    </Panel>
    <Panel title="Theme">
      <div role="radiogroup" aria-label="Theme" className="flex flex-wrap gap-2">
        {choices.map(([v, label]) => (
          <Button key={v} role="radio" aria-checked={pref === v} variant={pref === v ? "primary" : "default"} onClick={() => setPref(v)}>{label}</Button>
        ))}
      </div>
    </Panel>
    </>
  );
}

export function PlannedPage({ id, go }: { id: PageId; go: (p: PageId) => void }) {
  return (
    <section className="flex max-w-[640px] flex-col gap-2.5 rounded-xl border border-dashed border-line bg-panel p-8">
      <h2 className="m-0 text-base font-semibold">Coming in a later phase</h2>
      <p className="m-0 text-sm leading-relaxed text-muted">{pageDef(id).sub}</p>
      <div><Button onClick={() => go("home")}>Back to Home</Button></div>
    </section>
  );
}
