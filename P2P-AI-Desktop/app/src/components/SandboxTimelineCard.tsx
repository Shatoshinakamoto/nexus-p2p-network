/**
 * components/SandboxTimelineCard.tsx -- A10.3 / SBX-CLOUD-06: Accessible Trust Card and sandbox
 * lifecycle timeline preview (created -> running -> paused -> destroyed) with secret-free JSON export.
 */
import { useMemo, useState } from "react";
import {
  allowedSandboxTransitions,
  exportSandboxAuditSummary,
  initialSandboxTimeline,
  transitionSandboxState,
  type ExecutionLocality,
  type SandboxLifecycleState,
  type SandboxTimelineEvent,
  type SandboxTrustCard,
} from "../sandboxTimeline.ts";
import { Badge, Button, Field, Panel, Select } from "./ui/index.tsx";

export function SandboxTimelineCard() {
  const [locality, setLocality] = useState<ExecutionLocality>("peer-sandbox");
  const [backend, setBackend] = useState<SandboxTrustCard["backend"]>("podman");
  const [events, setEvents] = useState<SandboxTimelineEvent[]>(() => initialSandboxTimeline());
  const [error, setError] = useState("");
  const [exported, setExported] = useState("");

  const state: SandboxLifecycleState = events[events.length - 1]?.to ?? "created";
  const nextStates = allowedSandboxTransitions(state);

  const card: SandboxTrustCard = useMemo(
    () => ({
      sessionId: "preview-session",
      locality,
      backend,
      allowNetwork: false,
      quoteCreditMicro: 0,
      fallbackPath: "relay",
      state,
    }),
    [locality, backend, state],
  );

  const step = (target: SandboxLifecycleState) => {
    const res = transitionSandboxState(events, target, `Transition to ${target} (${backend})`);
    if (!res.ok) {
      setError(res.error);
      return;
    }
    setError("");
    setExported("");
    setEvents(res.events);
  };

  const reset = () => {
    setError("");
    setExported("");
    setEvents(initialSandboxTimeline());
  };

  return (
    <Panel
      title="Sandbox lifecycle timeline & Trust Card (SBX-CLOUD-06 preview)"
      note="Inspect the execution boundary, valid state transitions (created, running, paused, destroyed), and export a secret-free audit summary."
    >
      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Execution locality">
          <Select value={locality} onChange={(e) => setLocality(e.target.value as ExecutionLocality)}>
            <option value="peer-sandbox">Peer Sandbox Only (default)</option>
            <option value="local-contained">Local Contained MCP</option>
            <option value="hybrid">Hybrid (Peer + Approved Local MCP)</option>
          </Select>
        </Field>
        <Field label="Isolation backend">
          <Select value={backend} onChange={(e) => setBackend(e.target.value as SandboxTrustCard["backend"])}>
            <option value="podman">Rootless Podman</option>
            <option value="docker">Rootless Docker</option>
            <option value="bwrap">Bubblewrap (offline)</option>
            <option value="qemu-microvm">QEMU microVM (kernel labs)</option>
          </Select>
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-2 text-[13px]" aria-live="polite">
        <Badge round tone={state === "destroyed" ? "muted" : state === "running" ? "ok" : "info"}>{state}</Badge>
        <Badge round tone="info">{backend}</Badge>
        <span className="text-muted">Egress: deny-by-default · Path: relay · Cost: 0 (free preview)</span>
      </div>
      <div className="flex flex-wrap gap-2">
        {nextStates.map((target) => (
          <Button key={target} onClick={() => step(target)}>Move to {target}</Button>
        ))}
        <Button onClick={() => setExported(exportSandboxAuditSummary(card, events))}>Export audit summary</Button>
        <Button onClick={reset}>Reset preview</Button>
      </div>
      {error && <p className="m-0 text-xs text-err" role="alert">{error}</p>}
      <ol className="m-0 list-decimal space-y-1 pl-5 text-xs text-muted">
        {events.map((ev) => (
          <li key={ev.seq}>{ev.to} — {ev.note}</li>
        ))}
      </ol>
      {exported && (
        <pre aria-label="Exported sandbox audit summary" className="m-0 max-h-[200px] overflow-auto rounded-lg bg-well p-3 font-mono text-xs">{exported}</pre>
      )}
    </Panel>
  );
}
