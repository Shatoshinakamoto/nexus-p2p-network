/**
 * sandboxTimeline.ts -- A10.3 / SBX-CLOUD-06: Pure lifecycle timeline state machine and Trust Card
 * summary mirroring internal/gateway/sandbox_backend_adapters.go (created/running/paused/destroyed).
 * Never stores bearer tokens, secrets, or wallet keys.
 */

export type SandboxLifecycleState = "created" | "running" | "paused" | "destroyed";
export type ExecutionLocality = "peer-sandbox" | "local-contained" | "hybrid";

export interface SandboxTimelineEvent {
  seq: number;
  from: SandboxLifecycleState | null;
  to: SandboxLifecycleState;
  atIso: string;
  note: string;
}

export interface SandboxTrustCard {
  sessionId: string;
  locality: ExecutionLocality;
  backend: "podman" | "docker" | "bwrap" | "qemu-microvm";
  allowNetwork: boolean;
  quoteCreditMicro: number;
  fallbackPath: "direct" | "rendezvous" | "relay" | "unavailable";
  state: SandboxLifecycleState;
}

const ALLOWED_NEXT: Record<SandboxLifecycleState, readonly SandboxLifecycleState[]> = {
  created: ["running", "destroyed"],
  running: ["paused", "destroyed"],
  paused: ["running", "destroyed"],
  destroyed: [],
};

export function allowedSandboxTransitions(state: SandboxLifecycleState): readonly SandboxLifecycleState[] {
  return ALLOWED_NEXT[state];
}

export function transitionSandboxState(
  events: readonly SandboxTimelineEvent[],
  target: SandboxLifecycleState,
  note: string,
  atIso: string = new Date().toISOString(),
): { ok: true; events: SandboxTimelineEvent[]; state: SandboxLifecycleState } | { ok: false; error: string } {
  const current: SandboxLifecycleState = events.length > 0 ? events[events.length - 1].to : "created";
  if (!ALLOWED_NEXT[current].includes(target)) {
    return { ok: false, error: `Invalid sandbox lifecycle transition: ${current} -> ${target}` };
  }
  const cleanNote = note.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 160);
  const next: SandboxTimelineEvent = {
    seq: events.length + 1,
    from: current,
    to: target,
    atIso,
    note: cleanNote || `Moved to ${target}`,
  };
  return { ok: true, events: [...events, next], state: target };
}

export function initialSandboxTimeline(atIso: string = new Date().toISOString()): SandboxTimelineEvent[] {
  return [{ seq: 1, from: null, to: "created", atIso, note: "Session created (no host ports published)" }];
}

export function exportSandboxAuditSummary(card: SandboxTrustCard, events: readonly SandboxTimelineEvent[]): string {
  return JSON.stringify(
    {
      schema: "nexus-sandbox-timeline/v1",
      session_id: card.sessionId,
      locality: card.locality,
      backend: card.backend,
      allow_network: card.allowNetwork,
      quote_credit_micro: Math.max(0, Math.trunc(card.quoteCreditMicro)),
      fallback_path: card.fallbackPath,
      current_state: card.state,
      events,
    },
    null,
    2,
  );
}
