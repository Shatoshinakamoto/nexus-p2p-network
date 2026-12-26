/**
 * components/ProviderCapacityCard.tsx -- A10.3: Picker-first provider idle-budget & no-port-forward
 * offer designer on the Network page. Produces a validated nexus-provider-capacity/v1 preview JSON
 * (low_priority_background = true, quote-only nexus-credit optional, zero wallets/keys/transfers).
 *
 * Security: renders text as React text only (CWE-79); validates all public HTTPS/WSS URLs and bounds
 * before previewing; never starts listeners, touches router port-forwarding, or stores secrets.
 */
import { useMemo, useState } from "react";
import {
  applyCapacityPreset,
  buildCapacityOffer,
  CAPACITY_PRESETS,
  defaultCapacityDraft,
  type CapacityDraft,
  type CapacityPresetId,
} from "../providerCapacity.ts";
import { Badge, Checkbox, Field, Panel, Select, TextInput } from "./ui/index.tsx";

export function ProviderCapacityCard() {
  const [draft, setDraft] = useState<CapacityDraft>(() => defaultCapacityDraft());
  const built = useMemo(() => buildCapacityOffer(draft), [draft]);

  const patch = (next: Partial<CapacityDraft>) => setDraft((d) => ({ ...d, preset: "custom", ...next }));
  const onPreset = (preset: CapacityPresetId) => setDraft((d) => applyCapacityPreset(d, preset));

  return (
    <Panel
      title="Provider capacity & relay fallback (A-10 preview)"
      note="Set the idle CPU, GPU, storage, and sandbox limits you are willing to share as low-priority background work. Free sharing is the default; quote-only nexus-credit rates never hold wallets or keys. Behind NAT? Provide a relay URL—no port forwarding needed."
    >
      <div className="grid gap-3 md:grid-cols-2">
        <Field label="Resource preset" hint={draft.preset === "custom" ? "Custom limits selected." : CAPACITY_PRESETS[draft.preset].summary}>
          <Select value={draft.preset} onChange={(e) => onPreset(e.target.value as CapacityPresetId)}>
            <option value="idle">{CAPACITY_PRESETS.idle.label}</option>
            <option value="balanced">{CAPACITY_PRESETS.balanced.label}</option>
            <option value="sandbox-worker">{CAPACITY_PRESETS["sandbox-worker"].label}</option>
            <option value="custom">Custom limits</option>
          </Select>
        </Field>
        <Field label="Provider ID" hint="Letters, digits, ., _, or - (matches signed advert identity).">
          <TextInput value={draft.providerId} maxLength={128} onChange={(e) => patch({ providerId: e.target.value })} />
        </Field>
        <Field label="Shared storage (GiB)">
          <TextInput type="number" min={0} max={1000000} value={String(draft.storageGiB)} onChange={(e) => patch({ storageGiB: Number(e.target.value) })} />
        </Field>
        <Field label="Workspace quota (GiB)" hint="Must be ≤ shared storage.">
          <TextInput type="number" min={0} max={draft.storageGiB} value={String(draft.workspaceGiB)} onChange={(e) => patch({ workspaceGiB: Number(e.target.value) })} />
        </Field>
        <Field label="CPU cores (low priority)">
          <TextInput type="number" min={1} max={1024} value={String(draft.cpuCores)} onChange={(e) => patch({ cpuCores: Math.trunc(Number(e.target.value)) })} />
        </Field>
        <Field label="Max concurrent jobs / sandboxes">
          <div className="flex gap-2">
            <TextInput type="number" aria-label="Max concurrent jobs" min={1} max={1024} value={String(draft.maxJobs)} onChange={(e) => patch({ maxJobs: Math.trunc(Number(e.target.value)) })} />
            <TextInput type="number" aria-label="Max sandboxes" min={0} max={1024} value={String(draft.maxSandboxes)} onChange={(e) => patch({ maxSandboxes: Math.trunc(Number(e.target.value)) })} />
          </div>
        </Field>
        <Field label="Volunteer relay URL (no port forwarding)" hint="Public https:// or wss:// relay endpoint.">
          <TextInput value={draft.relayUrl} placeholder="wss://relay.example.org" onChange={(e) => patch({ relayUrl: e.target.value })} />
        </Field>
        <Field label="Rendezvous URL (optional)" hint="Public https:// hole-punch rendezvous endpoint.">
          <TextInput value={draft.rendezvousUrl} placeholder="https://rv.example.org" onChange={(e) => patch({ rendezvousUrl: e.target.value })} />
        </Field>
        <Field label="Direct public URL (optional)" hint="Only if this node already has a public HTTPS/WSS address.">
          <TextInput value={draft.directUrl} placeholder="https://node.example.org" onChange={(e) => patch({ directUrl: e.target.value })} />
        </Field>
      </div>

      <Checkbox
        label="Attach quote-only nexus-credit rates (no wallet or settlement)"
        hint="Off by default (free contribution). Rates are informational quotes only until Stage-3 audited settlement."
        checked={draft.paidQuotesEnabled}
        onChange={(checked) => setDraft((d) => ({ ...d, paidQuotesEnabled: checked }))}
      />
      {draft.paidQuotesEnabled && (
        <div className="grid gap-3 md:grid-cols-3">
          <Field label="Compute (micro/min)">
            <TextInput type="number" min={0} value={String(draft.computeMicroPerMin)} onChange={(e) => setDraft((d) => ({ ...d, computeMicroPerMin: Math.trunc(Number(e.target.value)) }))} />
          </Field>
          <Field label="Storage (micro/GiB-day)">
            <TextInput type="number" min={0} value={String(draft.storageMicroPerGiBDay)} onChange={(e) => setDraft((d) => ({ ...d, storageMicroPerGiBDay: Math.trunc(Number(e.target.value)) }))} />
          </Field>
          <Field label="Egress (micro/GiB)">
            <TextInput type="number" min={0} value={String(draft.egressMicroPerGiB)} onChange={(e) => setDraft((d) => ({ ...d, egressMicroPerGiB: Math.trunc(Number(e.target.value)) }))} />
          </Field>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2 text-[13px]" aria-live="polite">
        <Badge round tone={built.ok ? "ok" : "warn"}>{built.ok ? `Path: ${built.reach.path}` : "Draft incomplete"}</Badge>
        <span className="text-muted">
          {built.ok ? `${built.reach.endpoint} · low_priority_background=true` : built.error}
        </span>
      </div>
    </Panel>
  );
}
