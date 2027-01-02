/**
 * components/ProviderCapacityCard.tsx -- A10.3: Picker-first provider idle-budget & no-port-forward
 * offer designer on the Network page. Produces a validated nexus-provider-capacity/v1 preview JSON
 * (low_priority_background = true, quote-only nexus-credit optional, zero wallets/keys/transfers).
 *
 * Security: renders text as React text only (CWE-79); validates all public HTTPS/WSS URLs and bounds
 * before previewing; never starts listeners, touches router port-forwarding, or stores secrets.
 */
import { useEffect, useMemo, useState } from "react";
import {
  applyCapacityPreset,
  buildCapacityOffer,
  CAPACITY_PRESETS,
  defaultCapacityDraft,
  type CapacityDraft,
  type CapacityPresetId,
} from "../providerCapacity.ts";
import { numbers } from "../easy.ts";
import { NumberInput } from "./ui/pickers.tsx";
import { Badge, Checkbox, Field, Panel, Select, TextInput } from "./ui/index.tsx";

/**
 * A whole number of the offer, with likely values. The typed text is kept while the field is empty or unfinished, and
 * only a whole number reaches the offer, so clearing the field never turns into 0 by itself (CWE-20).
 */
function Num({ value, onChange, choices, ...rest }: { value: number; onChange: (n: number) => void; choices: number[]; min?: number; max?: number; "aria-label"?: string }) {
  const [text, setText] = useState(String(value));
  useEffect(() => setText((t) => (t.trim() !== "" && Number(t) === value ? t : String(value))), [value]);
  return <NumberInput {...rest} value={text} choices={numbers(...choices)}
    onChange={(t) => { setText(t); if (/^\d{1,9}$/.test(t.trim())) onChange(Number(t)); }} />;
}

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
          <Num min={0} max={1000000} value={draft.storageGiB} choices={[10, 50, 120, 500]} onChange={(n) => patch({ storageGiB: n })} />
        </Field>
        <Field label="Workspace quota (GiB)" hint="Must be ≤ shared storage.">
          <Num min={0} max={draft.storageGiB} value={draft.workspaceGiB} choices={[2, 10, 40]} onChange={(n) => patch({ workspaceGiB: n })} />
        </Field>
        <Field label="CPU cores (low priority)">
          <Num min={1} max={1024} value={draft.cpuCores} choices={[1, 2, 4, 8]} onChange={(n) => patch({ cpuCores: n })} />
        </Field>
        <Field label="Max concurrent jobs / sandboxes">
          <div className="flex gap-2">
            <Num aria-label="Max concurrent jobs" min={1} max={1024} value={draft.maxJobs} choices={[1, 2, 4]} onChange={(n) => patch({ maxJobs: n })} />
            <Num aria-label="Max sandboxes" min={0} max={1024} value={draft.maxSandboxes} choices={[0, 1, 2]} onChange={(n) => patch({ maxSandboxes: n })} />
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
            <Num min={0} value={draft.computeMicroPerMin} choices={[0, 10, 100, 1000]} onChange={(n) => setDraft((d) => ({ ...d, computeMicroPerMin: n }))} />
          </Field>
          <Field label="Storage (micro/GiB-day)">
            <Num min={0} value={draft.storageMicroPerGiBDay} choices={[0, 10, 100, 1000]} onChange={(n) => setDraft((d) => ({ ...d, storageMicroPerGiBDay: n }))} />
          </Field>
          <Field label="Egress (micro/GiB)">
            <Num min={0} value={draft.egressMicroPerGiB} choices={[0, 10, 100, 1000]} onChange={(n) => setDraft((d) => ({ ...d, egressMicroPerGiB: n }))} />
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
