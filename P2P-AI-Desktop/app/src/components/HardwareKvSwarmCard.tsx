/**
 * components/HardwareKvSwarmCard.tsx -- NXH-W9-01 & NXH-W9-02:
 * Picker-first Dual-Lane routing configurator (FastSingleChat + opt-in
 * SharedPrefixMultiAgentSwarm for 4..64 browser/crawl/video/transcript research
 * agents gated on Blood >= 0.0.30, default_enabled: false) and Hardware / KV
 * Advisor matrix (<8 / 8 / 16 / 24 / 48+ GB x 7 workloads) with FLM-05 1 GiB
 * OS RAM floor, 4-bucket KV accounting, KVBits hard quarantine, Gemma 4 Q8_0
 * drift, non-QAT Q4_0 0/10 needles, Agnes 3.1 Flash GGUF-only warnings, and
 * LastKV opt-in (1.81x - 2.50x) prefill penalty disclosure.
 *
 * Security / CSP:
 *   - Strict CSP: NO inline style={{...}}, NO <img>, NO <i>, React text nodes only (CWE-79).
 *   - Zero polling timers (CCR-5); picker-first controls (CCR-3); no CLI-only switches (CCR-2).
 *   - Clearly labels reference benchmark anchors as non-live estimates.
 */
import { useMemo, useState } from "react";
import {
  ADVISOR_WORKLOADS,
  adviseHardwareKv,
  BLOOD_VERSION_PRESETS,
  evaluateDualLanePolicy,
  FLM05_MIN_FREE_OS_RAM_MIB,
  formatBytesCompact,
  HARDWARE_TIERS,
  KVBITS_QUARANTINE_ID,
  LASTKV_PREFILL_PENALTY_RANGE,
  MIN_SAFE_BLOOD_VERSION,
  SWARM_AGENT_PRESETS,
  SWARM_DEFAULT_ENABLED,
  SWARM_RESEARCH_ROLES,
  type AdvisorWorkloadId,
  type HardwareTierId,
  type InferenceLane,
  type KvQuantId,
  type ModelProfileId,
  type SwarmResearchRole,
} from "../hardwareKvSwarm.ts";
import { Badge, Checkbox, Field, Panel, Select } from "./ui/index.tsx";

const RAM_OPTIONS = [
  { id: "4096", label: "4096 MiB free (OK >= 1 GiB)" },
  { id: "2048", label: "2048 MiB free (OK >= 1 GiB)" },
  { id: "1024", label: "1024 MiB free (FLM-05 floor)" },
  { id: "512", label: "512 MiB free (PAUSE < 1 GiB)" },
] as const;

const K_POOL_OPTIONS = [
  { id: "homogeneous", label: "Homogeneous k-pool [2, 2, 2]", counts: [2, 2, 2] },
  { id: "mixed", label: "Mixed k-pool [1, 4, 1] (blocked)", counts: [1, 4, 1] },
] as const;

const MODEL_PROFILE_OPTIONS: readonly { id: ModelProfileId; label: string }[] = [
  { id: "qwen4_default", label: "Qwen 4 class (calibrated default)" },
  { id: "gemma4", label: "Gemma 4 (check Q8_0 drift)" },
  { id: "agnes31_flash", label: "Agnes 3.1 Flash GGUF-only (opt-in warning)" },
  { id: "dory2_looped", label: "Dory 2.0 looped (homogeneous k-pool)" },
];

const KV_QUANT_OPTIONS: readonly { id: KvQuantId; label: string }[] = [
  { id: "FP16", label: "FP16 (exact)" },
  { id: "BF16", label: "BF16 (exact)" },
  { id: "Q8_0", label: "Q8_0 (check model drift)" },
  { id: "Q4_0", label: "Q4_0 non-QAT (0/10 needles risk)" },
];

export function HardwareKvSwarmCard() {
  const [lane, setLane] = useState<InferenceLane>("FastSingleChat");
  const [swarmEnabled, setSwarmEnabled] = useState<boolean>(SWARM_DEFAULT_ENABLED);
  const [agentCount, setAgentCount] = useState<number>(16);
  const [researchRole, setResearchRole] = useState<SwarmResearchRole>("browser");
  const [useBloodCompanion, setUseBloodCompanion] = useState<boolean>(false);
  const [bloodVersion, setBloodVersion] = useState<string>(MIN_SAFE_BLOOD_VERSION);
  const [kPoolChoice, setKPoolChoice] = useState<string>("homogeneous");

  const [tier, setTier] = useState<HardwareTierId>("16");
  const [workload, setWorkload] = useState<AdvisorWorkloadId>("browser_crawl_swarm");
  const [modelProfile, setModelProfile] = useState<ModelProfileId>("qwen4_default");
  const [kvQuant, setKvQuant] = useState<KvQuantId>("Q8_0");
  const [freeRamChoice, setFreeRamChoice] = useState<string>("4096");
  const [lastKvOptIn, setLastKvOptIn] = useState<boolean>(false);

  const freeOsRamMiB = Number(freeRamChoice);

  const dualLane = useMemo(() => {
    const counts = K_POOL_OPTIONS.find((k) => k.id === kPoolChoice)?.counts ?? [2, 2, 2];
    return evaluateDualLanePolicy({
      lane,
      swarmDefaultEnabled: swarmEnabled,
      agentCount,
      researchRole,
      useBloodCompanion,
      bloodVersion,
      freeOsRamMiB,
      loopCountsInBatch: [...counts],
    });
  }, [lane, swarmEnabled, agentCount, researchRole, useBloodCompanion, bloodVersion, freeOsRamMiB, kPoolChoice]);

  const advice = useMemo(
    () =>
      adviseHardwareKv({
        tier,
        workload,
        modelProfile,
        kvQuant,
        freeOsRamMiB,
        lastKvOptIn,
        kvBitsRequested: false,
        agnesPythonPluginRequested: false,
      }),
    [tier, workload, modelProfile, kvQuant, freeOsRamMiB, lastKvOptIn],
  );

  const buckets = advice.entry.kvBucketsBytes;

  return (
    <Panel
      title="Dual-Lane Swarm & Hardware / KV Advisor"
      note={`Keeps FastSingleChat for B=1 interactive chat and gates SharedPrefixMultiAgentSwarm (4-64 browser/crawl/video/transcript research agents) behind default_enabled: false and Blood >= ${MIN_SAFE_BLOOD_VERSION}. Matrix covers <8/8/16/24/48+ GB x 7 workloads with FLM-05 >= ${FLM05_MIN_FREE_OS_RAM_MIB} MiB free OS RAM and 4-bucket KV accounting (preview estimates; zero polling, CCR-5).`}
      actions={
        <div className="flex flex-wrap gap-2">
          <Badge round tone={dualLane.admitted ? "ok" : "warn"}>
            {`Lane: ${dualLane.effectiveLane}`}
          </Badge>
          <Badge round tone="err">
            {`${KVBITS_QUARANTINE_ID}: hard quarantined`}
          </Badge>
        </div>
      }
    >
      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Active lane decision</div>
          <div className="truncate font-mono text-sm font-bold">{dualLane.effectiveLane}</div>
          <div className="text-xs text-muted">
            {dualLane.admitted ? "Policy admitted" : `Fallback (${dualLane.reasonCodes.length} gate)`}
          </div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">Blood toolchain gate</div>
          <div className="text-lg font-bold">
            {useBloodCompanion ? (dualLane.bloodGatePassed ? `OK (${bloodVersion})` : "BLOCKED") : "Native lane"}
          </div>
          <div className="text-xs text-muted">{`Min safe: >= ${MIN_SAFE_BLOOD_VERSION}`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">{`FLM-05 RAM floor (>= ${FLM05_MIN_FREE_OS_RAM_MIB} MiB)`}</div>
          <div className="text-lg font-bold">{advice.flm05Ok ? "Healthy" : "Paused"}</div>
          <div className="text-xs text-muted">{`${freeOsRamMiB} MiB free OS RAM`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">4-bucket KV total (est.)</div>
          <div className="text-lg font-bold">{formatBytesCompact(advice.totalKvBytes)}</div>
          <div className="text-xs text-muted">{`Recommended KV: ${advice.entry.recommendedKvQuant}`}</div>
        </div>
      </div>

      <div className="grid gap-3 border-t border-line pt-3 md:grid-cols-3">
        <Field label="Inference lane picker">
          <Select value={lane} onChange={(e) => setLane(e.target.value as InferenceLane)}>
            <option value="FastSingleChat">FastSingleChat (B=1 default)</option>
            <option value="SharedPrefixMultiAgentSwarm">SharedPrefixMultiAgentSwarm (4-64 agents)</option>
          </Select>
        </Field>
        <Field label="Swarm agent count (4..64)">
          <Select value={String(agentCount)} onChange={(e) => setAgentCount(Number(e.target.value))}>
            {SWARM_AGENT_PRESETS.map((n) => (
              <option key={n} value={String(n)}>{`${n} lightweight agents`}</option>
            ))}
          </Select>
        </Field>
        <Field label="Research role">
          <Select value={researchRole} onChange={(e) => setResearchRole(e.target.value as SwarmResearchRole)}>
            {SWARM_RESEARCH_ROLES.map((r) => (
              <option key={r} value={r}>{r}</option>
            ))}
          </Select>
        </Field>
        <Field label="Dory 2.0 loop-count pool">
          <Select value={kPoolChoice} onChange={(e) => setKPoolChoice(e.target.value)}>
            {K_POOL_OPTIONS.map((k) => (
              <option key={k.id} value={k.id}>{k.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="llama.blood companion version">
          <Select
            value={bloodVersion}
            disabled={!useBloodCompanion}
            onChange={(e) => setBloodVersion(e.target.value)}
          >
            {BLOOD_VERSION_PRESETS.map((b) => (
              <option key={b.id} value={b.id}>{b.label}</option>
            ))}
          </Select>
        </Field>
        <div className="flex flex-col justify-center gap-1">
          <Checkbox
            label="Enable swarm lane (default_enabled: false)"
            hint="Stays off by default; requires FLM-05 >= 1 GiB free OS RAM and homogeneous k-pools."
            checked={swarmEnabled}
            onChange={setSwarmEnabled}
          />
          <Checkbox
            label="Opt in to llama.blood companion"
            hint={`Requires patched Blood >= ${MIN_SAFE_BLOOD_VERSION} (15 GHSAs affect <= 0.0.28).`}
            checked={useBloodCompanion}
            onChange={setUseBloodCompanion}
          />
        </div>
      </div>

      <div className="rounded-lg border border-line bg-well p-3 text-xs text-muted" aria-live="polite">
        <div className="font-semibold text-fg">{dualLane.summary}</div>
        {lane === "SharedPrefixMultiAgentSwarm" && (
          <div className="mt-1">
            {`Est. prefix KV (non-live ref): ${formatBytesCompact(dualLane.sharedPrefixEstimateBytes)} shared vs ${formatBytesCompact(dualLane.unsharedPrefixEstimateBytes)} unshared · ${dualLane.referenceAnchorNote}`}
          </div>
        )}
      </div>

      <div className="grid gap-3 border-t border-line pt-3 md:grid-cols-3">
        <Field label="Hardware tier (<8/8/16/24/48+ GB)">
          <Select value={tier} onChange={(e) => setTier(e.target.value as HardwareTierId)}>
            {HARDWARE_TIERS.map((t) => (
              <option key={t.id} value={t.id}>{t.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Workload (7 matrix rows)">
          <Select value={workload} onChange={(e) => setWorkload(e.target.value as AdvisorWorkloadId)}>
            {ADVISOR_WORKLOADS.map((w) => (
              <option key={w.id} value={w.id}>{w.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Free OS RAM (FLM-05)">
          <Select value={freeRamChoice} onChange={(e) => setFreeRamChoice(e.target.value)}>
            {RAM_OPTIONS.map((r) => (
              <option key={r.id} value={r.id}>{r.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="Model profile">
          <Select value={modelProfile} onChange={(e) => setModelProfile(e.target.value as ModelProfileId)}>
            {MODEL_PROFILE_OPTIONS.map((m) => (
              <option key={m.id} value={m.id}>{m.label}</option>
            ))}
          </Select>
        </Field>
        <Field label="KV cache quantization">
          <Select value={kvQuant} onChange={(e) => setKvQuant(e.target.value as KvQuantId)}>
            {KV_QUANT_OPTIONS.map((q) => (
              <option key={q.id} value={q.id}>{q.label}</option>
            ))}
          </Select>
        </Field>
        <div className="flex flex-col justify-center gap-1">
          <Checkbox
            label={`Opt in to LastKV (${LASTKV_PREFILL_PENALTY_RANGE[0].toFixed(2)}x-${LASTKV_PREFILL_PENALTY_RANGE[1].toFixed(2)}x prefill penalty)`}
            hint="Only advised when 100K-1M context exceeds VRAM; never auto-enabled."
            checked={lastKvOptIn}
            onChange={setLastKvOptIn}
          />
          <Checkbox
            label="KVBits helper (hard quarantined - disabled)"
            hint="Non-OSI MIT + No-Claude license quarantine (arXiv:2612.40502); cannot be enabled."
            checked={false}
            disabled
            onChange={() => undefined}
          />
        </div>
      </div>

      <div className="rounded-lg border border-line bg-well p-3 text-xs">
        <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-fg">{`Advisor recommendation (${tier} GB · ${workload})`}</span>
          <Badge round tone={advice.admitted ? "ok" : "err"}>
            {advice.admitted ? "Admitted" : "Blocked / warning"}
          </Badge>
        </div>
        <div className="text-muted">{advice.entry.recommendedStrategy}</div>
        <div className="mt-2 font-mono text-muted">
          {`4-bucket KV: weights ${formatBytesCompact(buckets.weights)} · ssm ${formatBytesCompact(buckets.ssm)} · hot_kv ${formatBytesCompact(buckets.hotKv)} · cold_ssd ${formatBytesCompact(buckets.coldSsd)} · total ${formatBytesCompact(advice.totalKvBytes)}`}
        </div>
        {advice.lastKvPrefillPenaltyRange && (
          <div className="mt-2 rounded-md border border-line bg-warn-soft px-2.5 py-1.5 text-warn">
            {`LastKV opt-in prefill penalty range: (${advice.lastKvPrefillPenaltyRange[0].toFixed(2)}x, ${advice.lastKvPrefillPenaltyRange[1].toFixed(2)}x) slower TTFT/prefill.`}
          </div>
        )}
        {advice.blockReasons.length > 0 && (
          <div role="alert" className="mt-2 rounded-md border border-line bg-err-soft px-2.5 py-1.5 text-err">
            {`Blocked: ${advice.blockReasons.join(", ")}`}
          </div>
        )}
        <ul className="mb-0 mt-2 flex list-disc flex-col gap-1 pl-4 text-muted">
          {advice.warnings.map((w) => (
            <li key={w}>{w}</li>
          ))}
        </ul>
      </div>
    </Panel>
  );
}
