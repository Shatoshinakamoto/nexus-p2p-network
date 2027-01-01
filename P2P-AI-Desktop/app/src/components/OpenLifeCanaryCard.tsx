/**
 * components/OpenLifeCanaryCard.tsx -- GUI-UNIV-02 & NXH-CON-06:
 * Picker-first autonomous OpenLife safety controls (default_enabled: false,
 * >= 60 s wake floor, daily spend cap, PAUSED_NEEDS_HUMAN CAPTCHA pause,
 * unsolicited-token quarantine with auto_claimed: false), <= 2-probe Canary
 * Governor demotion board, and private/trusted/public residency + HHI > 0.25
 * concentration preview card.
 *
 * Security:
 *   - Calls /v1/governance/openlife-eval, /v1/governance/canary-probe, and
 *     /v1/governance/residency-hhi strictly through the existing src/ipc.ts
 *     Tauri IPC wrapper and src/waitDagGateway.ts validators on explicit button
 *     press only (zero polling, CCR-5). Degrades cleanly to local preview when
 *     no setup folder or live IPC bridge is connected.
 *   - Never fabricates live SHA-256 receipts or on-chain balances; surfaces a
 *     uniform "Session not found" state on HTTP 404 (CWE-203, CWE-639).
 *   - Renders all IDs, tokens, versions, and states as React text nodes only
 *     (CWE-79), with no inline styles (CSP style-src 'self'), no <img>, and
 *     no <i> elements.
 *   - Enforces CCR-2 (no CLI-only switches) and CCR-3 (pickers before text boxes).
 */
import { useMemo, useState } from "react";
import * as ipc from "../ipc.ts";
import { useApp } from "../state.tsx";
import {
  buildCanaryProbeRequest,
  buildOpenLifeEvalRequest,
  buildResidencyHhiRequest,
  invokeGatewayRoute,
  parseCanaryProbeResponse,
  parseOpenLifeEvalResponse,
  parseResidencyHhiResponse,
  UNIFORM_NOT_FOUND_MESSAGE,
  type GatewayClientError,
} from "../waitDagGateway.ts";
import { Badge, Button, Checkbox, Field, Panel, Select } from "./ui/index.tsx";
import {
  CANARY_MAX_FAILED_PROBES,
  evaluateOpenLifePreview,
  evaluateResidencyPreview,
  formatCreditsFromMicro,
  HHI_ALERT_THRESHOLD,
  initialCanaryPreviewState,
  initialQuarantinedTokens,
  OPENLIFE_DEFAULT_ENABLED,
  OPENLIFE_MIN_WAKE_SECS,
  OPENLIFE_SPEND_CAP_PRESETS_MICRO,
  OPENLIFE_WAKE_PRESETS_SECS,
  RESIDENCY_TIERS,
  stepCanaryPreview,
  type ResidencyTier,
} from "./OpenLifeCanaryModel.ts";

const OPENLIFE_SCENARIOS = [
  { id: "normal", label: "Routine bounded wake", captcha: false, attemptClaim: false, proposedMicro: 500_000 },
  { id: "captcha", label: "CAPTCHA gate (PAUSED_NEEDS_HUMAN)", captcha: true, attemptClaim: false, proposedMicro: 0 },
  { id: "airdrop", label: "Attempt auto-claim unsolicited token", captcha: false, attemptClaim: true, proposedMicro: 0 },
  { id: "over_cap", label: "Overspend daily cap", captcha: false, attemptClaim: false, proposedMicro: 150_000_000 },
] as const;

const HHI_PRESETS = [
  { id: "balanced", label: "Balanced [25, 25, 25, 25] (HHI = 0.25)", shares: [25, 25, 25, 25] },
  { id: "concentrated", label: "Concentrated [70, 20, 10] (HHI = 0.54)", shares: [70, 20, 10] },
] as const;

const CANDIDATE_VERSION = "v1.3.0-rc1";

type LiveStatus = "preview" | "synced" | "not_found" | "error";

const PROBE_KIND_OPTIONS = [
  { id: "healthy", label: "Healthy 200 (drift 0.02)", statusCode: 200, driftScore: 0.02, hasNaN: false },
  { id: "5xx", label: "Fail 503 (HTTP 5xx)", statusCode: 503, driftScore: 0.02, hasNaN: false },
  { id: "nan", label: "Fail NaN (non-finite metric)", statusCode: 200, driftScore: 0.0, hasNaN: true },
  { id: "drift", label: "Fail Drift (score 0.42)", statusCode: 200, driftScore: 0.42, hasNaN: false },
] as const;

type ProbeKindId = (typeof PROBE_KIND_OPTIONS)[number]["id"];

export function OpenLifeCanaryCard() {
  const app = useApp();
  const dir = app.dir.trim();

  const [defaultEnabled, setDefaultEnabled] = useState(OPENLIFE_DEFAULT_ENABLED);
  const [wakeSecs, setWakeSecs] = useState<number>(300);
  const [dailyCapMicro, setDailyCapMicro] = useState<number>(5_000_000);
  const [scenarioId, setScenarioId] = useState<string>("normal");
  const [quarantinedTokens] = useState<string[]>(() => initialQuarantinedTokens());

  const [canary, setCanary] = useState(() => initialCanaryPreviewState("svc-infer", "v1.2.0"));
  const [probeKind, setProbeKind] = useState<ProbeKindId>("healthy");

  const [dataTier, setDataTier] = useState<ResidencyTier>("private");
  const [targetTier, setTargetTier] = useState<ResidencyTier>("private");
  const [hhiPresetId, setHhiPresetId] = useState<string>("balanced");

  const [liveBusy, setLiveBusy] = useState(false);
  const [liveStatus, setLiveStatus] = useState<LiveStatus>("preview");
  const [liveNote, setLiveNote] = useState<string>("");
  const [liveError, setLiveError] = useState<string | null>(null);
  const [liveCanaryReceipt, setLiveCanaryReceipt] = useState<string | null>(null);
  const [livePolicyDigest, setLivePolicyDigest] = useState<string | null>(null);

  const openLife = useMemo(() => {
    const scenario = OPENLIFE_SCENARIOS.find((s) => s.id === scenarioId) ?? OPENLIFE_SCENARIOS[0];
    return evaluateOpenLifePreview({
      defaultEnabled,
      wakeIntervalSecs: wakeSecs,
      dailySpendCapMicroCredits: dailyCapMicro,
      spentTodayMicroCredits: 0,
      proposedSpendMicroCredits: scenario.proposedMicro,
      captchaEncountered: scenario.captcha,
      unsolicitedTokens: quarantinedTokens,
      attemptAutoClaimUnsolicited: scenario.attemptClaim,
    });
  }, [defaultEnabled, wakeSecs, dailyCapMicro, scenarioId, quarantinedTokens]);

  const residency = useMemo(() => {
    const shares = HHI_PRESETS.find((p) => p.id === hhiPresetId)?.shares ?? [25, 25, 25, 25];
    return evaluateResidencyPreview(dataTier, targetTier, [...shares]);
  }, [dataTier, targetTier, hhiPresetId]);

  function runProbe(kind: "healthy" | "5xx" | "nan" | "drift") {
    const probe =
      kind === "healthy"
        ? { candidateVersion: CANDIDATE_VERSION, statusCode: 200, driftScore: 0.02 }
        : kind === "5xx"
          ? { candidateVersion: CANDIDATE_VERSION, statusCode: 503, driftScore: 0.02 }
          : kind === "nan"
            ? { candidateVersion: CANDIDATE_VERSION, statusCode: 200, driftScore: 0.0, hasNaN: true }
            : { candidateVersion: CANDIDATE_VERSION, statusCode: 200, driftScore: 0.42 };
    setCanary((prev) => stepCanaryPreview(prev, probe));
  }

  function applyLiveError(err: GatewayClientError) {
    if (err.kind === "not_found") {
      setLiveStatus("not_found");
      setLiveError(UNIFORM_NOT_FOUND_MESSAGE);
      setLiveNote("");
      return;
    }
    if (err.kind === "unavailable") {
      setLiveStatus("preview");
      setLiveError(null);
      setLiveNote(err.message);
      return;
    }
    setLiveStatus("error");
    setLiveError(err.message);
    setLiveNote("");
  }

  async function handleEvalOpenLifeLive() {
    const scenario = OPENLIFE_SCENARIOS.find((s) => s.id === scenarioId) ?? OPENLIFE_SCENARIOS[0];
    const payload = {
      default_enabled: defaultEnabled,
      wake_interval_secs: wakeSecs,
      daily_spend_cap_micro_credits: dailyCapMicro,
      spent_today_micro_credits: 0,
      proposed_spend_micro_credits: scenario.proposedMicro,
      captcha_encountered: scenario.captcha,
      unsolicited_tokens: [...quarantinedTokens],
      attempt_auto_claim_unsolicited: scenario.attemptClaim,
    };
    const req = buildOpenLifeEvalRequest(payload);
    if (!req.ok) {
      applyLiveError(req.error);
      return;
    }
    if (!dir) {
      setLiveStatus("preview");
      setLiveError(null);
      setLiveNote("Open a gateway setup folder on the Setup page to call /v1/governance/openlife-eval; showing local preview only.");
      return;
    }
    setLiveBusy(true);
    const res = await invokeGatewayRoute(
      () => ipc.openLifeEval(dir, JSON.parse(req.body)),
      parseOpenLifeEvalResponse,
    );
    setLiveBusy(false);
    if (!res.ok) {
      applyLiveError(res.error);
      return;
    }
    setLiveStatus("synced");
    setLiveError(null);
    setLiveNote(
      `Live OpenLife verdict: ${res.value.state} (allowed=${String(res.value.allowed)}, auto_claimed=${String(res.value.auto_claimed)}, wake=${res.value.effective_wake_secs}s).`,
    );
  }

  async function handleCanaryProbeLive() {
    const option = PROBE_KIND_OPTIONS.find((p) => p.id === probeKind) ?? PROBE_KIND_OPTIONS[0];
    const payload = {
      service_id: canary.serviceId,
      last_known_good: canary.lastKnownGood,
      max_failed_probes: CANARY_MAX_FAILED_PROBES,
      max_drift: canary.maxDrift,
      probe: {
        candidate_version: CANDIDATE_VERSION,
        status_code: option.statusCode,
        drift_score: option.driftScore,
        has_nan: option.hasNaN,
      },
    };
    const req = buildCanaryProbeRequest(payload);
    if (!req.ok) {
      applyLiveError(req.error);
      return;
    }
    if (!dir) {
      setLiveStatus("preview");
      setLiveError(null);
      setLiveNote("Open a gateway setup folder on the Setup page to call /v1/governance/canary-probe; showing local preview only.");
      return;
    }
    setLiveBusy(true);
    const res = await invokeGatewayRoute(
      () => ipc.canaryProbe(dir, JSON.parse(req.body)),
      parseCanaryProbeResponse,
    );
    setLiveBusy(false);
    if (!res.ok) {
      applyLiveError(res.error);
      return;
    }
    setCanary((prev) => ({
      ...prev,
      activeVersion: res.value.active_version,
      candidateVersion: res.value.candidate_version,
      lastKnownGood: res.value.last_known_good,
      failedProbes: res.value.failed_probes,
      maxFailedProbes: res.value.max_failed_probes,
      probeSeq: res.value.probe_seq,
      demoted: res.value.demoted,
      state: res.value.state,
      triggerReason: res.value.trigger_reason ?? "",
      previewTag: `live-seq-${res.value.probe_seq}`,
    }));
    setLiveCanaryReceipt(res.value.receipt_sha256);
    setLiveStatus("synced");
    setLiveError(null);
    setLiveNote(
      `Live canary probe #${res.value.probe_seq}: ${res.value.state} (active=${res.value.active_version}).`,
    );
  }

  async function handleResidencyLive() {
    const shares = HHI_PRESETS.find((p) => p.id === hhiPresetId)?.shares ?? [25, 25, 25, 25];
    const req = buildResidencyHhiRequest({
      data_residency: dataTier,
      target_residency: targetTier,
      allow_public_fallback: false,
      provider_shares: [...shares],
    });
    if (!req.ok) {
      applyLiveError(req.error);
      return;
    }
    if (!dir) {
      setLiveStatus("preview");
      setLiveError(null);
      setLiveNote("Open a gateway setup folder on the Setup page to call /v1/governance/residency-hhi; showing local preview only.");
      return;
    }
    setLiveBusy(true);
    const res = await invokeGatewayRoute(
      () => ipc.residencyHhi(dir, JSON.parse(req.body)),
      parseResidencyHhiResponse,
    );
    setLiveBusy(false);
    if (!res.ok) {
      applyLiveError(res.error);
      return;
    }
    setLivePolicyDigest(res.value.policy_digest_sha256);
    setLiveStatus("synced");
    setLiveError(null);
    setLiveNote(
      `Live residency check: ${res.value.allowed ? "permitted" : "blocked"} (${res.value.reason}), HHI=${res.value.hhi.toFixed(2)}.`,
    );
  }

  function resetAll() {
    setDefaultEnabled(OPENLIFE_DEFAULT_ENABLED);
    setWakeSecs(300);
    setDailyCapMicro(5_000_000);
    setScenarioId("normal");
    setCanary(initialCanaryPreviewState("svc-infer", "v1.2.0"));
    setProbeKind("healthy");
    setDataTier("private");
    setTargetTier("private");
    setHhiPresetId("balanced");
    setLiveStatus("preview");
    setLiveNote("");
    setLiveError(null);
    setLiveCanaryReceipt(null);
    setLivePolicyDigest(null);
  }

  const liveBadgeTone =
    liveStatus === "synced" ? "ok" : liveStatus === "not_found" || liveStatus === "error" ? "err" : "info";
  const liveBadgeLabel =
    liveStatus === "synced"
      ? "Live synced"
      : liveStatus === "not_found"
        ? UNIFORM_NOT_FOUND_MESSAGE
        : liveStatus === "error"
          ? "Gateway error"
          : "Preview only";

  const openLifeTone =
    openLife.state === "PAUSED_NEEDS_HUMAN" || openLife.state === "QUARANTINED_UNSOLICITED_TOKEN"
      ? "warn"
      : openLife.allowed
        ? "ok"
        : "muted";

  return (
    <Panel
      title="OpenLife guardrails, canary demotion & residency pinning"
      note="Autonomous agents stay disabled by default (default_enabled: false) with a >= 60 s wake floor, daily spend caps, PAUSED_NEEDS_HUMAN CAPTCHA pause, unsolicited-token quarantine (auto_claimed: false), <= 2-probe canary demotion, and private/trusted/public residency pinning. Live calls run on explicit button press only via Tauri IPC (zero polling, CCR-5)."
      actions={
        <div className="flex flex-wrap gap-2">
          <Badge round tone={liveBadgeTone}>{liveBadgeLabel}</Badge>
          <Button onClick={resetAll}>Reset preview</Button>
        </div>
      }
    >
      <div className="flex flex-wrap items-end gap-2 rounded-lg border border-line bg-well p-3">
        <Field label="Live canary probe picker" className="min-w-[220px] flex-1">
          <Select value={probeKind} onChange={(e) => setProbeKind(e.target.value as ProbeKindId)}>
            {PROBE_KIND_OPTIONS.map((p) => (
              <option key={p.id} value={p.id}>{p.label}</option>
            ))}
          </Select>
        </Field>
        <Button className="min-h-8 px-2.5 text-xs" disabled={liveBusy} onClick={() => void handleEvalOpenLifeLive()}>
          Eval OpenLife live
        </Button>
        <Button className="min-h-8 px-2.5 text-xs" disabled={liveBusy} onClick={() => void handleCanaryProbeLive()}>
          Send canary probe live
        </Button>
        <Button className="min-h-8 px-2.5 text-xs" disabled={liveBusy} onClick={() => void handleResidencyLive()}>
          Check residency live
        </Button>
        {liveError && (
          <div role="alert" className="w-full rounded-md border border-line bg-err-soft px-3 py-2 text-xs text-err">
            {liveError}
          </div>
        )}
        {!liveError && liveNote && (
          <div role="status" className="w-full rounded-md border border-line bg-panel px-3 py-2 text-xs text-muted">
            {liveNote}
          </div>
        )}
        {liveCanaryReceipt && (
          <div className="w-full truncate font-mono text-xs text-muted">
            {`Live canary receipt SHA-256: ${liveCanaryReceipt}`}
          </div>
        )}
        {livePolicyDigest && (
          <div className="w-full truncate font-mono text-xs text-muted">
            {`Live residency digest SHA-256: ${livePolicyDigest}`}
          </div>
        )}
      </div>
      <div className="grid gap-3 md:grid-cols-4">
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">OpenLife state</div>
          <div className="truncate font-mono text-sm font-bold">{openLife.state}</div>
          <div className="text-xs text-muted">{`auto_claimed: ${String(openLife.autoClaimed)}`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">{`Wake floor (>= ${OPENLIFE_MIN_WAKE_SECS}s)`}</div>
          <div className="text-lg font-bold">{`${wakeSecs}s`}</div>
          <div className="text-xs text-muted">{`Effective: ${openLife.effectiveWakeSecs}s`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">{`Canary failures (max ${CANARY_MAX_FAILED_PROBES})`}</div>
          <div className="text-lg font-bold">{`${canary.failedProbes} / ${canary.maxFailedProbes}`}</div>
          <div className="text-xs text-muted">{`Active: ${canary.activeVersion}`}</div>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="text-xs text-muted">{`Residency & HHI (alert > ${HHI_ALERT_THRESHOLD})`}</div>
          <div className="text-lg font-bold">{residency.allowed ? "Pinned OK" : "Blocked"}</div>
          <div className="text-xs text-muted">{`HHI: ${residency.hhi.toFixed(2)} (${residency.hhiStatus})`}</div>
        </div>
      </div>

      <div className="grid gap-3 border-t border-line pt-3 md:grid-cols-3">
        <Field label="Opt-in switch (off by default)">
          <Checkbox
            label="Enable autonomous OpenLife preview"
            hint="Always false by default; enabling still enforces wake floor, spend cap, CAPTCHA pause, and token quarantine."
            checked={defaultEnabled}
            onChange={setDefaultEnabled}
          />
        </Field>
        <Field label="Wake interval preset">
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Wake interval presets">
            {OPENLIFE_WAKE_PRESETS_SECS.map((secs) => (
              <Button
                key={secs}
                variant={wakeSecs === secs ? "primary" : "default"}
                className="min-h-8 px-2.5 text-xs"
                onClick={() => setWakeSecs(secs)}
              >
                {`${secs}s`}
              </Button>
            ))}
          </div>
        </Field>
        <Field label="Daily spend cap preset">
          <Select
            value={String(dailyCapMicro)}
            onChange={(e) => setDailyCapMicro(Number(e.target.value))}
          >
            {OPENLIFE_SPEND_CAP_PRESETS_MICRO.map((cap) => (
              <option key={cap} value={String(cap)}>{formatCreditsFromMicro(cap)}</option>
            ))}
          </Select>
        </Field>
      </div>

      <div className="grid gap-3 md:grid-cols-2">
        <Field label="OpenLife safety scenario">
          <Select value={scenarioId} onChange={(e) => setScenarioId(e.target.value)}>
            {OPENLIFE_SCENARIOS.map((s) => (
              <option key={s.id} value={s.id}>{s.label}</option>
            ))}
          </Select>
        </Field>
        <div className="rounded-lg border border-line bg-well p-3 text-xs">
          <div className="mb-1 flex flex-wrap items-center gap-2">
            <Badge round tone={openLifeTone}>{openLife.state}</Badge>
            <span className="text-muted">{`Remaining: ${formatCreditsFromMicro(openLife.remainingDailyMicroCredits)}`}</span>
          </div>
          <p className="m-0 text-muted">{openLife.reason}</p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {openLife.quarantinedTokens.map((tok) => (
              <Badge key={tok} round tone="warn">{`quarantined: ${tok}`}</Badge>
            ))}
          </div>
        </div>
      </div>

      <div className="grid gap-3 border-t border-line pt-3 md:grid-cols-2">
        <div className="rounded-lg border border-line bg-well p-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-fg">{`Canary Governor (${canary.serviceId})`}</span>
            <Badge round tone={canary.demoted ? "err" : canary.failedProbes > 0 ? "warn" : "ok"}>
              {canary.state}
            </Badge>
          </div>
          <div className="mb-2 text-xs text-muted">
            {`lastKnownGood: ${canary.lastKnownGood} · active: ${canary.activeVersion} · probe #${canary.probeSeq}`}
          </div>
          <div className="flex flex-wrap gap-1.5">
            <Button className="min-h-8 px-2.5 text-xs" onClick={() => runProbe("healthy")}>Healthy 200</Button>
            <Button className="min-h-8 px-2.5 text-xs" variant="danger" onClick={() => runProbe("5xx")}>Fail 503</Button>
            <Button className="min-h-8 px-2.5 text-xs" variant="danger" onClick={() => runProbe("nan")}>Fail NaN</Button>
            <Button className="min-h-8 px-2.5 text-xs" variant="danger" onClick={() => runProbe("drift")}>Fail Drift</Button>
          </div>
          {canary.triggerReason !== "" && (
            <div className="mt-2 text-xs text-muted">{`Last trigger: ${canary.triggerReason}`}</div>
          )}
        </div>

        <div className="rounded-lg border border-line bg-well p-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-fg">Residency Pinning & HHI Alert</span>
            <Badge round tone={residency.allowed ? "ok" : "err"}>
              {residency.allowed ? "permitted" : "blocked"}
            </Badge>
          </div>
          <div className="grid gap-2 md:grid-cols-3">
            <Field label="Data tier">
              <Select value={dataTier} onChange={(e) => setDataTier(e.target.value as ResidencyTier)}>
                {RESIDENCY_TIERS.map((tier) => (
                  <option key={tier} value={tier}>{tier}</option>
                ))}
              </Select>
            </Field>
            <Field label="Target tier">
              <Select value={targetTier} onChange={(e) => setTargetTier(e.target.value as ResidencyTier)}>
                {RESIDENCY_TIERS.map((tier) => (
                  <option key={tier} value={tier}>{tier}</option>
                ))}
              </Select>
            </Field>
            <Field label="Provider mix">
              <Select value={hhiPresetId} onChange={(e) => setHhiPresetId(e.target.value)}>
                {HHI_PRESETS.map((p) => (
                  <option key={p.id} value={p.id}>{p.label}</option>
                ))}
              </Select>
            </Field>
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-2 text-xs" aria-live="polite">
            <span className="text-muted">{residency.reason}</span>
            {residency.hhiAlert && (
              <Badge round tone="warn">hhi_provider_concentration_alert</Badge>
            )}
          </div>
        </div>
      </div>
    </Panel>
  );
}
