/**
 * components/OpenLifeCanaryCard.tsx -- GUI-UNIV-02 & NXH-CON-06:
 * Picker-first autonomous OpenLife safety controls (default_enabled: false,
 * >= 60 s wake floor, daily spend cap, PAUSED_NEEDS_HUMAN CAPTCHA pause,
 * unsolicited-token quarantine with auto_claimed: false), <= 2-probe Canary
 * Governor demotion board, and private/trusted/public residency + HHI > 0.25
 * concentration preview card.
 *
 * Security:
 *   - Preview-only until live Tauri IPC wiring connects to gateway routes
 *     /v1/governance/openlife-eval, /v1/governance/canary-probe, and
 *     /v1/governance/residency-hhi: never fabricates live SHA-256 receipts or
 *     on-chain balances.
 *   - Renders all IDs, tokens, versions, and states as React text nodes only
 *     (CWE-79), with no inline styles (CSP style-src 'self'), no <img>, and
 *     no <i> elements.
 *   - Enforces CCR-2 (no CLI-only switches) and CCR-3 (pickers before text boxes).
 */
import { useMemo, useState } from "react";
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

export function OpenLifeCanaryCard() {
  const [defaultEnabled, setDefaultEnabled] = useState(OPENLIFE_DEFAULT_ENABLED);
  const [wakeSecs, setWakeSecs] = useState<number>(300);
  const [dailyCapMicro, setDailyCapMicro] = useState<number>(5_000_000);
  const [scenarioId, setScenarioId] = useState<string>("normal");
  const [quarantinedTokens] = useState<string[]>(() => initialQuarantinedTokens());

  const [canary, setCanary] = useState(() => initialCanaryPreviewState("svc-infer", "v1.2.0"));

  const [dataTier, setDataTier] = useState<ResidencyTier>("private");
  const [targetTier, setTargetTier] = useState<ResidencyTier>("private");
  const [hhiPresetId, setHhiPresetId] = useState<string>("balanced");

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

  function resetAll() {
    setDefaultEnabled(OPENLIFE_DEFAULT_ENABLED);
    setWakeSecs(300);
    setDailyCapMicro(5_000_000);
    setScenarioId("normal");
    setCanary(initialCanaryPreviewState("svc-infer", "v1.2.0"));
    setDataTier("private");
    setTargetTier("private");
    setHhiPresetId("balanced");
  }

  const openLifeTone =
    openLife.state === "PAUSED_NEEDS_HUMAN" || openLife.state === "QUARANTINED_UNSOLICITED_TOKEN"
      ? "warn"
      : openLife.allowed
        ? "ok"
        : "muted";

  return (
    <Panel
      title="OpenLife guardrails, canary demotion & residency pinning (preview)"
      note="Autonomous agents stay disabled by default (default_enabled: false) with a >= 60 s wake floor, daily spend caps, PAUSED_NEEDS_HUMAN CAPTCHA pause, unsolicited-token quarantine (auto_claimed: false), <= 2-probe canary demotion, and private/trusted/public residency pinning. Preview only until live gateway IPC is wired."
      actions={
        <div className="flex flex-wrap gap-2">
          <Badge round tone="info">Preview only</Badge>
          <Button onClick={resetAll}>Reset preview</Button>
        </div>
      }
    >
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
