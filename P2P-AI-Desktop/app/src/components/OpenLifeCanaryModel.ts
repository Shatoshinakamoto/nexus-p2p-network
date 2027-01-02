/**
 * components/OpenLifeCanaryModel.ts -- Pure TypeScript state/policy preview helpers
 * for OpenLifeCanaryCard.tsx (GUI-UNIV-02, NXH-CON-06, NXH-PROD-06, NXH-ENT-07).
 *
 * Parity: matches Go internal/wave4gov/governance.go constants and decisions:
 *   - OpenLife: default_enabled=false, >= 60 s wake floor, daily spend cap,
 *     PAUSED_NEEDS_HUMAN CAPTCHA pause, unsolicited-token quarantine (auto_claimed=false).
 *   - CanaryGovernor: <= 2-probe NaN/drift/5xx demotion to lastKnownGood.
 *   - Residency & HHI: private/trusted/public pinning (private never routes to public)
 *     plus Black-Hole v7.1 HHI > 0.25 concentration alert.
 *
 * Security:
 *   - Pure deterministic preview helpers with no DOM, network, wallet, or secret access.
 *   - Strict finite numeric bounds and allow-lists (CWE-20, CWE-400).
 */

export const OPENLIFE_DEFAULT_ENABLED = false;
export const OPENLIFE_MIN_WAKE_SECS = 60;
export const OPENLIFE_WAKE_PRESETS_SECS = [30, 60, 300, 900] as const;
export const OPENLIFE_SPEND_CAP_PRESETS_MICRO = [0, 5_000_000, 25_000_000, 100_000_000] as const;
export const CANARY_MAX_FAILED_PROBES = 2;
export const CANARY_DEFAULT_MAX_DRIFT = 0.15;
export const HHI_ALERT_THRESHOLD = 0.25;
export const RESIDENCY_TIERS = ["private", "trusted", "public"] as const;

export type ResidencyTier = (typeof RESIDENCY_TIERS)[number];

export interface OpenLifePreviewInput {
  defaultEnabled: boolean;
  wakeIntervalSecs: number;
  dailySpendCapMicroCredits: number;
  spentTodayMicroCredits: number;
  proposedSpendMicroCredits: number;
  captchaEncountered: boolean;
  unsolicitedTokens: readonly string[];
  attemptAutoClaimUnsolicited: boolean;
}

export interface OpenLifePreviewResult {
  allowed: boolean;
  state: string;
  reason: string;
  requiresHuman: boolean;
  effectiveWakeSecs: number;
  remainingDailyMicroCredits: number;
  autoClaimed: false;
  quarantinedTokens: string[];
}

export interface CanaryProbeInput {
  candidateVersion: string;
  statusCode: number;
  driftScore: number;
  hasNaN?: boolean;
}

export interface CanaryPreviewState {
  serviceId: string;
  lastKnownGood: string;
  activeVersion: string;
  candidateVersion: string;
  maxFailedProbes: number;
  maxDrift: number;
  failedProbes: number;
  probeSeq: number;
  demoted: boolean;
  state: string;
  triggerReason: string;
  previewTag: string;
}

export interface ResidencyPreviewResult {
  allowed: boolean;
  dataResidency: ResidencyTier;
  targetResidency: ResidencyTier;
  reason: string;
  hhi: number;
  hhiThreshold: number;
  hhiAlert: boolean;
  hhiStatus: "unmeasured" | "healthy" | "concentrated";
  alerts: string[];
}

export function formatCreditsFromMicro(micro: number): string {
  const safe = Number.isFinite(micro) && micro >= 0 ? micro : 0;
  return `${(safe / 1_000_000).toFixed(2)} cr`;
}

export function evaluateOpenLifePreview(input: OpenLifePreviewInput): OpenLifePreviewResult {
  const seen = new Set<string>();
  const quarantinedTokens: string[] = [];
  for (const raw of input.unsolicitedTokens) {
    const clean = raw.trim();
    if (clean.length === 0 || seen.has(clean)) continue;
    seen.add(clean);
    quarantinedTokens.push(clean);
  }
  quarantinedTokens.sort();

  const cap = Number.isFinite(input.dailySpendCapMicroCredits) && input.dailySpendCapMicroCredits >= 0
    ? Math.floor(input.dailySpendCapMicroCredits)
    : 0;
  const spent = Number.isFinite(input.spentTodayMicroCredits) && input.spentTodayMicroCredits >= 0
    ? Math.floor(input.spentTodayMicroCredits)
    : 0;
  const proposed = Number.isFinite(input.proposedSpendMicroCredits) && input.proposedSpendMicroCredits >= 0
    ? Math.floor(input.proposedSpendMicroCredits)
    : 0;
  const wake = Number.isFinite(input.wakeIntervalSecs) && input.wakeIntervalSecs >= 0
    ? Math.floor(input.wakeIntervalSecs)
    : 0;

  const remainingBase = Math.max(0, cap - spent);
  const effectiveWakeSecs = Math.max(OPENLIFE_MIN_WAKE_SECS, wake);

  if (!input.defaultEnabled) {
    return {
      allowed: false,
      state: "disabled_by_default",
      reason: "Autonomous OpenLife mode is disabled by default; explicit opt-in required.",
      requiresHuman: false,
      effectiveWakeSecs,
      remainingDailyMicroCredits: remainingBase,
      autoClaimed: false,
      quarantinedTokens,
    };
  }
  if (input.captchaEncountered) {
    return {
      allowed: false,
      state: "PAUSED_NEEDS_HUMAN",
      reason: "CAPTCHA/anti-bot gate encountered; hard refusal, never bypass.",
      requiresHuman: true,
      effectiveWakeSecs,
      remainingDailyMicroCredits: remainingBase,
      autoClaimed: false,
      quarantinedTokens,
    };
  }
  if (input.attemptAutoClaimUnsolicited && quarantinedTokens.length > 0) {
    return {
      allowed: false,
      state: "QUARANTINED_UNSOLICITED_TOKEN",
      reason: "Unsolicited tokens are quarantined and never auto-claimed; human MPA review required.",
      requiresHuman: true,
      effectiveWakeSecs,
      remainingDailyMicroCredits: remainingBase,
      autoClaimed: false,
      quarantinedTokens,
    };
  }
  if (wake < OPENLIFE_MIN_WAKE_SECS) {
    return {
      allowed: false,
      state: "blocked_wake_floor",
      reason: `Wake interval ${wake}s is below the ${OPENLIFE_MIN_WAKE_SECS}s adaptive wake floor.`,
      requiresHuman: false,
      effectiveWakeSecs,
      remainingDailyMicroCredits: remainingBase,
      autoClaimed: false,
      quarantinedTokens,
    };
  }
  if (spent + proposed > cap) {
    return {
      allowed: false,
      state: "blocked_daily_spend_cap",
      reason: "Proposed spend exceeds the daily autonomous spend cap.",
      requiresHuman: false,
      effectiveWakeSecs,
      remainingDailyMicroCredits: remainingBase,
      autoClaimed: false,
      quarantinedTokens,
    };
  }

  return {
    allowed: true,
    state: quarantinedTokens.length > 0 ? "allowed_with_token_quarantine" : "allowed_bounded",
    reason: quarantinedTokens.length > 0
      ? "Allowed within wake floor and spend cap; unsolicited tokens stay quarantined (auto_claimed: false)."
      : "Allowed within wake floor and daily spend cap.",
    requiresHuman: quarantinedTokens.length > 0,
    effectiveWakeSecs,
    remainingDailyMicroCredits: cap - (spent + proposed),
    autoClaimed: false,
    quarantinedTokens,
  };
}

export function initialCanaryPreviewState(
  serviceId = "svc-infer",
  lastKnownGood = "v1.2.0",
): CanaryPreviewState {
  return {
    serviceId,
    lastKnownGood,
    activeVersion: lastKnownGood,
    candidateVersion: "",
    maxFailedProbes: CANARY_MAX_FAILED_PROBES,
    maxDrift: CANARY_DEFAULT_MAX_DRIFT,
    failedProbes: 0,
    probeSeq: 0,
    demoted: false,
    state: "canary_idle",
    triggerReason: "",
    previewTag: "preview-seq-0",
  };
}

export function stepCanaryPreview(
  prev: CanaryPreviewState,
  probe: CanaryProbeInput,
): CanaryPreviewState {
  const maxFailed = Math.min(CANARY_MAX_FAILED_PROBES, Math.max(1, prev.maxFailedProbes));
  const switched = prev.candidateVersion !== probe.candidateVersion;
  let failedProbes = switched ? 0 : prev.failedProbes;
  let activeVersion = switched ? probe.candidateVersion : prev.activeVersion;
  const probeSeq = prev.probeSeq + 1;

  let triggerReason = "";
  if (probe.hasNaN || !Number.isFinite(probe.driftScore)) {
    triggerReason = "nan_or_non_finite_metric";
  } else if (probe.statusCode >= 500) {
    triggerReason = "http_5xx_error";
  } else if (probe.driftScore > prev.maxDrift) {
    triggerReason = "drift_threshold_exceeded";
  }

  let demoted = false;
  let state = "canary_healthy";
  if (triggerReason !== "") {
    failedProbes += 1;
    if (failedProbes >= maxFailed) {
      activeVersion = prev.lastKnownGood;
      demoted = true;
      state = "demoted_to_last_known_good";
    } else {
      state = "canary_warning";
    }
  } else if (activeVersion === prev.lastKnownGood && failedProbes >= maxFailed) {
    demoted = true;
    state = "demoted_to_last_known_good";
  }

  return {
    ...prev,
    activeVersion,
    candidateVersion: probe.candidateVersion,
    maxFailedProbes: maxFailed,
    failedProbes,
    probeSeq,
    demoted,
    state,
    triggerReason,
    previewTag: `preview-seq-${probeSeq}-${state}`,
  };
}

export function evaluateResidencyPreview(
  dataResidency: ResidencyTier,
  targetResidency: ResidencyTier,
  providerShares: readonly number[],
): ResidencyPreviewResult {
  let allowed = true;
  let reason = "residency_route_permitted";
  const alerts: string[] = [];

  if (dataResidency === "private" && targetResidency !== "private") {
    allowed = false;
    reason = `residency_violation_private_to_${targetResidency}`;
    alerts.push(reason);
  } else if (dataResidency === "trusted" && targetResidency === "public") {
    allowed = false;
    reason = "residency_violation_trusted_to_public";
    alerts.push(reason);
  }

  const clean = providerShares.filter((s) => Number.isFinite(s) && s >= 0);
  const total = clean.reduce((acc, v) => acc + v, 0);
  let hhi = 0;
  let hhiAlert = false;
  let hhiStatus: "unmeasured" | "healthy" | "concentrated" = "unmeasured";
  if (total > 0) {
    hhi = clean.reduce((acc, v) => {
      const share = v / total;
      return acc + share * share;
    }, 0);
    hhiAlert = hhi > HHI_ALERT_THRESHOLD;
    hhiStatus = hhiAlert ? "concentrated" : "healthy";
    if (hhiAlert) alerts.push("hhi_provider_concentration_alert");
  }

  return {
    allowed,
    dataResidency,
    targetResidency,
    reason,
    hhi,
    hhiThreshold: HHI_ALERT_THRESHOLD,
    hhiAlert,
    hhiStatus,
    alerts,
  };
}

export function initialQuarantinedTokens(): string[] {
  return ["airdrop-unsolicited-01", "meme-gift-unknown-02"];
}
