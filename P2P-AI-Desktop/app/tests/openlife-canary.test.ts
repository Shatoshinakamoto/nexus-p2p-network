import assert from "node:assert/strict";
import test from "node:test";
import {
  CANARY_MAX_FAILED_PROBES,
  evaluateOpenLifePreview,
  evaluateResidencyPreview,
  initialCanaryPreviewState,
  OPENLIFE_DEFAULT_ENABLED,
  OPENLIFE_MIN_WAKE_SECS,
  stepCanaryPreview,
} from "../src/components/OpenLifeCanaryModel.ts";

test("OpenLife guardrails default off, enforce 60s wake floor, CAPTCHA pause, and quarantine", () => {
  assert.equal(OPENLIFE_DEFAULT_ENABLED, false);
  assert.equal(OPENLIFE_MIN_WAKE_SECS, 60);

  const off = evaluateOpenLifePreview({
    defaultEnabled: false,
    wakeIntervalSecs: 300,
    dailySpendCapMicroCredits: 5_000_000,
    spentTodayMicroCredits: 0,
    proposedSpendMicroCredits: 100_000,
    captchaEncountered: false,
    unsolicitedTokens: ["spam-1"],
    attemptAutoClaimUnsolicited: false,
  });
  assert.equal(off.allowed, false);
  assert.equal(off.state, "disabled_by_default");
  assert.equal(off.autoClaimed, false);

  const fastWake = evaluateOpenLifePreview({
    defaultEnabled: true,
    wakeIntervalSecs: 30,
    dailySpendCapMicroCredits: 5_000_000,
    spentTodayMicroCredits: 0,
    proposedSpendMicroCredits: 0,
    captchaEncountered: false,
    unsolicitedTokens: [],
    attemptAutoClaimUnsolicited: false,
  });
  assert.equal(fastWake.allowed, false);
  assert.equal(fastWake.state, "blocked_wake_floor");
  assert.equal(fastWake.effectiveWakeSecs, 60);

  const captcha = evaluateOpenLifePreview({
    defaultEnabled: true,
    wakeIntervalSecs: 120,
    dailySpendCapMicroCredits: 5_000_000,
    spentTodayMicroCredits: 0,
    proposedSpendMicroCredits: 0,
    captchaEncountered: true,
    unsolicitedTokens: [],
    attemptAutoClaimUnsolicited: false,
  });
  assert.equal(captcha.allowed, false);
  assert.equal(captcha.state, "PAUSED_NEEDS_HUMAN");
  assert.equal(captcha.requiresHuman, true);

  const claim = evaluateOpenLifePreview({
    defaultEnabled: true,
    wakeIntervalSecs: 120,
    dailySpendCapMicroCredits: 5_000_000,
    spentTodayMicroCredits: 0,
    proposedSpendMicroCredits: 0,
    captchaEncountered: false,
    unsolicitedTokens: ["airdrop-9"],
    attemptAutoClaimUnsolicited: true,
  });
  assert.equal(claim.allowed, false);
  assert.equal(claim.state, "QUARANTINED_UNSOLICITED_TOKEN");
  assert.equal(claim.autoClaimed, false);

  const overCap = evaluateOpenLifePreview({
    defaultEnabled: true,
    wakeIntervalSecs: 120,
    dailySpendCapMicroCredits: 1_000_000,
    spentTodayMicroCredits: 800_000,
    proposedSpendMicroCredits: 300_000,
    captchaEncountered: false,
    unsolicitedTokens: [],
    attemptAutoClaimUnsolicited: false,
  });
  assert.equal(overCap.allowed, false);
  assert.equal(overCap.state, "blocked_daily_spend_cap");
});

test("Canary preview demotes to lastKnownGood within 2 failing probes", () => {
  assert.equal(CANARY_MAX_FAILED_PROBES, 2);
  let state = initialCanaryPreviewState("svc-infer", "v1.2.0");
  state = stepCanaryPreview(state, { candidateVersion: "v1.3.0-rc1", statusCode: 503, driftScore: 0.01 });
  assert.equal(state.demoted, false);
  assert.equal(state.failedProbes, 1);
  assert.equal(state.state, "canary_warning");

  state = stepCanaryPreview(state, { candidateVersion: "v1.3.0-rc1", statusCode: 200, driftScore: Number.NaN });
  assert.equal(state.demoted, true);
  assert.equal(state.activeVersion, "v1.2.0");
  assert.equal(state.state, "demoted_to_last_known_good");
});

test("Residency pinning blocks private->public and flags HHI > 0.25", () => {
  const blocked = evaluateResidencyPreview("private", "public", [70, 20, 10]);
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.hhiAlert, true);
  assert.equal(blocked.hhiStatus, "concentrated");

  const ok = evaluateResidencyPreview("private", "private", [25, 25, 25, 25]);
  assert.equal(ok.allowed, true);
  assert.equal(ok.hhiAlert, false);
  assert.equal(ok.hhiStatus, "healthy");
});
