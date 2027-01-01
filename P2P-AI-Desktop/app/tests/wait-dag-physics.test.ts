import assert from "node:assert/strict";
import test from "node:test";
import {
  addParallelTimer,
  DUAL_LEDGER_COUNTS,
  evaluatePhysicsPreview,
  initialPreviewSubtasks,
  initialPreviewTimers,
  MAX_PARALLEL_TIMERS,
  scheduleNonInterruptingSubtask,
  TIMER_PRESETS_SECS,
  triggerWakeEvent,
  type WaitDagTimer,
} from "../src/components/WaitDagPhysicsModel.ts";

test("timer presets match 15s/30s/1m/5m/15m and enforce 900s and 32-timer caps", () => {
  assert.deepEqual([...TIMER_PRESETS_SECS], [15, 30, 60, 300, 900]);
  const badOver = addParallelTimer([], {
    timerId: "t-over",
    durationSecs: 901,
    remainingSecs: 901,
    wakeOn: [],
    active: true,
  });
  if (badOver.ok) assert.fail("expected duration_exceeds_max_900s");
  assert.equal(badOver.error, "duration_exceeds_max_900s");

  let timers: WaitDagTimer[] = [];
  for (let i = 0; i < MAX_PARALLEL_TIMERS; i += 1) {
    const res = addParallelTimer(timers, {
      timerId: `t-${i}`,
      durationSecs: 60,
      remainingSecs: 60,
      wakeOn: [],
      active: true,
    });
    if (!res.ok) assert.fail(`unexpected error adding timer ${i}: ${res.error}`);
    timers = res.timers;
  }
  const overflow = addParallelTimer(timers, {
    timerId: "t-32",
    durationSecs: 60,
    remainingSecs: 60,
    wakeOn: [],
    active: true,
  });
  if (overflow.ok) assert.fail("expected parallel_timer_limit_exceeded_32");
  assert.equal(overflow.error, "parallel_timer_limit_exceeded_32");
});

test("non-interrupting scheduler skips foreground-interrupting subtask and wakes early", () => {
  const timers = initialPreviewTimers();
  const subtasks = initialPreviewSubtasks();
  const before = scheduleNonInterruptingSubtask(timers, subtasks);
  assert.equal(before.selectedSubtaskId, "sub-ready-docs");
  assert.equal(before.skippedInterrupting, 1);
  assert.equal(before.activeTimerCount, 2);

  const woken = triggerWakeEvent(timers, "ci_build_done");
  assert.deepEqual(woken.wokenTimerIds, ["t-ci-build"]);
  const after = scheduleNonInterruptingSubtask(woken.timers, subtasks);
  assert.equal(after.selectedSubtaskId, "sub-blocked-merge");
  assert.equal(after.activeTimerCount, 1);
});

test("physics preview matches canonical Black-Hole v7.1 and FLM-05 thresholds", () => {
  const kv = {
    weights: 2147483648n,
    ssm: 33554432n,
    hotKv: 268435456n,
    coldSsd: 1073741824n,
  };
  const healthy = evaluatePhysicsPreview({
    utilizationRho: 0.55,
    freeOsRamMiB: 4096,
    nvmeFreeGiB: 64,
    loopCountsInBatch: [2, 2, 2],
    kvBuckets: kv,
  });
  assert.equal(healthy.totalKvBytes, 3523215360n);
  assert.equal(healthy.loadShed429, false);
  assert.equal(healthy.flm05Paused, false);
  assert.equal(healthy.kPoolHomogeneous, true);
  assert.equal(healthy.admitted, true);

  const bad = evaluatePhysicsPreview({
    utilizationRho: 0.82,
    freeOsRamMiB: 512,
    nvmeFreeGiB: 12,
    loopCountsInBatch: [2, 4, 2],
    kvBuckets: kv,
  });
  assert.equal(bad.loadShed429, true);
  assert.equal(bad.flm05Paused, true);
  assert.equal(bad.nvmeThrottle, true);
  assert.equal(bad.kPoolHomogeneous, false);
  assert.equal(bad.admitted, false);
});

test("dual-ledger summary defaults to 0 wallets, 13 chains, and 12 exchanges", () => {
  assert.equal(DUAL_LEDGER_COUNTS.chains, 13);
  assert.equal(DUAL_LEDGER_COUNTS.exchanges, 12);
  assert.equal(DUAL_LEDGER_COUNTS.defaultWallets, 0);
  assert.equal(DUAL_LEDGER_COUNTS.freeByDefault, true);
  assert.equal(DUAL_LEDGER_COUNTS.autoPayDefault, false);
});
