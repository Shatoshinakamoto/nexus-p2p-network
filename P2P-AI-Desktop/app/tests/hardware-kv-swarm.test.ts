import assert from "node:assert/strict";
import test from "node:test";
import {
  ADVISOR_WORKLOADS,
  adviseHardwareKv,
  evaluateDualLanePolicy,
  FLM05_MIN_FREE_OS_RAM_MIB,
  HARDWARE_KV_ADVISOR_MATRIX,
  HARDWARE_TIERS,
  isBloodVersionSafe,
  LASTKV_PREFILL_PENALTY_RANGE,
  MIN_SAFE_BLOOD_VERSION,
  SWARM_DEFAULT_ENABLED,
  sumFourBucketKvBytes,
} from "../src/hardwareKvSwarm.ts";

test("isBloodVersionSafe enforces strict Blood >= 0.0.30 GHSA floor", () => {
  assert.equal(MIN_SAFE_BLOOD_VERSION, "0.0.30");
  assert.equal(isBloodVersionSafe("0.0.28"), false);
  assert.equal(isBloodVersionSafe("0.0.29"), false);
  assert.equal(isBloodVersionSafe("0.0.30"), true);
  assert.equal(isBloodVersionSafe("0.0.31"), true);
  assert.equal(isBloodVersionSafe("0.1.0"), true);
  assert.equal(isBloodVersionSafe("1.0.0"), true);

  for (const bad of ["", "0.0.30-alpha", "0.0.30;rm", "latest", "0.0", "v0.0.30"]) {
    assert.equal(isBloodVersionSafe(bad), false, `expected unsafe/invalid: ${bad}`);
  }
});

test("dual-lane policy keeps swarm default_enabled=false, bounds 4..64 agents, and gates Blood >= 0.0.30", () => {
  assert.equal(SWARM_DEFAULT_ENABLED, false);

  const single = evaluateDualLanePolicy({
    lane: "FastSingleChat",
    swarmDefaultEnabled: false,
    agentCount: 1,
    researchRole: "browser",
    useBloodCompanion: false,
    bloodVersion: "0.0.28",
    freeOsRamMiB: 2048,
    loopCountsInBatch: [2, 2],
  });
  assert.equal(single.admitted, true);
  assert.equal(single.effectiveLane, "FastSingleChat");

  const defaultOffSwarm = evaluateDualLanePolicy({
    lane: "SharedPrefixMultiAgentSwarm",
    swarmDefaultEnabled: false,
    agentCount: 16,
    researchRole: "crawl",
    useBloodCompanion: false,
    bloodVersion: "0.0.30",
    freeOsRamMiB: 2048,
    loopCountsInBatch: [2, 2],
  });
  assert.equal(defaultOffSwarm.admitted, false);
  assert.equal(defaultOffSwarm.effectiveLane, "FastSingleChat");
  assert.ok(defaultOffSwarm.reasonCodes.includes("swarm_disabled_by_default"));

  const unsafeBlood = evaluateDualLanePolicy({
    lane: "SharedPrefixMultiAgentSwarm",
    swarmDefaultEnabled: true,
    agentCount: 8,
    researchRole: "video",
    useBloodCompanion: true,
    bloodVersion: "0.0.28",
    freeOsRamMiB: 2048,
    loopCountsInBatch: [2, 2],
  });
  assert.equal(unsafeBlood.admitted, false);
  assert.equal(unsafeBlood.bloodGatePassed, false);
  assert.ok(unsafeBlood.reasonCodes.includes("blood_version_unsafe_below_0_0_30"));

  const outOfRange = evaluateDualLanePolicy({
    lane: "SharedPrefixMultiAgentSwarm",
    swarmDefaultEnabled: true,
    agentCount: 65,
    researchRole: "transcript",
    useBloodCompanion: false,
    bloodVersion: "0.0.30",
    freeOsRamMiB: 2048,
    loopCountsInBatch: [2, 2],
  });
  assert.equal(outOfRange.admitted, false);
  assert.ok(outOfRange.reasonCodes.includes("swarm_agent_count_out_of_bounds_4_64"));

  const tooFew = evaluateDualLanePolicy({
    lane: "SharedPrefixMultiAgentSwarm",
    swarmDefaultEnabled: true,
    agentCount: 3,
    researchRole: "browser",
    useBloodCompanion: false,
    bloodVersion: "0.0.30",
    freeOsRamMiB: 2048,
    loopCountsInBatch: [2, 2],
  });
  assert.equal(tooFew.admitted, false);
  assert.ok(tooFew.reasonCodes.includes("swarm_agent_count_out_of_bounds_4_64"));

  const okSwarm = evaluateDualLanePolicy({
    lane: "SharedPrefixMultiAgentSwarm",
    swarmDefaultEnabled: true,
    agentCount: 16,
    researchRole: "transcript",
    useBloodCompanion: true,
    bloodVersion: "0.0.30",
    freeOsRamMiB: 4096,
    loopCountsInBatch: [2, 2, 2],
  });
  assert.equal(okSwarm.admitted, true);
  assert.equal(okSwarm.effectiveLane, "SharedPrefixMultiAgentSwarm");
  assert.ok(okSwarm.sharedPrefixEstimateBytes < okSwarm.unsharedPrefixEstimateBytes);
});

test("hardware/KV advisor matrix covers exact 5 tiers x 7 workloads with 4-bucket BigInt sums", () => {
  assert.deepEqual(
    HARDWARE_TIERS.map((t) => t.id),
    ["<8", "8", "16", "24", "48+"],
  );
  assert.equal(ADVISOR_WORKLOADS.length, 7);
  assert.equal(HARDWARE_KV_ADVISOR_MATRIX.length, 35);

  for (const entry of HARDWARE_KV_ADVISOR_MATRIX) {
    assert.equal(entry.kvBitsQuarantined, true);
    assert.equal(entry.requiresFreeOsRamMiB, FLM05_MIN_FREE_OS_RAM_MIB);
    assert.deepEqual(entry.lastKvPrefillPenaltyRange, [1.81, 2.5]);
    assert.notEqual(entry.recommendedKvQuant, "Q4_0" as string);
    assert.ok(sumFourBucketKvBytes(entry.kvBucketsBytes) > 0n);
  }
});

test("advisor enforces KVBits quarantine, non-QAT Q4_0 refusal, Gemma 4 drift, Agnes CWE-94, FLM-05, and LastKV (1.81, 2.50)", () => {
  const kvBits = adviseHardwareKv({
    tier: "16",
    workload: "exact_quote_rag",
    modelProfile: "qwen4_default",
    kvQuant: "FP16",
    freeOsRamMiB: 2048,
    lastKvOptIn: false,
    kvBitsRequested: true,
  });
  assert.equal(kvBits.admitted, false);
  assert.equal(kvBits.kvBitsBlocked, true);
  assert.ok(kvBits.blockReasons.includes("kvbits_hard_quarantined_non_osi"));

  const nonQat = adviseHardwareKv({
    tier: "16",
    workload: "exact_quote_rag",
    modelProfile: "qwen4_default",
    kvQuant: "Q4_0",
    freeOsRamMiB: 2048,
    lastKvOptIn: false,
    kvBitsRequested: false,
  });
  assert.equal(nonQat.admitted, false);
  assert.equal(nonQat.nonQatQ4Blocked, true);
  assert.ok(nonQat.blockReasons.includes("non_qat_q4_0_forbidden_for_exact_quote_rag"));

  const gemmaDrift = adviseHardwareKv({
    tier: "24",
    workload: "coding_dev",
    modelProfile: "gemma4",
    kvQuant: "Q8_0",
    freeOsRamMiB: 4096,
    lastKvOptIn: false,
    kvBitsRequested: false,
  });
  assert.equal(gemmaDrift.gemma4Q8DriftWarning, true);
  assert.ok(gemmaDrift.warnings.some((w) => w.includes("Gemma 4 Q8_0")));

  const agnesPlugin = adviseHardwareKv({
    tier: "24",
    workload: "agentic_coding_100k",
    modelProfile: "agnes31_flash",
    kvQuant: "Q8_0",
    freeOsRamMiB: 4096,
    lastKvOptIn: false,
    kvBitsRequested: false,
    agnesPythonPluginRequested: true,
  });
  assert.equal(agnesPlugin.admitted, false);
  assert.equal(agnesPlugin.agnesPluginBlocked, true);
  assert.ok(agnesPlugin.blockReasons.includes("agnes_custom_python_plugin_forbidden_cwe94"));

  const lastKv = adviseHardwareKv({
    tier: "24",
    workload: "long_context_1m",
    modelProfile: "qwen4_default",
    kvQuant: "Q8_0",
    freeOsRamMiB: 4096,
    lastKvOptIn: true,
    kvBitsRequested: false,
  });
  assert.equal(lastKv.admitted, true);
  assert.equal(lastKv.lastKvActive, true);
  assert.deepEqual(lastKv.lastKvPrefillPenaltyRange, LASTKV_PREFILL_PENALTY_RANGE);

  const lowRam = adviseHardwareKv({
    tier: "8",
    workload: "fast_chat",
    modelProfile: "qwen4_default",
    kvQuant: "Q8_0",
    freeOsRamMiB: 512,
    lastKvOptIn: false,
    kvBitsRequested: false,
  });
  assert.equal(lowRam.admitted, false);
  assert.equal(lowRam.flm05Ok, false);
  assert.ok(lowRam.blockReasons.includes("flm05_ram_floor_below_1024_mib"));
});
