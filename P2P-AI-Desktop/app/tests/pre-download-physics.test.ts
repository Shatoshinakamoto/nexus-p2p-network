import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { evaluatePreDownloadPhysics } from "../src/preDownloadPhysics.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const GIB = 1024n * 1024n * 1024n;

test("admits GPU-resident download with honest 4-bucket BigInt sum and measured ETA", () => {
  const res = evaluatePreDownloadPhysics({
    downloadBytes: 4n * GIB,
    buckets: {
      weights: 4n * GIB,
      ssmState: 256n * 1024n * 1024n,
      hotKv: 1n * GIB,
      coldSsd: 512n * 1024n * 1024n,
    },
    freeDiskGiB: 40,
    freeOsRamMiB: 8192,
    activeRuntimeRamMiB: 2048,
    gpuVramBytes: 8n * GIB,
    measuredBandwidthMbps: 100,
  });
  assert.equal(res.admitted, true);
  assert.equal(res.nvmeFloorOk, true);
  assert.equal(res.flm05RamFloorOk, true);
  assert.equal(res.placementHint, "gpu_resident");
  assert.equal(res.bandwidthStatus, "measured");
  assert.equal(res.totalFootprintBytesString, (4n * GIB + 256n * 1024n * 1024n + 1n * GIB + 512n * 1024n * 1024n).toString());
  assert.equal(res.freeDiskAfterGiB, 36);
  assert.equal(res.freeOsRamAfterMiB, 6144);
  assert.ok(res.estimatedDownloadSecs !== null && res.estimatedDownloadSecs > 300);
  assert.deepEqual(res.alerts, []);
});

test("blocks downloads breaching 16 GiB NVMe floor or FLM-05 1 GiB RAM floor", () => {
  const diskBreach = evaluatePreDownloadPhysics({
    downloadBytes: 10n * GIB,
    buckets: { weights: 10n * GIB, ssmState: 0n, hotKv: 1n * GIB, coldSsd: 0n },
    freeDiskGiB: 20,
    freeOsRamMiB: 4096,
    activeRuntimeRamMiB: 1024,
  });
  assert.equal(diskBreach.admitted, false);
  assert.equal(diskBreach.nvmeFloorOk, false);
  assert.equal(diskBreach.placementHint, "disk_insufficient");
  assert.equal(diskBreach.bandwidthStatus, "unmeasured");
  assert.equal(diskBreach.estimatedDownloadSecs, null);
  assert.ok(diskBreach.alerts.includes("nvme_floor_16gib_breach"));
  assert.ok(diskBreach.alerts.includes("bandwidth_unmeasured"));

  const ramBreach = evaluatePreDownloadPhysics({
    downloadBytes: 2n * GIB,
    buckets: { weights: 2n * GIB, ssmState: 0n, hotKv: 1n * GIB, coldSsd: 0n },
    freeDiskGiB: 50,
    freeOsRamMiB: 2000,
    activeRuntimeRamMiB: 1500,
    gpuVramBytes: 2n * GIB,
  });
  assert.equal(ramBreach.admitted, false);
  assert.equal(ramBreach.flm05RamFloorOk, false);
  assert.equal(ramBreach.placementHint, "ram_or_hybrid_offload");
  assert.ok(ramBreach.alerts.includes("flm05_ram_floor_1024mib_breach"));
  assert.ok(ramBreach.alerts.includes("vram_offload_required"));
});

test("fails closed on invalid negative or non-finite inputs", () => {
  const bad = evaluatePreDownloadPhysics({
    downloadBytes: -1n,
    buckets: { weights: 1n, ssmState: 0n, hotKv: 0n, coldSsd: 0n },
    freeDiskGiB: Number.NaN,
    freeOsRamMiB: 4096,
    activeRuntimeRamMiB: 512,
  });
  assert.equal(bad.admitted, false);
  assert.equal(bad.placementHint, "invalid");
  assert.deepEqual(bad.alerts, ["invalid_input"]);
});

test("PreDownloadPhysicsCard is mounted in Models.tsx and calls evaluatePreDownloadPhysics", () => {
  const cardPath = path.join(__dirname, "..", "src", "components", "PreDownloadPhysicsCard.tsx");
  const modelsPath = path.join(__dirname, "..", "src", "pages", "Models.tsx");
  const cardSrc = fs.readFileSync(cardPath, "utf8");
  const cardCodeOnly = cardSrc.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const modelsSrc = fs.readFileSync(modelsPath, "utf8");
  assert.ok(cardCodeOnly.includes("evaluatePreDownloadPhysics"));
  assert.ok(!/\bstyle\s*=/.test(cardCodeOnly), "CSP forbids inline style=");
  assert.ok(!/<img[\s>/]/i.test(cardCodeOnly), "must not render <img>");
  assert.ok(!/<i[\s>/]/i.test(cardCodeOnly), "must not render <i>");
  assert.ok(modelsSrc.includes("PreDownloadPhysicsCard"));
});
