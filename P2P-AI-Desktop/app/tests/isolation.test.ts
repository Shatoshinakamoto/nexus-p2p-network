import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  clampBackgroundConcurrency,
  defaultP2PIsolationPolicy,
  validateP2PIsolationPolicy,
} from "../src/isolation.ts";

describe("P2P-AI-Desktop isolation & settings parity (U16, CCR-1..5)", () => {
  it("defaults to foreground-yield on, keep-warm off, dynamic scale off, and peer-sandbox + bubblewrap", () => {
    const p = defaultP2PIsolationPolicy();
    assert.equal(p.foregroundYieldEnabled, true);
    assert.equal(p.keepWarmDefault, false);
    assert.equal(p.allowDynamicPeerScale, false);
    assert.equal(p.mcpRouteMode, "peer-sandbox");
    assert.equal(p.containmentBackend, "bubblewrap");
    assert.equal(validateP2PIsolationPolicy(p).ok, true);
  });

  it("throttles background concurrency during window focus and UI input bursts", () => {
    assert.equal(clampBackgroundConcurrency(false, false, 4), 4);
    assert.equal(clampBackgroundConcurrency(true, false, 4), 1);
    assert.equal(clampBackgroundConcurrency(true, true, 4), 0);
  });

  it("refuses uncontained direct execution unless explicitly opted in", () => {
    const p = defaultP2PIsolationPolicy();
    p.containmentBackend = "direct";
    assert.equal(validateP2PIsolationPolicy(p).ok, false);
    p.allowUncontainedDirect = true;
    assert.equal(validateP2PIsolationPolicy(p).ok, true);
  });
});
