import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeTransportLadder } from "../src/transportLadder.ts";

test("normalizeTransportLadder orders by priority and marks failed transports degraded", () => {
  const res = normalizeTransportLadder({
    Ordered: [
      { Name: "relay", Priority: 3, Healthy: true, LatencyMs: 42 },
      { Name: "quic", Priority: 1, Healthy: false, LatencyMs: 0, LastError: "udp blocked" },
      { Name: "webrtc", Priority: 2, Healthy: true, LatencyMs: 19 },
    ],
  });
  assert.equal(res.total_count, 3);
  assert.equal(res.healthy_count, 2);
  assert.equal(res.degraded, true);
  assert.equal(res.active_transport, "webrtc");
  assert.equal(res.ordered[0].name, "quic");
  assert.equal(res.ordered[0].healthy, false);
  assert.equal(res.ordered[0].last_error, "udp blocked");
});

test("normalizeTransportLadder reports empty input as degraded", () => {
  const res = normalizeTransportLadder(null);
  assert.equal(res.total_count, 0);
  assert.equal(res.healthy_count, 0);
  assert.equal(res.degraded, true);
  assert.equal(res.active_transport, "");
});
