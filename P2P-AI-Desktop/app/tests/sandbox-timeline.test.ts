import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import {
  buildCapacityOffer,
  chooseReachPath,
  defaultCapacityDraft,
  isPublicEndpointUrl,
} from "../src/providerCapacity.ts";
import {
  allowedSandboxTransitions,
  exportSandboxAuditSummary,
  initialSandboxTimeline,
  transitionSandboxState,
} from "../src/sandboxTimeline.ts";

test("sandbox timeline enforces created/running/paused/destroyed state machine", () => {
  const start = initialSandboxTimeline("2026-12-26T00:00:00Z");
  assert.deepEqual(allowedSandboxTransitions("created"), ["running", "destroyed"]);
  assert.equal(transitionSandboxState(start, "paused", "skip start").ok, false);

  const run = transitionSandboxState(start, "running", "Started rootless podman", "2026-12-26T00:00:05Z");
  assert.equal(run.ok, true);
  if (!run.ok) return;
  const paused = transitionSandboxState(run.events, "paused", "Yielded to foreground", "2026-12-26T00:00:10Z");
  assert.equal(paused.ok, true);
  if (!paused.ok) return;
  const resumed = transitionSandboxState(paused.events, "running", "Resumed", "2026-12-26T00:00:20Z");
  assert.equal(resumed.ok, true);
  if (!resumed.ok) return;
  const destroyed = transitionSandboxState(resumed.events, "destroyed", "Torn down", "2026-12-26T00:00:30Z");
  assert.equal(destroyed.ok, true);
  if (!destroyed.ok) return;
  assert.equal(transitionSandboxState(destroyed.events, "running", "revive").ok, false);

  const summary = JSON.parse(
    exportSandboxAuditSummary(
      {
        sessionId: "sess-1",
        locality: "peer-sandbox",
        backend: "podman",
        allowNetwork: false,
        quoteCreditMicro: 0,
        fallbackPath: "relay",
        state: destroyed.state,
      },
      destroyed.events,
    ),
  );
  assert.equal(summary.schema, "nexus-sandbox-timeline/v1");
  assert.equal(summary.events.length, 5);
  assert.equal("capability_token" in summary, false);
});

test("shared cross-repo provider-capacity vector matches TS validator and fallback", () => {
  const vecPath = resolve(
    import.meta.dirname,
    "../../../P2P-AI-Gateways/Go/internal/gateway/testdata/provider-capacity-vector.json",
  );
  const vec = JSON.parse(readFileSync(vecPath, "utf8"));
  assert.deepEqual(chooseReachPath(vec.valid_offer.reachability), vec.expected_reach);
  for (const bad of vec.rejected_urls as string[]) {
    assert.equal(isPublicEndpointUrl(bad, true), false, `expected reject for ${bad}`);
  }
  const built = buildCapacityOffer(
    {
      ...defaultCapacityDraft(),
      providerId: vec.valid_offer.provider_id,
      storageGiB: 100,
      workspaceGiB: 20,
      cpuCores: 4,
      gpuCount: 1,
      gpuVramGiB: 12,
      egressMbps: 200,
      maxJobs: 4,
      maxSandboxes: 2,
      rendezvousUrl: vec.valid_offer.reachability.rendezvous_urls[0],
      relayUrl: vec.valid_offer.reachability.relay_urls[0],
      paidQuotesEnabled: true,
      computeMicroPerMin: 100,
      storageMicroPerGiBDay: 50,
      egressMicroPerGiB: 25,
    },
    vec.now_unix,
  );
  assert.equal(built.ok, true);
  if (!built.ok) return;
  assert.equal(built.offer.storage_bytes, vec.valid_offer.storage_bytes);
  assert.equal(built.offer.workspace_bytes, vec.valid_offer.workspace_bytes);
  assert.deepEqual(built.reach, vec.expected_reach);
});
