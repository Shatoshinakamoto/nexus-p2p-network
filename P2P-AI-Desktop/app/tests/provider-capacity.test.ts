import assert from "node:assert/strict";
import test from "node:test";
import {
  applyCapacityPreset,
  buildCapacityOffer,
  chooseReachPath,
  defaultCapacityDraft,
  isPublicEndpointUrl,
  PROVIDER_CAPACITY_SCHEMA,
  PROVIDER_CREDIT_ASSET,
} from "../src/providerCapacity.ts";

test("presets keep low_priority_background true and build quote-only offers", () => {
  const base = applyCapacityPreset(defaultCapacityDraft(), "sandbox-worker");
  const built = buildCapacityOffer(
    { ...base, relayUrl: "wss://relay.example.org", paidQuotesEnabled: true, computeMicroPerMin: 250 },
    1_800_000_000,
  );
  assert.equal(built.ok, true);
  if (!built.ok) return;
  assert.equal(built.offer.schema, PROVIDER_CAPACITY_SCHEMA);
  assert.equal(built.offer.low_priority_background, true);
  assert.equal(built.offer.cpu_millis, 4000);
  assert.equal(built.offer.pricing?.asset, PROVIDER_CREDIT_ASSET);
  assert.equal(built.reach.path, "relay");
  assert.equal(built.reach.endpoint, "wss://relay.example.org");
});

test("blocks private, loopback, metadata, query and http URLs", () => {
  for (const bad of [
    "http://relay.example.org",
    "https://127.0.0.1:8443",
    "https://10.0.0.5",
    "https://192.168.1.20",
    "https://169.254.169.254/latest",
    "https://metadata.google.internal",
    "https://user:pass@relay.example.org",
    "https://relay.example.org?token=x",
    "https://[::1]/r",
  ]) {
    assert.equal(isPublicEndpointUrl(bad, true), false, `expected reject for ${bad}`);
  }
  assert.equal(isPublicEndpointUrl("wss://relay.example.org", true), true);
  assert.equal(isPublicEndpointUrl("wss://rv.example.org", false), false);
});

test("reachability fallback prefers direct, then rendezvous, then relay, then unavailable", () => {
  assert.deepEqual(
    chooseReachPath({ direct_urls: ["https://d.example.org"], rendezvous_urls: ["https://rv.example.org"], relay_urls: ["wss://r.example.org"] }),
    { path: "direct", endpoint: "https://d.example.org" },
  );
  assert.deepEqual(
    chooseReachPath({ direct_urls: [], rendezvous_urls: ["https://rv.example.org"], relay_urls: ["wss://r.example.org"] }),
    { path: "rendezvous", endpoint: "https://rv.example.org" },
  );
  assert.deepEqual(
    chooseReachPath({ direct_urls: [], rendezvous_urls: [], relay_urls: ["wss://r.example.org"] }),
    { path: "relay", endpoint: "wss://r.example.org" },
  );
  assert.deepEqual(
    chooseReachPath({ direct_urls: [], rendezvous_urls: [], relay_urls: [] }),
    { path: "unavailable", endpoint: "" },
  );
});

test("refuses workspace larger than shared storage and missing endpoint", () => {
  const noUrl = buildCapacityOffer(defaultCapacityDraft(), 1_800_000_000);
  assert.equal(noUrl.ok, false);
  const badWs = buildCapacityOffer(
    { ...defaultCapacityDraft(), storageGiB: 10, workspaceGiB: 20, relayUrl: "https://relay.example.org" },
    1_800_000_000,
  );
  assert.equal(badWs.ok, false);
});
