import assert from "node:assert/strict";
import test from "node:test";
import {
  A10_MARKETPLACE_SERVICES,
  authorizeMarketplaceSelection,
  filterMarketplaceServices,
} from "../src/marketplaceCatalog.ts";

test("catalog lists all 20 verified A-10 service primitives", () => {
  assert.equal(A10_MARKETPLACE_SERVICES.length, 20);
  const ids = new Set(A10_MARKETPLACE_SERVICES.map((s) => s.id));
  assert.equal(ids.size, 20);
});

test("filter matches by category and keyword", () => {
  const sec = filterMarketplaceServices("security", "qemu");
  assert.equal(sec.length, 1);
  assert.equal(sec[0].id, "kernel-security-lab");
  assert.equal(sec[0].sandboxBackend, "qemu-microvm");
});

test("enforces copyleft isolation and consent gates", () => {
  assert.equal(authorizeMarketplaceSelection("node-graph-media-worker", false, true).ok, false);
  assert.equal(authorizeMarketplaceSelection("node-graph-media-worker", true, true).ok, true);
  assert.equal(authorizeMarketplaceSelection("metasearch-adapter", false, true).ok, false);
  assert.equal(authorizeMarketplaceSelection("avatar-dubbing-worker", true, false).ok, false);
  assert.equal(authorizeMarketplaceSelection("avatar-dubbing-worker", true, true).ok, true);
  assert.equal(authorizeMarketplaceSelection("missing-id", true, true).ok, false);
});
