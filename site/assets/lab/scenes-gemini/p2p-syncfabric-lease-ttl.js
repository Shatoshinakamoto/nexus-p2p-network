import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "SyncFabric Lease Renewal & Orphan Sweep",
  "metricLabel": "leases/s",
  "formula": "reclaim iff now - last_hb > ttl_ms",
  "controls": [
    {
      "id": "ttl",
      "label": "Lease TTL s",
      "min": 5,
      "max": 120,
      "step": 5,
      "value": 30
    },
    {
      "id": "workers",
      "label": "Workers",
      "min": 2,
      "max": 24,
      "step": 2,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Stage Lease TTL s Payload",
        "Compute Canonical SHA-256",
        "Link to Previous Digest",
        "Fold at Workers Threshold",
        "Seal Atomic Checkpoint"
      ]
    },
    {
      "id": "fault",
      "label": "Fault / Guard Path",
      "ops": [
        "Simulate Torn / Altered Byte",
        "Recompute Chain Digest",
        "Detect Merkle Mismatch",
        "Refuse Corrupt Tail",
        "Roll Forward Clean Base"
      ]
    }
  ],
  "archetype": "journal",
  "nodes": [
    "Delta Entry #1",
    "Delta Entry #2",
    "Batch (Lease TTL s)",
    "SHA-256 Link",
    "Merkle Vault"
  ]
});
