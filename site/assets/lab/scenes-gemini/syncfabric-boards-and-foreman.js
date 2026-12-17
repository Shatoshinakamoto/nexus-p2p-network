import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "SyncFabric Shared-State Boards & Foreman",
  "metricLabel": "ops/s",
  "formula": "lease_ok iff epoch == current_epoch && sig_verified",
  "controls": [
    {
      "id": "agents",
      "label": "Active agents",
      "min": 2,
      "max": 24,
      "step": 2,
      "value": 6
    },
    {
      "id": "boards",
      "label": "Boards",
      "min": 1,
      "max": 8,
      "step": 1,
      "value": 3
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Execution",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Active agents Topology",
        "Dispatch Over QUIC (Boards)",
        "Aggregate Peer Responses",
        "Finalize Quorum Receipt"
      ]
    },
    {
      "id": "fault",
      "label": "Revocation / Guard Path",
      "ops": [
        "Peer Timeout / Outlier Fault",
        "Fence Stale Epoch / Key",
        "Quarantine Faulty Node",
        "Re-Route Healthy Peers",
        "Commit Recovery Audit"
      ]
    }
  ],
  "archetype": "mesh",
  "nodes": [
    "Seed Coordinator",
    "Peer Alpha",
    "Peer Beta",
    "Peer Gamma",
    "Peer Delta",
    "Quorum Sink"
  ]
});
