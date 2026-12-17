import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Multi-Gateway Quorum Attestation",
  "metricLabel": "verifies/s",
  "formula": "valid iff count(valid_sigs) >= k_threshold",
  "controls": [
    {
      "id": "k",
      "label": "Threshold k",
      "min": 2,
      "max": 7,
      "step": 1,
      "value": 3
    },
    {
      "id": "n",
      "label": "Signers n",
      "min": 3,
      "max": 11,
      "step": 1,
      "value": 5
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Threshold k Topology",
        "Dispatch Over QUIC (Signers n)",
        "Aggregate Peer Responses",
        "Finalize Quorum Receipt"
      ]
    },
    {
      "id": "fault",
      "label": "Fault / Guard Path",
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
