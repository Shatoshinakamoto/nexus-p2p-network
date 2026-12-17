import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Multi-Krum Gradient Poisoning Filter",
  "metricLabel": "clean%",
  "formula": "score(i) = sum_{j in nearest(n-f-2)} ||g_i - g_j||^2",
  "controls": [
    {
      "id": "peers",
      "label": "Peers n",
      "min": 5,
      "max": 25,
      "step": 1,
      "value": 9
    },
    {
      "id": "f",
      "label": "Byzantine f",
      "min": 1,
      "max": 6,
      "step": 1,
      "value": 2
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Peers n Topology",
        "Dispatch Over QUIC (Byzantine f)",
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
