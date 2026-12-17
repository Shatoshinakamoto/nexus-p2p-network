import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Byzantine Quorum Consensus (3f + 1)",
  "metricLabel": "quorum%",
  "formula": "quorum >= 2f + 1 out of 3f + 1 nodes",
  "controls": [
    {
      "id": "f",
      "label": "Faults f",
      "min": 1,
      "max": 5,
      "step": 1,
      "value": 1
    },
    {
      "id": "n",
      "label": "Nodes N",
      "min": 4,
      "max": 20,
      "step": 1,
      "value": 4
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Faults f Topology",
        "Dispatch Over QUIC (Nodes N)",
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
