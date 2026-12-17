import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Nested Hub-and-Spoke Federation Mesh",
  "metricLabel": "msg/s",
  "formula": "hops <= max_ttl && loop_free",
  "controls": [
    {
      "id": "hubs",
      "label": "Hubs",
      "min": 2,
      "max": 12,
      "step": 1,
      "value": 4
    },
    {
      "id": "leaves",
      "label": "Leaves/hub",
      "min": 2,
      "max": 32,
      "step": 2,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Hubs Topology",
        "Dispatch Over QUIC (Leaves/hub)",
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
