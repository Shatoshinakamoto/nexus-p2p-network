import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Loopback-Safe TURN/Relay Fallback",
  "metricLabel": "MB/s",
  "formula": "e2e_encrypted = true (relay sees ciphertext)",
  "controls": [
    {
      "id": "hops",
      "label": "Relay hops",
      "min": 1,
      "max": 4,
      "step": 1,
      "value": 1
    },
    {
      "id": "mbps",
      "label": "Rate Mbps",
      "min": 10,
      "max": 1000,
      "step": 10,
      "value": 250
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Relay hops Topology",
        "Dispatch Over QUIC (Rate Mbps)",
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
