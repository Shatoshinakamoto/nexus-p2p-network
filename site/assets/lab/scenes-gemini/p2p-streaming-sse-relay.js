import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Zero-Copy SSE Token Stream Relay",
  "metricLabel": "tok/s",
  "formula": "ttft_ms = prefill_ms + relay_us / 1000",
  "controls": [
    {
      "id": "tok",
      "label": "Stream tok",
      "min": 16,
      "max": 512,
      "step": 16,
      "value": 128
    },
    {
      "id": "buf",
      "label": "Flush ms",
      "min": 5,
      "max": 100,
      "step": 5,
      "value": 20
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Stream tok Topology",
        "Dispatch Over QUIC (Flush ms)",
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
