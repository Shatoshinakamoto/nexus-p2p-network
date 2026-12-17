import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Per-Peer (\u03b5, \u03b4)-DP Clipping & Noise",
  "metricLabel": "\u03b5 budget",
  "formula": "g_dp = clip(g, C) + N(0, sigma^2 C^2 I)",
  "controls": [
    {
      "id": "c",
      "label": "Clip norm C",
      "min": 0.5,
      "max": 5.0,
      "step": 0.5,
      "value": 1.0
    },
    {
      "id": "sigma",
      "label": "Noise \u03c3",
      "min": 0.1,
      "max": 2.0,
      "step": 0.1,
      "value": 0.5
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Clip norm C Topology",
        "Dispatch Over QUIC (Noise \u03c3)",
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
