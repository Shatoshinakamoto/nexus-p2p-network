import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Self-Hosted STUN Endpoint Discovery",
  "metricLabel": "ms",
  "formula": "nat_type in {cone, symmetric, direct}",
  "controls": [
    {
      "id": "probes",
      "label": "STUN probes",
      "min": 1,
      "max": 10,
      "step": 1,
      "value": 3
    },
    {
      "id": "rtt",
      "label": "RTT ms",
      "min": 5,
      "max": 200,
      "step": 5,
      "value": 30
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover STUN probes Topology",
        "Dispatch Over QUIC (RTT ms)",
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
