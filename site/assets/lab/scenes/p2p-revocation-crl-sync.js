import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Peer Certificate Revocation Sync",
  "metricLabel": "ms sync",
  "formula": "blocked iff peer_id in crl_set",
  "controls": [
    {
      "id": "crl",
      "label": "CRL entries",
      "min": 1,
      "max": 64,
      "step": 1,
      "value": 8
    },
    {
      "id": "peers",
      "label": "Peers",
      "min": 4,
      "max": 64,
      "step": 4,
      "value": 16
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover CRL entries Topology",
        "Dispatch Over QUIC (Peers)",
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
