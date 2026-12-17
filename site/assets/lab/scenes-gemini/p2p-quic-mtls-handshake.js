import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Mutual-TLS 1.3 QUIC Peer Handshake",
  "metricLabel": "conns/s",
  "formula": "auth iff cert_pubkey in pinned_peers",
  "controls": [
    {
      "id": "peers",
      "label": "Pinned peers",
      "min": 2,
      "max": 32,
      "step": 2,
      "value": 8
    },
    {
      "id": "ttl",
      "label": "Session s",
      "min": 60,
      "max": 3600,
      "step": 60,
      "value": 600
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Pinned peers Topology",
        "Dispatch Over QUIC (Session s)",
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
