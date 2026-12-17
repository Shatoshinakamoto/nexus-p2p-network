import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Licence Routing & Capability Security Lab",
  "metricLabel": "checks/s",
  "formula": "allow(peer, model) iff compat(peer.licence, model.licence) && sig_ok",
  "controls": [
    {
      "id": "licences",
      "label": "Licence rules",
      "min": 2,
      "max": 16,
      "step": 1,
      "value": 6
    },
    {
      "id": "peers",
      "label": "Peers",
      "min": 2,
      "max": 24,
      "step": 2,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Execution",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Licence rules Topology",
        "Dispatch Over QUIC (Peers)",
        "Aggregate Peer Responses",
        "Finalize Quorum Receipt"
      ]
    },
    {
      "id": "fault",
      "label": "Revocation / Guard Path",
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
