import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Foreman Distributed Work-Stealing Queue",
  "metricLabel": "tasks/s",
  "formula": "util = busy_workers / total_workers",
  "controls": [
    {
      "id": "workers",
      "label": "Workers",
      "min": 2,
      "max": 32,
      "step": 2,
      "value": 8
    },
    {
      "id": "queue",
      "label": "Tasks",
      "min": 8,
      "max": 128,
      "step": 8,
      "value": 32
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Verify Pinned Ed25519 Keys",
        "Discover Workers Topology",
        "Dispatch Over QUIC (Tasks)",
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
