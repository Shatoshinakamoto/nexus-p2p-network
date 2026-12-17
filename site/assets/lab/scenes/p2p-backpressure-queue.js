import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Gateway Inference Admission & Backpressure",
  "metricLabel": "req/s",
  "formula": "admit iff inflight < max_inflight && ram_ok",
  "controls": [
    {
      "id": "slots",
      "label": "Max slots",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 8
    },
    {
      "id": "rps",
      "label": "Req/s",
      "min": 5,
      "max": 100,
      "step": 5,
      "value": 25
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Probe Max slots Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Req/s)",
        "Stream Positional Reads",
        "Verify Chunk SHA-256"
      ]
    },
    {
      "id": "fault",
      "label": "Fault / Guard Path",
      "ops": [
        "Simulate Memory / Wear Pressure",
        "Engage Strain & TBW Guard",
        "Spill Cold Extents Safely",
        "Throttle Background Writes",
        "Preserve SLA Latency"
      ]
    }
  ],
  "archetype": "tiers",
  "nodes": [
    "L1 Hot RAM/VRAM",
    "L2 NVMe / PCIe",
    "L3 Cold Archive",
    "Budget (Max slots)"
  ]
});
