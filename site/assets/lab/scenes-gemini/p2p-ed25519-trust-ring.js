import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Ed25519 Key Rotation & Revocation Ring",
  "metricLabel": "ms sync",
  "formula": "revoked(pk) => reject_all_future_frames",
  "controls": [
    {
      "id": "nodes",
      "label": "Mesh nodes",
      "min": 4,
      "max": 64,
      "step": 4,
      "value": 16
    },
    {
      "id": "epoch",
      "label": "Key epoch",
      "min": 1,
      "max": 20,
      "step": 1,
      "value": 5
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Probe Mesh nodes Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Key epoch)",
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
    "Budget (Mesh nodes)"
  ]
});
