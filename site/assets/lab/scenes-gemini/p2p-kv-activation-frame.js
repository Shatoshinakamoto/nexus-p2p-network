import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Bounded Activation Tensor Wire Frame",
  "metricLabel": "MB/s",
  "formula": "frame_bytes = seq * hidden * 2 + 32",
  "controls": [
    {
      "id": "seq",
      "label": "Seq len",
      "min": 1,
      "max": 128,
      "step": 8,
      "value": 32
    },
    {
      "id": "dim",
      "label": "Hidden dim",
      "min": 512,
      "max": 8192,
      "step": 512,
      "value": 4096
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Probe Seq len Profile",
        "Evaluate Roofline & Strain",
        "Place Across Tiers (Hidden dim)",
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
    "Budget (Seq len)"
  ]
});
