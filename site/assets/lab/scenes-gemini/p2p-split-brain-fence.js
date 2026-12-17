import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Fencing Epoch Token & Split-Brain Guard",
  "metricLabel": "commits/s",
  "formula": "commit iff token.epoch == max_seen_epoch",
  "controls": [
    {
      "id": "parts",
      "label": "Partitions",
      "min": 2,
      "max": 5,
      "step": 1,
      "value": 2
    },
    {
      "id": "epoch",
      "label": "Epoch",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 6
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Inspect Partitions Boundary",
        "Check Allow-List & Schema",
        "Evaluate Fencing Epoch Token & ",
        "Admit Inside Sandbox",
        "Append Signed Audit Line"
      ]
    },
    {
      "id": "fault",
      "label": "Fault / Guard Path",
      "ops": [
        "Inject Hostile / Missing Input",
        "Trigger Fail-Closed Guard",
        "Block Execution & Redact",
        "Preserve Asset Integrity",
        "Record Refusal Code"
      ]
    }
  ],
  "archetype": "shield",
  "nodes": [
    "Ingress Request",
    "Partitions Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
