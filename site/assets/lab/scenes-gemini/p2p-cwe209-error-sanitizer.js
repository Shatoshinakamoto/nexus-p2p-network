import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Fixed-Code Error Sanitizer (CWE-209)",
  "metricLabel": "redacts/s",
  "formula": "public_err in FIXED_ERROR_CODES",
  "controls": [
    {
      "id": "codes",
      "label": "Error codes",
      "min": 4,
      "max": 64,
      "step": 4,
      "value": 20
    },
    {
      "id": "reqs",
      "label": "Probes/s",
      "min": 10,
      "max": 200,
      "step": 10,
      "value": 50
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Inspect Error codes Boundary",
        "Check Allow-List & Schema",
        "Evaluate Fixed-Code Error Sanit",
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
    "Error codes Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
