import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Strict Loopback CORS Origin Allow-List",
  "metricLabel": "blocks/s",
  "formula": "cors_ok iff origin in {localhost, 127.0.0.1}",
  "controls": [
    {
      "id": "origins",
      "label": "Allowed origins",
      "min": 1,
      "max": 8,
      "step": 1,
      "value": 2
    },
    {
      "id": "reqs",
      "label": "Checks/s",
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
        "Inspect Allowed origins Boundary",
        "Check Allow-List & Schema",
        "Evaluate Strict Loopback CORS O",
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
    "Allowed origins Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
