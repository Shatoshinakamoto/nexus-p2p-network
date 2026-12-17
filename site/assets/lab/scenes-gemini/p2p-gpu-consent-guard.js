import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Remote GPU Consent & TDR Safety Gate",
  "metricLabel": "jobs/s",
  "formula": "gpu_allow iff consent[device_id] == true",
  "controls": [
    {
      "id": "gpus",
      "label": "Devices",
      "min": 1,
      "max": 8,
      "step": 1,
      "value": 2
    },
    {
      "id": "ms",
      "label": "Max submit ms",
      "min": 200,
      "max": 1500,
      "step": 100,
      "value": 1500
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Inspect Devices Boundary",
        "Check Allow-List & Schema",
        "Evaluate Remote GPU Consent & T",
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
    "Devices Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
