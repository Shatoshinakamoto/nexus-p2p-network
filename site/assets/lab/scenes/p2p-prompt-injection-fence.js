import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "OWASP LLM01 Context Delimiter Fence",
  "metricLabel": "tokens/s",
  "formula": "trust_level(context) == UNTRUSTED_DATA",
  "controls": [
    {
      "id": "kb",
      "label": "Context KiB",
      "min": 1,
      "max": 64,
      "step": 2,
      "value": 16
    },
    {
      "id": "rules",
      "label": "Filter rules",
      "min": 2,
      "max": 16,
      "step": 2,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Inspect Context KiB Boundary",
        "Check Allow-List & Schema",
        "Evaluate OWASP LLM01 Context De",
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
    "Context KiB Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
