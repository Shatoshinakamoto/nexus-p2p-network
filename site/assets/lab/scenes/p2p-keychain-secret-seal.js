import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "OS Keychain & 0600 Secret Sealing",
  "metricLabel": "ops/s",
  "formula": "mode(fallback_file) == 0600 && never_logged",
  "controls": [
    {
      "id": "keys",
      "label": "Sealed keys",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 4
    },
    {
      "id": "ops",
      "label": "Lookups/s",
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
        "Inspect Sealed keys Boundary",
        "Check Allow-List & Schema",
        "Evaluate OS Keychain & 0600 Sec",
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
    "Sealed keys Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
