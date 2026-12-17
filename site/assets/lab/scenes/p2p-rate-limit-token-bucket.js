import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Per-Peer Token Bucket & DoS Guard",
  "metricLabel": "req/s",
  "formula": "tokens = min(cap, tokens + dt * rate)",
  "controls": [
    {
      "id": "rate",
      "label": "Rate/s",
      "min": 5,
      "max": 200,
      "step": 5,
      "value": 40
    },
    {
      "id": "burst",
      "label": "Burst cap",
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
        "Inspect Rate/s Boundary",
        "Check Allow-List & Schema",
        "Evaluate Per-Peer Token Bucket ",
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
    "Rate/s Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
