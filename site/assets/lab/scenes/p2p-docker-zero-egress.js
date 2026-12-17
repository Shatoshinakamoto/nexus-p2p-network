import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Zero-Egress Segmented Docker Sandbox",
  "metricLabel": "tasks/s",
  "formula": "egress_packets == 0 && pids <= pid_limit",
  "controls": [
    {
      "id": "mem",
      "label": "Mem MiB",
      "min": 128,
      "max": 4096,
      "step": 128,
      "value": 512
    },
    {
      "id": "pids",
      "label": "PID limit",
      "min": 16,
      "max": 256,
      "step": 16,
      "value": 64
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Inspect Mem MiB Boundary",
        "Check Allow-List & Schema",
        "Evaluate Zero-Egress Segmented ",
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
    "Mem MiB Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
