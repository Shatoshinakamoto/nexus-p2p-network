import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Loopback & Private-IP SSRF Firewall",
  "metricLabel": "blocks/s",
  "formula": "allow iff ip.is_global() && scheme == https",
  "controls": [
    {
      "id": "rules",
      "label": "CIDR rules",
      "min": 4,
      "max": 32,
      "step": 4,
      "value": 12
    },
    {
      "id": "rps",
      "label": "Checks/s",
      "min": 10,
      "max": 500,
      "step": 10,
      "value": 100
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Inspect CIDR rules Boundary",
        "Check Allow-List & Schema",
        "Evaluate Loopback & Private-IP ",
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
    "CIDR rules Gate",
    "Fail-Closed Policy",
    "Isolated Target"
  ]
});
