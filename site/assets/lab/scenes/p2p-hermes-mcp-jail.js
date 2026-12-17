import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Hermes Remote MCP Path-Jailed Bridge",
  "metricLabel": "calls/s",
  "formula": "realpath(target).starts_with(realpath(root))",
  "controls": [
    {
      "id": "tools",
      "label": "MCP tools",
      "min": 2,
      "max": 20,
      "step": 1,
      "value": 8
    },
    {
      "id": "kb",
      "label": "Cap KiB",
      "min": 16,
      "max": 1024,
      "step": 16,
      "value": 128
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified MCP tools",
        "Plan Bounded DAG Split",
        "Apply Hermes Remote MCP Path",
        "Check Cap KiB Constraints",
        "Emit Signed Output"
      ]
    },
    {
      "id": "fault",
      "label": "Fault / Guard Path",
      "ops": [
        "Cap / Kinship Violation Probe",
        "Halt Growth Past Limit",
        "Rollback Pending Delta",
        "Restore Base Merkle Root",
        "Log Policy Refusal"
      ]
    }
  ],
  "archetype": "pipeline",
  "nodes": [
    "Base (MCP tools)",
    "Transform Branch",
    "Gate (Cap KiB)",
    "Verified Artifact"
  ]
});
