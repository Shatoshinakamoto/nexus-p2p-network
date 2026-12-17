import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Capped Public Diagnostics Collector",
  "metricLabel": "docs/s",
  "formula": "files_per_node <= cap && total_mb <= max_mb",
  "controls": [
    {
      "id": "nodes",
      "label": "Nodes",
      "min": 2,
      "max": 64,
      "step": 2,
      "value": 12
    },
    {
      "id": "mb",
      "label": "Max MiB",
      "min": 4,
      "max": 256,
      "step": 4,
      "value": 32
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Nodes",
        "Plan Bounded DAG Split",
        "Apply Capped Public Diagnost",
        "Check Max MiB Constraints",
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
    "Base (Nodes)",
    "Transform Branch",
    "Gate (Max MiB)",
    "Verified Artifact"
  ]
});
