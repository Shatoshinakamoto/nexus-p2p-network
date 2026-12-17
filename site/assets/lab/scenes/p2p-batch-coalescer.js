import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Continuous Request Batch Coalescer",
  "metricLabel": "tok/s",
  "formula": "eff_bw = B * single_bw / (1 + 0.12*B)",
  "controls": [
    {
      "id": "batch",
      "label": "Batch B",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 8
    },
    {
      "id": "wait",
      "label": "Wait ms",
      "min": 1,
      "max": 50,
      "step": 2,
      "value": 10
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Batch B",
        "Plan Bounded DAG Split",
        "Apply Continuous Request Bat",
        "Check Wait ms Constraints",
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
    "Base (Batch B)",
    "Transform Branch",
    "Gate (Wait ms)",
    "Verified Artifact"
  ]
});
