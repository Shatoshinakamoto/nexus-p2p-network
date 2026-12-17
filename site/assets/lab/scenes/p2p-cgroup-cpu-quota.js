import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Bounded CPU Quota & Timeout Enforcer",
  "metricLabel": "jobs/min",
  "formula": "cpu_us <= quota_us per period_us",
  "controls": [
    {
      "id": "cpu",
      "label": "CPU cores",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 4
    },
    {
      "id": "sec",
      "label": "Timeout s",
      "min": 5,
      "max": 120,
      "step": 5,
      "value": 30
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified CPU cores",
        "Plan Bounded DAG Split",
        "Apply Bounded CPU Quota & Ti",
        "Check Timeout s Constraints",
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
    "Base (CPU cores)",
    "Transform Branch",
    "Gate (Timeout s)",
    "Verified Artifact"
  ]
});
