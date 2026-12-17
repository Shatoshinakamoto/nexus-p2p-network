import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Multi-Upstream Dev-Orchestrator DAG",
  "metricLabel": "tasks/min",
  "formula": "makespan = critical_path(DAG)",
  "controls": [
    {
      "id": "nodes",
      "label": "DAG tasks",
      "min": 3,
      "max": 20,
      "step": 1,
      "value": 8
    },
    {
      "id": "up",
      "label": "Upstreams",
      "min": 2,
      "max": 8,
      "step": 1,
      "value": 3
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified DAG tasks",
        "Plan Bounded DAG Split",
        "Apply Multi-Upstream Dev-Orc",
        "Check Upstreams Constraints",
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
    "Base (DAG tasks)",
    "Transform Branch",
    "Gate (Upstreams)",
    "Verified Artifact"
  ]
});
