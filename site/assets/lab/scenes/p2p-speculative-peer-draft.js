import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Cross-Node Speculative Draft Verification",
  "metricLabel": "x speedup",
  "formula": "speedup = (1 + E[accept]) / (1 + c_comm)",
  "controls": [
    {
      "id": "k",
      "label": "Draft k",
      "min": 1,
      "max": 12,
      "step": 1,
      "value": 4
    },
    {
      "id": "rtt",
      "label": "RTT ms",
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
        "Load Verified Draft k",
        "Plan Bounded DAG Split",
        "Apply Cross-Node Speculative",
        "Check RTT ms Constraints",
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
    "Base (Draft k)",
    "Transform Branch",
    "Gate (RTT ms)",
    "Verified Artifact"
  ]
});
