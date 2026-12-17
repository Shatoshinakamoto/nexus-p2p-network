import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Stage Failover & Checkpoint Re-Route",
  "metricLabel": "ms rec",
  "formula": "recovery_ms = heartbeat_timeout + rebind_ms",
  "controls": [
    {
      "id": "peers",
      "label": "Backup peers",
      "min": 1,
      "max": 8,
      "step": 1,
      "value": 3
    },
    {
      "id": "hb",
      "label": "Heartbeat ms",
      "min": 100,
      "max": 2000,
      "step": 100,
      "value": 500
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Backup peers",
        "Plan Bounded DAG Split",
        "Apply Stage Failover & Check",
        "Check Heartbeat ms Constraints",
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
    "Base (Backup peers)",
    "Transform Branch",
    "Gate (Heartbeat ms)",
    "Verified Artifact"
  ]
});
