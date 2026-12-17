import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Federated share.sites Documentation Sync",
  "metricLabel": "MB/s",
  "formula": "sync_ok iff signed && provenance_public",
  "controls": [
    {
      "id": "sites",
      "label": "Sites",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 6
    },
    {
      "id": "mb",
      "label": "Bundle MiB",
      "min": 1,
      "max": 128,
      "step": 1,
      "value": 16
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Sites",
        "Plan Bounded DAG Split",
        "Apply Federated share.sites ",
        "Check Bundle MiB Constraints",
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
    "Base (Sites)",
    "Transform Branch",
    "Gate (Bundle MiB)",
    "Verified Artifact"
  ]
});
