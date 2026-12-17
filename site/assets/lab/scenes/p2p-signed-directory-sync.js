import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Signed Gateway Directory Verification",
  "metricLabel": "verifies/s",
  "formula": "trusted iff verify(dir_pk, manifest) == OK",
  "controls": [
    {
      "id": "entries",
      "label": "Gateways",
      "min": 2,
      "max": 50,
      "step": 2,
      "value": 12
    },
    {
      "id": "sigs",
      "label": "Signers",
      "min": 1,
      "max": 5,
      "step": 1,
      "value": 2
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Gateways",
        "Plan Bounded DAG Split",
        "Apply Signed Gateway Directo",
        "Check Signers Constraints",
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
    "Base (Gateways)",
    "Transform Branch",
    "Gate (Signers)",
    "Verified Artifact"
  ]
});
