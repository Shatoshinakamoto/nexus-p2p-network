import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Universal Ed25519 Account Identity",
  "metricLabel": "auths/s",
  "formula": "id = base32(SHA256(ed25519_pubkey)[0..20])",
  "controls": [
    {
      "id": "devs",
      "label": "Linked devices",
      "min": 1,
      "max": 10,
      "step": 1,
      "value": 3
    },
    {
      "id": "sigs",
      "label": "Auth/min",
      "min": 1,
      "max": 60,
      "step": 5,
      "value": 12
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Linked devices",
        "Plan Bounded DAG Split",
        "Apply Universal Ed25519 Acco",
        "Check Auth/min Constraints",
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
    "Base (Linked devices)",
    "Transform Branch",
    "Gate (Auth/min)",
    "Verified Artifact"
  ]
});
