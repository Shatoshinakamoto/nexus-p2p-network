import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Scoped Capability Token Delegation",
  "metricLabel": "checks/s",
  "formula": "allow iff scope in token.caps && now < exp",
  "controls": [
    {
      "id": "caps",
      "label": "Token scopes",
      "min": 1,
      "max": 12,
      "step": 1,
      "value": 4
    },
    {
      "id": "ttl",
      "label": "TTL min",
      "min": 5,
      "max": 240,
      "step": 5,
      "value": 30
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Token scopes",
        "Plan Bounded DAG Split",
        "Apply Scoped Capability Toke",
        "Check TTL min Constraints",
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
    "Base (Token scopes)",
    "Transform Branch",
    "Gate (TTL min)",
    "Verified Artifact"
  ]
});
