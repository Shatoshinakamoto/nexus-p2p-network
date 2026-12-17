import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Mandatory Container Bearer Token Gate",
  "metricLabel": "auths/s",
  "formula": "start_ok iff len(token_bytes) >= 32",
  "controls": [
    {
      "id": "bits",
      "label": "Token bits",
      "min": 128,
      "max": 512,
      "step": 64,
      "value": 256
    },
    {
      "id": "reqs",
      "label": "Auth req/s",
      "min": 10,
      "max": 500,
      "step": 10,
      "value": 100
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Token bits",
        "Plan Bounded DAG Split",
        "Apply Mandatory Container Be",
        "Check Auth req/s Constraints",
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
    "Base (Token bits)",
    "Transform Branch",
    "Gate (Auth req/s)",
    "Verified Artifact"
  ]
});
