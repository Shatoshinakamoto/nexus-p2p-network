import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "C++20 Split-Model Stage Worker",
  "metricLabel": "tok/s",
  "formula": "lat = sum_s (compute_s + comm_s)",
  "controls": [
    {
      "id": "stages",
      "label": "Stages",
      "min": 2,
      "max": 16,
      "step": 1,
      "value": 4
    },
    {
      "id": "layers",
      "label": "Layers",
      "min": 16,
      "max": 96,
      "step": 8,
      "value": 40
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Stages",
        "Plan Bounded DAG Split",
        "Apply C++20 Split-Model Stag",
        "Check Layers Constraints",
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
    "Base (Stages)",
    "Transform Branch",
    "Gate (Layers)",
    "Verified Artifact"
  ]
});
