import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Distributed MoE Expert Routing Mesh",
  "metricLabel": "tok/s",
  "formula": "traffic = k / E * hidden_dim * 4",
  "controls": [
    {
      "id": "experts",
      "label": "Experts E",
      "min": 8,
      "max": 128,
      "step": 8,
      "value": 64
    },
    {
      "id": "topk",
      "label": "Top-k",
      "min": 1,
      "max": 8,
      "step": 1,
      "value": 2
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Experts E",
        "Plan Bounded DAG Split",
        "Apply Distributed MoE Expert",
        "Check Top-k Constraints",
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
    "Base (Experts E)",
    "Transform Branch",
    "Gate (Top-k)",
    "Verified Artifact"
  ]
});
