import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Wire Quantization & Parity Check",
  "metricLabel": "GB/s",
  "formula": "abs_err <= tol_dtype",
  "controls": [
    {
      "id": "bits",
      "label": "Bits/param",
      "min": 2,
      "max": 16,
      "step": 2,
      "value": 8
    },
    {
      "id": "shards",
      "label": "Shards",
      "min": 2,
      "max": 16,
      "step": 1,
      "value": 4
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Bits/param",
        "Plan Bounded DAG Split",
        "Apply Wire Quantization & Pa",
        "Check Shards Constraints",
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
    "Base (Bits/param)",
    "Transform Branch",
    "Gate (Shards)",
    "Verified Artifact"
  ]
});
