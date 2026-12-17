import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Pre-Dispatch Roofline Fit-Card Gate",
  "metricLabel": "tok/s",
  "formula": "feasible iff tok_s_bound >= target_tok_s",
  "controls": [
    {
      "id": "bw",
      "label": "Link Gbps",
      "min": 1,
      "max": 100,
      "step": 5,
      "value": 10
    },
    {
      "id": "b",
      "label": "Model B",
      "min": 1,
      "max": 70,
      "step": 5,
      "value": 32
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Link Gbps",
        "Plan Bounded DAG Split",
        "Apply Pre-Dispatch Roofline ",
        "Check Model B Constraints",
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
    "Base (Link Gbps)",
    "Transform Branch",
    "Gate (Model B)",
    "Verified Artifact"
  ]
});
