import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Weighted Fair Queuing Across Tenants",
  "metricLabel": "MB/s",
  "formula": "share_i = w_i / sum_j w_j",
  "controls": [
    {
      "id": "tenants",
      "label": "Tenants",
      "min": 2,
      "max": 16,
      "step": 2,
      "value": 4
    },
    {
      "id": "mbps",
      "label": "Link Mbps",
      "min": 50,
      "max": 1000,
      "step": 50,
      "value": 400
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Tenants",
        "Plan Bounded DAG Split",
        "Apply Weighted Fair Queuing ",
        "Check Link Mbps Constraints",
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
    "Base (Tenants)",
    "Transform Branch",
    "Gate (Link Mbps)",
    "Verified Artifact"
  ]
});
