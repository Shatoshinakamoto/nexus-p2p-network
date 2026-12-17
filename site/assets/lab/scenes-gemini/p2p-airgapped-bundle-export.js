import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Offline Signed Bundle Export & Import",
  "metricLabel": "MB/s",
  "formula": "import iff verify_offline_merkle(bundle) == OK",
  "controls": [
    {
      "id": "mb",
      "label": "Bundle MiB",
      "min": 4,
      "max": 512,
      "step": 8,
      "value": 64
    },
    {
      "id": "parts",
      "label": "Parts",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Bundle MiB",
        "Plan Bounded DAG Split",
        "Apply Offline Signed Bundle ",
        "Check Parts Constraints",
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
    "Base (Bundle MiB)",
    "Transform Branch",
    "Gate (Parts)",
    "Verified Artifact"
  ]
});
