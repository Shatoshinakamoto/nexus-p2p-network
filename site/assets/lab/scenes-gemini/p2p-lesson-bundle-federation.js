import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Federated share.lessons Trust Graph",
  "metricLabel": "lessons/s",
  "formula": "import iff signer in trusted_lesson_keys",
  "controls": [
    {
      "id": "pubs",
      "label": "Trusted pubs",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 4
    },
    {
      "id": "lessons",
      "label": "Lessons",
      "min": 5,
      "max": 200,
      "step": 5,
      "value": 40
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Trusted pubs",
        "Plan Bounded DAG Split",
        "Apply Federated share.lesson",
        "Check Lessons Constraints",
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
    "Base (Trusted pubs)",
    "Transform Branch",
    "Gate (Lessons)",
    "Verified Artifact"
  ]
});
