import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Atomic Copy-on-Write Project Drafts",
  "metricLabel": "commits/h",
  "formula": "commit_ok iff all_hashes_match && tests_pass",
  "controls": [
    {
      "id": "files",
      "label": "Draft files",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 6
    },
    {
      "id": "checks",
      "label": "Test gates",
      "min": 1,
      "max": 8,
      "step": 1,
      "value": 3
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Draft files",
        "Plan Bounded DAG Split",
        "Apply Atomic Copy-on-Write P",
        "Check Test gates Constraints",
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
    "Base (Draft files)",
    "Transform Branch",
    "Gate (Test gates)",
    "Verified Artifact"
  ]
});
