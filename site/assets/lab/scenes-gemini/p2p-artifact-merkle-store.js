import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Content-Addressed Artifact Exchange",
  "metricLabel": "MB/s",
  "formula": "transfer iff digest not in local_store",
  "controls": [
    {
      "id": "mb",
      "label": "Artifact MiB",
      "min": 1,
      "max": 256,
      "step": 4,
      "value": 32
    },
    {
      "id": "hit",
      "label": "Cache hit %",
      "min": 0,
      "max": 100,
      "step": 10,
      "value": 70
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Artifact MiB",
        "Plan Bounded DAG Split",
        "Apply Content-Addressed Arti",
        "Check Cache hit % Constraints",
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
    "Base (Artifact MiB)",
    "Transform Branch",
    "Gate (Cache hit %)",
    "Verified Artifact"
  ]
});
