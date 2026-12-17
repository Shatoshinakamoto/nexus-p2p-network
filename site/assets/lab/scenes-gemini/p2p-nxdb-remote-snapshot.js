import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Remote NXDB Read-Only Snapshot Client",
  "metricLabel": "MB/s",
  "formula": "accept iff merkle_root(chunks) == expected_root",
  "controls": [
    {
      "id": "parts",
      "label": "Partitions",
      "min": 2,
      "max": 64,
      "step": 2,
      "value": 12
    },
    {
      "id": "kb",
      "label": "Range KiB",
      "min": 64,
      "max": 1024,
      "step": 64,
      "value": 256
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Partitions",
        "Plan Bounded DAG Split",
        "Apply Remote NXDB Read-Only ",
        "Check Range KiB Constraints",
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
    "Base (Partitions)",
    "Transform Branch",
    "Gate (Range KiB)",
    "Verified Artifact"
  ]
});
