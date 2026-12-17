import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Signed Binary & Manifest Verifier",
  "metricLabel": "MB/s",
  "formula": "install iff sig_valid && sha256_match",
  "controls": [
    {
      "id": "files",
      "label": "Files",
      "min": 1,
      "max": 32,
      "step": 1,
      "value": 8
    },
    {
      "id": "mb",
      "label": "Bundle MiB",
      "min": 4,
      "max": 256,
      "step": 4,
      "value": 32
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Files",
        "Plan Bounded DAG Split",
        "Apply Signed Binary & Manife",
        "Check Bundle MiB Constraints",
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
    "Base (Files)",
    "Transform Branch",
    "Gate (Bundle MiB)",
    "Verified Artifact"
  ]
});
