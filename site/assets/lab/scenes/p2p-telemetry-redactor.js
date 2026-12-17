import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Public Telemetry PII & Path Redactor",
  "metricLabel": "scans/s",
  "formula": "pii_matches(redacted_report) == 0",
  "controls": [
    {
      "id": "fields",
      "label": "Fields",
      "min": 4,
      "max": 32,
      "step": 2,
      "value": 12
    },
    {
      "id": "kb",
      "label": "Report KiB",
      "min": 1,
      "max": 64,
      "step": 1,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Fields",
        "Plan Bounded DAG Split",
        "Apply Public Telemetry PII &",
        "Check Report KiB Constraints",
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
    "Base (Fields)",
    "Transform Branch",
    "Gate (Report KiB)",
    "Verified Artifact"
  ]
});
