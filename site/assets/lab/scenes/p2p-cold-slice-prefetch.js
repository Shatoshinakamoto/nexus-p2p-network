import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Lookahead Slice Prefetch Pipeline",
  "metricLabel": "% hidden",
  "formula": "overlap = min(t_compute, t_net) / t_net",
  "controls": [
    {
      "id": "ahead",
      "label": "Lookahead",
      "min": 1,
      "max": 6,
      "step": 1,
      "value": 2
    },
    {
      "id": "mb",
      "label": "Slice MiB",
      "min": 16,
      "max": 512,
      "step": 16,
      "value": 64
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Lookahead",
        "Plan Bounded DAG Split",
        "Apply Lookahead Slice Prefet",
        "Check Slice MiB Constraints",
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
    "Base (Lookahead)",
    "Transform Branch",
    "Gate (Slice MiB)",
    "Verified Artifact"
  ]
});
