import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "TandemForge Dual-Slot Fairness Scheduler",
  "metricLabel": "ms wait",
  "formula": "interactive_wait_ms <= sla_ms",
  "controls": [
    {
      "id": "slots",
      "label": "Total slots",
      "min": 2,
      "max": 16,
      "step": 1,
      "value": 6
    },
    {
      "id": "prio",
      "label": "Interactive %",
      "min": 20,
      "max": 90,
      "step": 10,
      "value": 70
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Total slots",
        "Plan Bounded DAG Split",
        "Apply TandemForge Dual-Slot ",
        "Check Interactive % Constraints",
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
    "Base (Total slots)",
    "Transform Branch",
    "Gate (Interactive %)",
    "Verified Artifact"
  ]
});
