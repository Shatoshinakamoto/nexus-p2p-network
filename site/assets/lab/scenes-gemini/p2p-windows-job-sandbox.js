import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "Windows Job Object & Restricted Token",
  "metricLabel": "jobs/s",
  "formula": "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 1",
  "controls": [
    {
      "id": "procs",
      "label": "Max procs",
      "min": 1,
      "max": 16,
      "step": 1,
      "value": 4
    },
    {
      "id": "mem",
      "label": "Mem MiB",
      "min": 128,
      "max": 2048,
      "step": 128,
      "value": 512
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Load Verified Max procs",
        "Plan Bounded DAG Split",
        "Apply Windows Job Object & R",
        "Check Mem MiB Constraints",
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
    "Base (Max procs)",
    "Transform Branch",
    "Gate (Mem MiB)",
    "Verified Artifact"
  ]
});
