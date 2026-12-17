import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "NEXUS Parity & Dual Smart Router",
  "metricLabel": "ms p50",
  "formula": "route = argmin_r (est_latency_r + cost_r)",
  "controls": [
    {
      "id": "routes",
      "label": "Routes",
      "min": 2,
      "max": 12,
      "step": 1,
      "value": 4
    },
    {
      "id": "sla",
      "label": "SLA ms",
      "min": 50,
      "max": 2000,
      "step": 50,
      "value": 300
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Routes Index",
        "Rank Top Candidates (SLA ms)",
        "Verify Partition Chunks",
        "Compose Provenance Output"
      ]
    },
    {
      "id": "fault",
      "label": "Fault / Guard Path",
      "ops": [
        "Low-Confidence / Cold Miss",
        "Trigger Fallback / Escalation",
        "Bound Read Amplification",
        "Verify Candidate Roots",
        "Return Calibrated Result"
      ]
    }
  ],
  "archetype": "tree",
  "nodes": [
    "Query Tokenizer",
    "Routes Filter",
    "SLA ms Scorer",
    "Verified Partitions"
  ]
});
