import { createGeminiStudioScene } from "./_gemini_studio.js";
export default createGeminiStudioScene({
  "title": "NEXUS Engine Lanes & Signed Fit-Card Router",
  "metricLabel": "tok/s",
  "formula": "score(p) = w_bw*p.bw + w_ram*p.free_ram - w_rtt*p.rtt",
  "controls": [
    {
      "id": "lanes",
      "label": "Compute lanes",
      "min": 2,
      "max": 8,
      "step": 1,
      "value": 4
    },
    {
      "id": "peers",
      "label": "Peers",
      "min": 2,
      "max": 32,
      "step": 2,
      "value": 8
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Verified Execution",
      "ops": [
        "Normalize & Tokenize Query",
        "Probe Compute lanes Index",
        "Rank Top Candidates (Peers)",
        "Verify Partition Chunks",
        "Compose Provenance Output"
      ]
    },
    {
      "id": "fault",
      "label": "Revocation / Guard Path",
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
    "Compute lanes Filter",
    "Peers Scorer",
    "Verified Partitions"
  ]
});
