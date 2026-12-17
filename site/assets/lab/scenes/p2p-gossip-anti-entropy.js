import { createClaudeStudioScene } from "./_claude_studio.js";
export default createClaudeStudioScene({
  "title": "Anti-Entropy Merkle Digest Gossip",
  "metricLabel": "KB/s",
  "formula": "bytes_synced = delta_leaves * leaf_size",
  "controls": [
    {
      "id": "fanout",
      "label": "Fanout k",
      "min": 2,
      "max": 8,
      "step": 1,
      "value": 3
    },
    {
      "id": "leaves",
      "label": "Tree leaves",
      "min": 16,
      "max": 512,
      "step": 16,
      "value": 128
    }
  ],
  "modes": [
    {
      "id": "primary",
      "label": "Standard Protocol",
      "ops": [
        "Stage Fanout k Payload",
        "Compute Canonical SHA-256",
        "Link to Previous Digest",
        "Fold at Tree leaves Threshold",
        "Seal Atomic Checkpoint"
      ]
    },
    {
      "id": "fault",
      "label": "Fault / Guard Path",
      "ops": [
        "Simulate Torn / Altered Byte",
        "Recompute Chain Digest",
        "Detect Merkle Mismatch",
        "Refuse Corrupt Tail",
        "Roll Forward Clean Base"
      ]
    }
  ],
  "archetype": "journal",
  "nodes": [
    "Delta Entry #1",
    "Delta Entry #2",
    "Batch (Fanout k)",
    "SHA-256 Link",
    "Merkle Vault"
  ]
});
