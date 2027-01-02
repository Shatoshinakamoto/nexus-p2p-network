# Follow-ups from the video references (this repo)

Found on 2027-01-02. Full plan: nexus-engine [native tools plan, section 13](https://github.com/Shatoshinakamoto/nexus-engine/pull/639).

The `umfs` and `heretic` packages answer through gateway validator routes
(`P2P-AI-Gateways/Go/internal/gateway/batch50_api.go`). They check the fields a caller sends; no model file is read.

| Row | What | Done when |
|---|---|---|
| VID-2 (network part) | A node that offers or receives a model checks the file itself (hash, content type), not a sender's flags | A wrong hash and a pickle file are refused in a two-node test |
| VID-4 (network part) | The `heretic` descriptor stops presenting the archived upstream tool as recommended | The route's answer says it is archived or is removed |

## Build steps

1. Read the current rules in `internal/umfs` and list which fields can be derived from the file.
2. Compute those where the gateway or node first holds the bytes; cap the size read and reject path escapes (CWE-22).
3. Mark the other fields as stated by the sender, and never let them grant trust by themselves.
4. Test with hostile inputs, record the run in `HistoryTest/`, then update the feature page and changelog.
