// media_caps.go -- reads an attached node's media offer from its capabilities (ADR-062 MJ1/MJ2).
//
// Purpose: a node whose local NEXUS runtime makes media reports
//
//	"media": {"v": 1, "kinds": ["image", "speech"], "signing_key": {"alg": "ed25519", "key_id": "<16 hex>", "public_key": "<64 hex>"}}
//
// in its authenticated capabilities report (P2P-AI-Nodes/Go/internal/node/media_job.go). The gateway keeps the
// allow-listed kinds and the 32-byte key; media_mark.go accepts only marks signed with that key.
//
// Inputs: the node's capabilities value (untrusted shape). Outputs: kinds and key, or nil, nil.
// Security controls: strict types and an allow-list (CWE-20); the key id must match the key (NEXUS's id rule), so a
// typo cannot pin the wrong key; a node with no valid key gets no media work (fail closed). The key only narrows
// which outputs are accepted: it grants the node nothing (NIST AC-6).
// Dependencies: Go standard library only.
package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"slices"
)

// mediaCapsOf returns the kinds (image, speech, music; at most 4, no repeats) and the signing key of a node's
// `media` capability, or nil, nil when anything is off.
func mediaCapsOf(v any) (kinds, tools []string, key []byte) {
	m, isMap := v.(Map)
	if !isMap {
		return nil, nil, nil
	}
	if ver, _ := m["v"].(float64); ver != 1 {
		return nil, nil, nil
	}
	// "tools" (nodes since 2026-12-26) are the flow tools the runtime has ready; ids this gateway does not know are
	// dropped. They are a separate field so that an older gateway still takes the rest of the offer.
	offered, _ := m["tools"].([]any)
	for _, x := range offered {
		if s, _ := x.(string); slices.Contains(mediaFlowTools, s) && !slices.Contains(tools, s) {
			tools = append(tools, s)
		}
	}
	list, _ := m["kinds"].([]any)
	if (len(list) == 0 && len(tools) == 0) || len(list) > len(mediaKnownKinds) {
		return nil, nil, nil
	}
	for _, x := range list {
		s, _ := x.(string)
		if _, known := mediaFormat[s]; !known || s == "flow" || contains(kinds, s) {
			return nil, nil, nil
		}
		kinds = append(kinds, s)
	}
	if len(tools) > 0 {
		kinds = append(kinds, "flow")
	}
	k, isKey := m["signing_key"].(map[string]any)
	if !isKey {
		return nil, nil, nil
	}
	alg, _ := k["alg"].(string)
	id, _ := k["key_id"].(string)
	pub, _ := k["public_key"].(string)
	if alg != "ed25519" || !mediaHex16.MatchString(id) || !mediaHex64.MatchString(pub) {
		return nil, nil, nil
	}
	b, err := hex.DecodeString(pub)
	if err != nil || len(b) != ed25519.PublicKeySize || mediaKeyID(b) != id {
		return nil, nil, nil
	}
	return kinds, tools, b
}
