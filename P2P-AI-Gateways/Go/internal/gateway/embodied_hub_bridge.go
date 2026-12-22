package gateway

// File: embodied_hub_bridge.go — embodied packs in the community hub (ENW-21).
//
// The community hub (community_hub.go, owned by the sharing-hub work) already lists packages of kind
// `embodied-pack` and `nxdb-pack`: it gives them search, summaries, verified publishers, federation and leases.
// The embodied commons (embodied_commons.go) is where pack content is checked and where replays are voted on.
// This file joins the two without changing either: a hub listing and a commons pack are the same pack when the
// listing's signed compat block names the pack's signing key and Merkle root.
//
//	GET /v1/embodied/hub[?cid=<manifest cid>]   hub listings of packs this commons holds, each with the commons
//	                                            score, votes and warning state (what a hub page shows instead of
//	                                            collecting a second vote)
//	GET /v1/embodied/packs                      each row gains `hub: [{cid, name, version, verified}]`
//
// Inputs: the hub's verified manifests (already signature-checked by the hub at publish) and the commons' packs
// (already verified at publish). Nothing new comes from a client except the optional cid query value.
// Trust boundary: read-only. This file never writes hub or commons state.
//
// Security controls:
//   - The match uses two values signed on both sides: the manifest's compat.pack_key and compat.merkle_root
//     (signed by the share publisher) against the pack's own key and head (signed by the pack key). A listing
//     that names a pack it does not carry only earns a link to that pack's real score; it cannot change the
//     score (CWE-345). The share install still re-verifies the pack against the block.
//   - Same visibility as each side: mature listings are left out (as the hub's default list does), uploader key
//     ids are never shown (CWE-200), and the route needs a key like the rest of the commons.
//   - Bounded: at most hubBridgeMax links are returned, and cid is checked against the CID grammar (CWE-20,
//     CWE-400).
//   - Locks are never nested: the hub is read under its own lock first, then the commons under its own
//     (no lock-order deadlock, CWE-833).
//
// Dependencies: Go standard library and the node module's sharepkg (CID grammar).

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const hubBridgeMax = 200

// hubPackLink is one hub listing of a pack kind, reduced to what the bridge needs.
type hubPackLink struct {
	key      string // packKey of the pack it names
	cid      string
	name     string
	version  string
	title    string
	kind     string
	verified bool
	mirrored bool
}

// packKey is the join key: the pack's signing key and Merkle root. Both are fixed-length lowercase hex.
func packKey(publisher, merkleRoot string) string { return publisher + "\n" + merkleRoot }

// packMerkleRoot reads the Merkle root from a stored pack (the head is a JSON string inside the pack JSON).
// The pack was verified when it was stored, so this is a plain read; anything unexpected gives "".
func packMerkleRoot(raw []byte) string {
	var outer struct {
		Head string `json:"head"`
	}
	var head struct {
		MerkleRoot string `json:"merkle_root"`
	}
	if json.Unmarshal(raw, &outer) != nil || json.Unmarshal([]byte(outer.Head), &head) != nil ||
		!commonsHex64Re.MatchString(head.MerkleRoot) {
		return ""
	}
	return head.MerkleRoot
}

// hubPackLinks returns the hub's pack listings by packKey. Nil when the hub is off. It takes only the hub lock.
func (g *Gateway) hubPackLinks() map[string][]hubPackLink {
	h := g.share
	if h == nil {
		return nil
	}
	out := map[string][]hubPackLink{}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, l := range h.order {
		if (l.Kind != "embodied-pack" && l.Kind != "nxdb-pack") || l.Mature {
			continue
		}
		// The manifest was verified at publish; only the two signed compat values are read here.
		var m struct {
			Compat struct {
				PackKey    string `json:"pack_key"`
				MerkleRoot string `json:"merkle_root"`
			} `json:"compat"`
		}
		if json.Unmarshal(l.raw, &m) != nil || !commonsHex64Re.MatchString(m.Compat.PackKey) ||
			!commonsHex64Re.MatchString(m.Compat.MerkleRoot) {
			continue
		}
		k := packKey(m.Compat.PackKey, m.Compat.MerkleRoot)
		out[k] = append(out[k], hubPackLink{key: k, cid: l.CID, name: l.Name, version: l.Version, title: l.Title,
			kind: l.Kind, verified: h.pubs.verified(l.Publisher), mirrored: h.mirror.has(l.CID)})
	}
	return out
}

func (l hubPackLink) view() Map {
	return Map{"cid": l.cid, "name": l.name, "version": l.version, "verified": l.verified}
}

// commonsHub handles GET /v1/embodied/hub[?cid=]: every hub listing whose pack this commons holds, with the
// commons' own score for it. Sorted by score, then listing CID. An unknown or unmatched cid gives an empty list.
func (g *Gateway) commonsHub(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	cid := r.URL.Query().Get("cid")
	if cid != "" && !sharepkg.ValidCID(cid) {
		return newErr(400, "cid must be a manifest CID", "invalid_request")
	}
	if g.share == nil {
		return newErr(404, "the community hub is not enabled on this gateway", "not_found")
	}
	links := g.hubPackLinks() // hub lock taken and released here, before the commons lock
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []Map{}
	for _, p := range c.packs {
		for _, l := range links[packKey(p.Publisher, p.merkle)] {
			if cid != "" && l.cid != cid {
				continue
			}
			out = append(out, Map{"cid": l.cid, "kind": l.kind, "name": l.name, "version": l.version, "title": l.title,
				"verified": l.verified, "mirrored": l.mirrored, "pack": c.summaryLocked(p, k)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		si, sj := out[i]["pack"].(Map)["score"].(float64), out[j]["pack"].(Map)["score"].(float64)
		if si != sj {
			return si > sj
		}
		return out[i]["cid"].(string) < out[j]["cid"].(string)
	})
	if len(out) > hubBridgeMax {
		out = out[:hubBridgeMax]
	}
	return ok200(w, Map{"object": "list", "data": out})
}
