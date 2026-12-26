// atlas.go -- ENW-12 "irreversible never remote" check for the atlas segment (the screen map) of a
// nexus-embodb-pack-v1 pack; irreversible.go does the same for its skills.
//
// An atlas says which action leads from one screen of an app to another, and a reader plans its own routes from it. So
// a step that sends, pays, publishes, deletes or touches credentials must not travel in it either. nexus-database has
// the same rule (crates/nxdb/src/body_pack.rs, irreversible_map_steps).
//
// Inputs / trust boundary: the segment text is untrusted (it passed Parse, so its bytes match the signed digest, but
// anyone may be the publisher). Output: a count, or an error for a segment that is not the expected shape.
//
// Security: the deny list of irreversible.go (OWASP LLM06, ENW-12); fails closed on an edge that cannot be read (CWE-20,
// CWE-636) and on one that another program could read differently (strictKeys, CWE-436); bounded work (CWE-400).
// Known limits: those of irreversible.go. Screens are not judged here: a reader checks them when it imports.
//
// Dependencies: Go standard library only.
package embodiedpack

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxAtlasEdges  = 500_000 // as in nexus-database (MAX_PEER_EDGES)
	maxTargetBytes = 256     // the longest target that nexus-database reads
)

// ErrAtlas is returned for an atlas segment that is not the nexus-embodb shape.
var ErrAtlas = errors.New("bad_atlas_segment")

// IrreversibleMapSteps returns how many steps of an atlas segment name an irreversible action. 0 means that this check found
// none. ErrAtlas: the segment is not the expected JSON, holds a step that is not `kind|target`, repeats a key or spells one
// with other letters than the plain lower-case ones of the format.
func IrreversibleMapSteps(segment string) (int, error) {
	var seg struct {
		Edges []struct {
			Action *string `json:"action"`
		} `json:"edges"`
	}
	// SECURITY: the segment is passed on as it is, so this check and whoever imports it must read the same steps (CWE-436).
	if strictKeys(segment) != nil {
		return 0, ErrAtlas
	}
	if err := json.Unmarshal([]byte(segment), &seg); err != nil || len(seg.Edges) > maxAtlasEdges {
		return 0, ErrAtlas
	}
	n := 0
	for _, e := range seg.Edges {
		if e.Action == nil {
			return 0, ErrAtlas
		}
		target, ok := actionTarget(*e.Action)
		if !ok {
			return 0, ErrAtlas
		}
		if targetIrreversible(target) {
			n++
		}
	}
	return n, nil
}

// actionTarget returns the target of a stored action (`kind|target`), and false when the action breaks a rule of the format:
// a kind of lower-case letters and "_", one "|", and a target of at most 256 bytes without control characters.
//
// Security: a second "|" or a missing one could put the button's name where only another reader looks (CWE-20, CWE-436).
func actionTarget(action string) (string, bool) {
	kind, target, found := strings.Cut(action, "|")
	if !found || kind == "" || strings.Trim(kind, "abcdefghijklmnopqrstuvwxyz_") != "" {
		return "", false
	}
	if len(target) > maxTargetBytes || !utf8.ValidString(target) || strings.ContainsRune(target, '|') ||
		strings.IndexFunc(target, unicode.IsControl) >= 0 {
		return "", false
	}
	return target, true
}
