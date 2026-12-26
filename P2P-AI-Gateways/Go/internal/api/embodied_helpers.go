// embodied_helpers.go -- pure embodied-commons route matcher
// (moved from package gateway embodied_commons.go by ADR-051 R-3, PRC-F-28c, 2026-12-25;
// no behaviour change).
//
// Dependencies: Go standard library only.
package api

import "strings"

// IsEmbodiedRoute reports whether path p is an embodied-commons route.
func IsEmbodiedRoute(p string) bool {
	return p == "/v1/embodied/packs" ||
		p == "/v1/embodied/warnings" ||
		p == "/v1/embodied/gaps" ||
		p == "/v1/embodied/consensus" ||
		p == "/v1/embodied/hub" ||
		p == "/v1/embodied/gaps/board" ||
		strings.HasPrefix(p, "/v1/embodied/packs/")
}
