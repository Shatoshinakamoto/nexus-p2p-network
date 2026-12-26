package master

// origin.go -- ADR-051 R-3 leaf slice extracted from gateway/master.go.
//
// Purpose: pure origin classification and opt-in node acceptance checks for federation/master work.
// Security controls: deny by default (CWE-636); unknown origins are always refused.
// Dependencies: standard library only.

// FedOrigin classifies the command origin of work arriving over a gateway's federation member link.
func FedOrigin(masterActive, federationOpen bool, masterOrigin, publicOrigin string) string {
	switch {
	case masterActive:
		return masterOrigin
	case federationOpen:
		return publicOrigin
	}
	return ""
}

// NodeServesOrigin reports whether a node opted in to work of origin (unknown origins fail closed).
func NodeServesOrigin(origin, publicOrigin, masterOrigin string, servesPublic, servesMaster bool) bool {
	switch origin {
	case "":
		return true
	case publicOrigin:
		return servesPublic
	case masterOrigin:
		return servesMaster
	}
	return false
}
