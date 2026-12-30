// =============================================================================
// File: P2P-AI-Gateways/Go/internal/directroute/handoff.go
// Purpose: Direct peer-to-peer activation handoff metadata validator ensuring
//          the gateway carries zero activation tensor bytes (NEXT_TODO.md:377).
// Security:
//   - CWE-200 / CWE-400: fails closed whenever a gateway relay envelope carries
//     activation bytes (> 0) or non-empty tensor payload slices.
//   - CWE-20: validates peer IDs, session IDs, and bounded token ID counts.
// =============================================================================

package directroute

import (
	"errors"
	"fmt"
	"strings"
)

// MaxTokenIDsPerStep bounds control-plane token IDs returned from tail to head.
const MaxTokenIDsPerStep = 256

var (
	// ErrGatewayCarriedActivation is returned if any activation bytes touch the gateway control plane.
	ErrGatewayCarriedActivation = errors.New("directroute: gateway must carry zero activation bytes")
	// ErrInvalidHandoff is returned for malformed peer/session fields or oversized token lists.
	ErrInvalidHandoff = errors.New("directroute: invalid handoff metadata")
)

// ActivationHandoff describes a direct head->tail activation transfer audited by the gateway.
type ActivationHandoff struct {
	SessionID             string
	HeadPeerID            string
	TailPeerID            string
	StepIndex             int64
	DirectBytesSent       int64
	GatewayBytesCarried   int64
	GatewayPayloadPresent bool
	ReturnedTokenIDs      []int64
}

// AuditHandoff enforces that activations moved strictly head->tail directly and
// only bounded integer token IDs were reported back (zero activation bytes via gateway).
func AuditHandoff(h ActivationHandoff) error {
	if strings.TrimSpace(h.SessionID) == "" || strings.TrimSpace(h.HeadPeerID) == "" || strings.TrimSpace(h.TailPeerID) == "" {
		return fmt.Errorf("%w: session, head, and tail peer IDs required", ErrInvalidHandoff)
	}
	if h.HeadPeerID == h.TailPeerID {
		return fmt.Errorf("%w: head and tail must be distinct peers", ErrInvalidHandoff)
	}
	if h.StepIndex < 0 || h.DirectBytesSent <= 0 {
		return fmt.Errorf("%w: step index >= 0 and positive direct bytes required", ErrInvalidHandoff)
	}
	if h.GatewayBytesCarried != 0 || h.GatewayPayloadPresent {
		return ErrGatewayCarriedActivation
	}
	if len(h.ReturnedTokenIDs) > MaxTokenIDsPerStep {
		return fmt.Errorf("%w: too many returned token IDs", ErrInvalidHandoff)
	}
	return nil
}
