// =============================================================================
// File: P2P-AI-Gateways/Go/internal/stagegate/gate.go
// Purpose: Ensures a refused draft or embedding stage is never contacted over
//          the network (D53 / D55 P1).
// Security:
//   - CWE-863 / legal compliance: evaluates licence + trust before invoking
//     dispatch, guaranteeing zero remote calls on refusal.
// =============================================================================

package stagegate

import "errors"

// ErrStageRefused is returned when policy blocks contacting a draft or embedding stage.
var ErrStageRefused = errors.New("stagegate: remote stage refused before contact")

// StagePolicy encodes pre-contact clearance flags for one optional pipeline stage.
type StagePolicy struct {
	StageKind string
	LicenceOK bool
	TrustOK   bool
}

// DispatchIfAllowed calls fn only when both LicenceOK and TrustOK are true.
// Returns (true, nil) when contacted, or (false, ErrStageRefused) with zero calls to fn.
func DispatchIfAllowed(p StagePolicy, fn func() error) (bool, error) {
	if !p.LicenceOK || !p.TrustOK || fn == nil {
		return false, ErrStageRefused
	}
	if err := fn(); err != nil {
		return true, err
	}
	return true, nil
}
