// requesters.go -- whose tasks a provider takes when the owner keeps a list that can change while it runs (ENW-37,
// docs/features/embodied-hands.md "Only your own machines"). embodiedscope.Policy.Requesters is fixed when the provider
// starts; Provider.Requesters is asked again for every task, before every step and at every watch read, so a machine
// that is taken off the owner's device list is refused from then on, also in the middle of a task.
//
// Inputs / trust boundaries: the list is the owner's own (trusted); the key it is compared with is the one whose signature
// over the scope embodiedscope.Parse has checked. The gateway has no say in it.
//
// Security controls: deny by default (NIST AC-3): a list that cannot be read, or is empty, allows nobody (CWE-636); both
// lists count when both are set (NIST AC-6); a stop uses the fixed word requester_not_allowed (CWE-209) and, like every
// stop, does not count against the provider's reputation at the gateway.
//
// Dependencies: Go standard library and embodiedscope (this module).
package embodiedhands

import (
	"slices"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

// requesterAllowed returns nil when Requesters is not set or names key, and embodiedscope.ErrRequester otherwise.
// key is the requester key of a scope whose signature was checked (64 lowercase hex).
//
// Security: why the list could not be read is not told to the gateway or the requester; the program that supplies the
// list reports that to the owner (CWE-209).
func (p *Provider) requesterAllowed(key string) error {
	if p.Requesters == nil {
		return nil
	}
	keys, err := p.Requesters()
	if err != nil || !slices.Contains(keys, key) {
		return embodiedscope.ErrRequester
	}
	return nil
}
