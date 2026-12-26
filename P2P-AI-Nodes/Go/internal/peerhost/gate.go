package peerhost

// gate.go -- how the work of a provider is shared out: requests at once, and places on its lists.
//
// Purpose: a provider serves several people who do not know each other. What one of them does must not use up the places of
// the others. gate shares out requests at once; fair shares out the lists of holds and of release numbers.
//
// Inputs / trust boundaries: the key of a session, which its other side proved, and counts of the provider's own. Outputs:
// yes or no.
//
// Security controls: CWE-400 / CWE-770 / NIST SC-5 (limits for all together and for each person), CWE-667 (a place is given
// back exactly once).
//
// Dependencies: Go standard library.

import (
	"net/http"
	"sync"
	"time"
)

// The time the other side has to take an answer.
const (
	stallTime    = 30 * time.Second // for one step of meteredWriter (32 KiB)
	peerAnswerIn = 6 * time.Minute  // for a whole peer request until the first step; longer than ReadTimeout in serve.go
	webAnswerIn  = time.Minute      // the same for a visitor of a site
)

// answerWithin sets the time in which the other side must have taken what is written next.
//
// SECURITY: without it a reader that stops reading holds its place for ever (CWE-400). Every request sets its own time before
// it writes, because the connection can carry the time of the request before it. A writer without a clock (a test) is left alone.
func answerWithin(w http.ResponseWriter, d time.Duration) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
}

// gate lets a number of requests in at once, and of these at most half for one name.
type gate struct {
	mu   sync.Mutex
	all  int
	each int
	in   int
	by   map[string]int
}

func newGate(all int) *gate { return &gate{all: all, each: (all + 1) / 2, by: map[string]int{}} }

// enter takes a place for name. leave must be called once when ok.
func (g *gate) enter(name string) (leave func(), ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.in >= g.all || g.by[name] >= g.each {
		return nil, false
	}
	g.in++
	g.by[name]++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.in--
		if g.by[name]--; g.by[name] == 0 { // no entry stays behind for a key that never comes back
			delete(g.by, name)
		}
	}, true
}

// fair says whether name may have one more place on a list of max places. Half of the list is shared out evenly between names
// and kept for each; the other half is for whoever comes first. total also counts places of people who are no longer in names.
//
// SECURITY: one customer who fills the list cannot stop the others (CWE-770).
func fair(name string, by map[string]int, names []string, total, max int) bool {
	if total >= max {
		return false
	}
	share := max / 2 / len(names) // names has at least name itself
	if by[name] < share {
		return true
	}
	kept := 0
	for _, n := range names {
		if n != name && by[n] < share {
			kept += share - by[n]
		}
	}
	return total+kept < max
}
