package gateway

// in_flight.go — counts work that the gateway's stop has to wait for (server.go shutdown): requests that may still
// have something to record, and payments between the charge and their receipt (pay_settle.go).
//
// A sync.WaitGroup does not fit: it cannot wait with a time limit, it cannot refuse new work, and new work that starts
// while somebody waits for the last one is a fault there.
//
// Trust boundaries: none; the callers are this package. Dependencies: Go standard library only.
//
// Security: CWE-404 (the records of the last requests are written before their files are closed), NIST SC-5 (every wait
// has a time limit, whatever a client does).

import (
	"sync"
	"time"
)

// inFlight counts pieces of work that have begun and not ended. The zero value is ready for use.
type inFlight struct {
	mu     sync.Mutex
	n      int
	closed bool          // enter refuses
	idle   chan struct{} // closed when n falls to zero; nil while nobody waits
}

// enter counts one more piece of work, for which the caller must call leave. It returns false, and counts nothing,
// after refuse.
func (f *inFlight) enter() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	f.n++
	return true
}

// leave ends a piece of work that enter has counted.
func (f *inFlight) leave() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n--
	if f.n == 0 && f.idle != nil {
		close(f.idle)
		f.idle = nil
	}
}

// refuse lets no more work begin. What has begun goes on.
func (f *inFlight) refuse() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

// running returns the number of pieces that have begun and not ended.
func (f *inFlight) running() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// wait returns the number of pieces that have not ended: 0 as soon as there are none, or what is left after limit.
func (f *inFlight) wait(limit time.Duration) int {
	f.mu.Lock()
	if f.n == 0 {
		f.mu.Unlock()
		return 0
	}
	if f.idle == nil {
		f.idle = make(chan struct{})
	}
	idle := f.idle
	f.mu.Unlock()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-idle:
		return 0
	case <-t.C:
		return f.running()
	}
}
