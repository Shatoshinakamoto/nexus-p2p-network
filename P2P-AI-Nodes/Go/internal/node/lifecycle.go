// Node lifecycle rules shared by the run loop, event delivery and shutdown (NODE-SPEC section 11, vectors `backoff`).
//
// Purpose: one place for the reconnect backoff, the retry rule for terminal job events and command results, and the
// shutdown grace period, so the Go node behaves exactly like the Python, TypeScript, Rust and C++ nodes.
//
// Inputs / trust boundaries: HTTP status codes from the gateway (untrusted, only compared with fixed ranges) and the
// node's own stop channel. Outputs: delays and yes/no retry decisions.
//
// Security controls:
//   - Bounded retries (3 attempts, 0.5 s and 1 s apart) and a bounded backoff (at most 60 s), so a failing gateway can't
//     make the node spin or wait forever (CWE-400, CWE-835; NIST SP 800-53 SC-5).
//   - Jitter spreads the reconnects of many nodes after a gateway restart (SC-5).
//   - Only network errors, 429 and 5xx are retried; any other 4xx (401, 404, ...) is final (fail closed).
//   - The jitter uses math/rand/v2 on purpose: the value is not a secret and needs no CSPRNG.
//
// Dependencies: standard library only.
package node

import (
	"errors"
	"math/rand/v2"
	"time"
)

const (
	// MaxBackoffS is the longest reconnect backoff in seconds.
	MaxBackoffS = 60.0
	// RetryAttempts is the number of attempts for a terminal event or command result (first try plus two retries).
	RetryAttempts = 3
	// ShutdownGraceS is how long shutdown waits for running jobs to end before the process exits.
	ShutdownGraceS = 5.0
)

// RetryDelaysS are the waits before the second and the third attempt, in seconds.
var RetryDelaysS = []float64{0.5, 1.0}

// retrySleep is the wait between attempts; tests replace it.
var retrySleep = func(s float64) { time.Sleep(time.Duration(s * float64(time.Second))) }

// BackoffDelay returns the wait before the next reconnect attempt: backoff × (0.5 + r ÷ 2) for r in [0, 1), so
// between half and all of the backoff ("equal jitter").
func BackoffDelay(backoffS, r float64) float64 { return backoffS * (0.5 + r/2) }

// NextBackoff returns the backoff after one more failure: doubled, at most MaxBackoffS.
func NextBackoff(backoffS float64) float64 { return min(MaxBackoffS, backoffS*2) }

// Retryable reports whether a failed send may be tried again. status is the HTTP status of the answer, or 0 for a
// network error (no answer). True for 0, 429 and 500-599.
func Retryable(status int) bool {
	return status == 0 || status == 429 || (status >= 500 && status <= 599)
}

// jittered is BackoffDelay with a fresh random r (not security relevant, see the file header).
var jittered = func(backoffS float64) float64 { return BackoffDelay(backoffS, rand.Float64()) } // #nosec G404 -- jitter, not a secret

// statusOf maps a send error to the status Retryable expects: the HTTP status, or 0 for a network error.
func statusOf(err error) int {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}

// isTerminal reports whether an event ends a job (only those are retried).
func isTerminal(ev map[string]any) bool {
	t, _ := ev["type"].(string)
	return t == "completed" || t == "error"
}

// sendWithRetry calls send up to RetryAttempts times while the failure is retryable and stopping() is false.
// It returns the last error. SECURITY: bounded attempts and fixed delays (CWE-400); never holds up shutdown.
func sendWithRetry(send func() error, stopping func() bool) error {
	return sendWithRetryIf(send, stopping, Retryable)
}

// sendWithRetryIf is sendWithRetry with its own test of which HTTP statuses (0 = no answer) may be tried again.
func sendWithRetryIf(send func() error, stopping func() bool, retryable func(int) bool) error {
	return sendWithDelays(send, stopping, retryable, RetryDelaysS)
}

// SeqRetryDelaysS are the waits between attempts of a numbered job event (event_seq_v1, PRC-B-01a): 7.5 s in all,
// long enough for another gateway replica to take the node's session over after its replica stopped (the forwarding
// replica waits up to 5 s for a stopped one, then counts it as gone).
var SeqRetryDelaysS = []float64{0.5, 1.0, 2.0, 4.0}

// sendWithDelays calls send once plus once per delay while the failure is retryable and stopping() is false.
// SECURITY: bounded attempts and fixed delays (CWE-400); never holds up shutdown.
func sendWithDelays(send func() error, stopping func() bool, retryable func(int) bool, delays []float64) error {
	for attempt := 0; ; attempt++ {
		err := send()
		if err == nil || attempt >= len(delays) || stopping() || !retryable(statusOf(err)) {
			return err
		}
		retrySleep(delays[attempt])
		if stopping() {
			return err
		}
	}
}
