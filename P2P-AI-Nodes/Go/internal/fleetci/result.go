package fleetci

// result.go -- what a runner signs at the end of a job, and how the asker checks it.
//
// Purpose: a Result says which commit was checked (id and a SHA-256 over all its files), with which check, how it ended and
// what the end of the log was. It is good for one ask only: the job id is the random id of the pack the asker made and
// signed for this runner, and the digest is the SHA-256 of that pack's description.
//
// Inputs / trust boundaries: a result is untrusted until Fits accepted it, whether it came over the network, from the store or
// as a file. Outputs: a signed or a checked Result.
//
// Security controls: CWE-347 / CWE-345 (Ed25519 with an own domain text over every field, so no other signature of a device
// key can be taken for a result and the reverse), CWE-294 (job id, digest, commit, tree, check, both devices and the fleet
// must be the ones of the own ask: an old result or one for something else is refused), CWE-20 (strict JSON, allow-lists),
// CWE-770 (sizes), CWE-150 (no control characters in the log), NIST AU-10, SI-7; FIPS 186-5, FIPS 180-4.
//
// Dependencies: Go standard library; internal/teleport (refusals).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	resultSchema = "nexus-ci-result/1"
	resultDomain = "nexus-ci-result-v1\n" // SECURITY: a signature made for anything else never fits a result (CWE-347)
	// MaxResult is the largest result that is read, in bytes.
	MaxResult = 256 << 10
	maxTail   = 32 << 10
)

// States of a job. The ones after StateRunning are final.
const (
	StateQueued      = "queued"
	StateRunning     = "running"
	StatePassed      = "passed"        // every step ended with 0
	StateFailed      = "failed"        // a step ended with another number or by a signal
	StateTimeout     = "timeout"       // ended at the time limit
	StateOutput      = "output_limit"  // ended because it wrote too much
	StateDisk        = "disk_limit"    // ended because its folder grew too large, or the disk got too full
	StateProcs       = "process_limit" // ended because it had too many processes
	StateCanceled    = "canceled"
	StateNotStarted  = "not_started" // a program of the check, or the sandbox, could not be started on the runner
	StateInterrupted = "interrupted" // the runner stopped
	StateRefused     = "refused"     // the asker was no longer a member when the job was to start, or while it ran
)

var finalStates = []string{StatePassed, StateFailed, StateTimeout, StateOutput, StateDisk, StateProcs, StateCanceled, StateNotStarted, StateInterrupted, StateRefused}

// Final reports whether state is one a job ends in.
func Final(state string) bool { return slices.Contains(finalStates, state) }

// Ask is what the asking device remembers about one job.
type Ask struct {
	Job     string `json:"job"`      // the pack's id, 32 hex, random
	FleetID string `json:"fleet_id"` // 64 hex
	From    string `json:"from"`     // the asking device's key, 64 hex
	Runner  string `json:"runner"`   // the runner's key, 64 hex
	Check   string `json:"check"`
	Commit  string `json:"commit"` // 40 hex
	Tree    string `json:"tree"`   // SHA-256 over every committed file (teleport's description of the tree)
	Digest  string `json:"digest"` // SHA-256 of the pack's manifest
}

// Result is the runner's signed answer.
type Result struct {
	Schema string `json:"schema"`
	Ask
	CheckDigest string `json:"check_digest"` // SHA-256 of what the check meant on the runner
	Sandbox     string `json:"sandbox"`
	System      string `json:"system"` // for example linux/amd64
	State       string `json:"state"`
	Step        int    `json:"step"`      // the step it ended in, from 1; 0: none was started
	ExitCode    int    `json:"exit_code"` // of that step; -1 when it has none
	Queued      string `json:"queued"`    // UTC, RFC 3339
	Started     string `json:"started"`   // "" when it never started
	Ended       string `json:"ended"`
	LogBytes    int64  `json:"log_bytes"`
	LogSHA256   string `json:"log_sha256"` // of the whole log as the runner keeps it
	LogTail     string `json:"log_tail"`   // its end, without keys and control characters
	Sig         string `json:"sig"`        // Ed25519 of the runner, 128 hex
}

func refuse(word, detail string, args ...any) error {
	return &teleport.Refusal{Word: word, Detail: fmt.Sprintf(detail, args...)}
}

func isHex(s string, n int) bool { return len(s) == n && strings.Trim(s, "0123456789abcdef") == "" }

// valid holds the fields of an ask to their form.
func (a *Ask) valid() bool {
	return isHex(a.Job, 32) && isHex(a.FleetID, 64) && isHex(a.From, 64) && isHex(a.Runner, 64) && checkName.MatchString(a.Check) &&
		isHex(a.Commit, 40) && isHex(a.Tree, 64) && isHex(a.Digest, 64)
}

// signed is the text under the signature: the domain and the JSON of every field but the signature itself.
func (r Result) signed() []byte {
	r.Sig = ""
	b, _ := json.Marshal(r) // a struct of strings and numbers cannot fail
	return append([]byte(resultDomain), b...)
}

func (r *Result) sign(key ed25519.PrivateKey) {
	r.Sig = hex.EncodeToString(ed25519.Sign(key, r.signed()))
}

// check holds every field to its rules and verifies the signature of the device named as the runner.
func (r *Result) check() error {
	when := func(s string) bool { _, err := time.Parse(time.RFC3339, s); return err == nil }
	if r.Schema != resultSchema || !r.valid() || !isHex(r.CheckDigest, 64) || !isHex(r.LogSHA256, 64) || !isHex(r.Sig, 128) || !Final(r.State) ||
		!slices.Contains([]string{SandboxNative, SandboxWrites, SandboxNone}, r.Sandbox) || !systemName(r.System) || r.Step < 0 || r.Step > maxSteps ||
		(r.State == StatePassed && (r.ExitCode != 0 || r.Step == 0)) || !when(r.Queued) || !when(r.Ended) || (r.Started != "" && !when(r.Started)) ||
		r.LogBytes < 0 || len(r.LogTail) > maxTail || clean(r.LogTail) != r.LogTail {
		return refuse(teleport.RefusedMalformed, "this is not a result of a check")
	}
	pub, _ := hex.DecodeString(r.Runner)
	sig, _ := hex.DecodeString(r.Sig)
	if !ed25519.Verify(pub, r.signed(), sig) {
		return refuse(teleport.RefusedForged, "the signature of the result is wrong: it was changed or forged")
	}
	return nil
}

// systemName reports whether s has the form os/arch.
func systemName(s string) bool {
	return len(s) <= 40 && strings.Count(s, "/") == 1 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789/") == ""
}

// Fits checks the result and that it answers a.
//
// Security: CWE-294 / CWE-345; every field of the ask is compared, not only the id, and the ask is the asker's own record. A
// result for another commit, an earlier ask or another asker is refused whatever its signature says.
func (r *Result) Fits(a Ask) error {
	if err := r.check(); err != nil {
		return err
	}
	if !a.valid() || r.Ask != a {
		return refuse(teleport.RefusedForged, "the result does not answer this ask: another job, commit, check or machine")
	}
	return nil
}

// ParseResult reads a result from JSON and checks its signature. Whether it answers an own ask is the caller's question.
func ParseResult(b []byte) (*Result, error) {
	r := &Result{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if len(b) > MaxResult || dec.Decode(r) != nil || dec.More() {
		return nil, refuse(teleport.RefusedMalformed, "this is not a result of a check")
	}
	return r, r.check()
}

// clean keeps the text of a log and drops what changes a terminal or hides text: control characters but line ends and tabs,
// and invisible format characters.
func clean(s string) string {
	return strings.Map(func(c rune) rune {
		if c == '\n' || c == '\t' {
			return c
		}
		if c == utf8.RuneError || unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || unicode.Is(unicode.Zl, c) || unicode.Is(unicode.Zp, c) {
			return -1
		}
		return c
	}, s)
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// oneLine is a short text without line ends for a table.
func oneLine(s string) string {
	s = strings.Map(func(c rune) rune {
		if c == '\n' || c == '\t' {
			return ' '
		}
		return c
	}, clean(s))
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100])
	}
	return s
}
