package fleetci

// wire.go -- what the two machines say to each other.
//
// Purpose: one connection carries one request. Both devices prove their keys in a TLS session of their own (reach/devicetls.go),
// inside the reach port forward that leads to the runner; every message is one line of JSON.
//
//	asker                                        runner
//	  offer ->                                   <- offer {checks, slots, queue, have, max_bytes}
//	  run {job, check} ->                        <- ready | refused {word}
//	  pack: head ->  <- go   pack: rest ->       <- wait ... accepted, then as after follow
//	  follow {job} ->                            <- state {state, ahead} ... wait ... result
//	  list ->                                    <- jobs            (the asker's own only)
//	  cancel {job} ->                            <- done            (the asker's own only)
//
// Inputs / trust boundaries: both sides hold everything the other one sends for untrusted. Outputs: messages, refusals.
//
// Security controls: CWE-20 / CWE-770 (strict JSON, one buffer per line, time limits on every read and write), CWE-117 /
// CWE-209 (fixed words only), CWE-441 (an ALPN name of its own), NIST SC-8, SC-23.
//
// Dependencies: Go standard library; internal/teleport.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"slices"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/teleport"
)

const (
	// ALPN is the TLS protocol name of a runner.
	ALPN = "nexus-ci/1"

	maxMessage    = 384 << 10 // a result with its log, every character escaped
	maxRequest    = 1 << 10
	handshakeWait = 10 * time.Second
	stepWait      = 60 * time.Second
	waitEvery     = 5 * time.Second
	uploadLimit   = 2 * time.Hour
	followLimit   = 24 * time.Hour
)

// Refusal words of this protocol, besides those of internal/teleport.
const (
	RefusedCheck     = "unknown_check" // the runner's owner did not allow a check with this name
	RefusedQueueFull = "queue_full"
	RefusedNoJob     = "no_such_job" // unknown, removed, or another device's: the answer does not say which
	RefusedStopping  = "stopping"    // the runner is being switched off
)

var ownWords = map[string]string{
	RefusedCheck:     "it has no check with that name",
	RefusedQueueFull: "its queue is full",
	RefusedNoJob:     "it has no such job of this device",
	RefusedStopping:  "it is being switched off",
	RefusedBorrower:  "its owner has not allowed this device to borrow a box",
	RefusedFull:      "all its places are taken",
	RefusedNoBox:     "it has no such box of this device",
	RefusedBoxBusy:   "a command runs in that box already",
	RefusedProgram:   "its owner has not allowed that program",
}

// explain turns a word from the other machine into a refusal. Only known words are believed.
func explain(word string) error {
	if s, ok := ownWords[word]; ok {
		return refuse(word, "the other machine refused: %s", s)
	}
	if s, ok := teleport.Explain(word); ok {
		return refuse(word, "the other machine refused: %s", s)
	}
	return refuse(teleport.RefusedFailed, "the other machine refused for a reason this version does not know")
}

// CheckInfo is what an asker sees of a check: never its commands.
type CheckInfo struct {
	Name     string `json:"name"`
	Digest   string `json:"digest"`
	TimeoutS int    `json:"timeout_s"`
	DiskMB   int    `json:"max_disk_mb"`
}

// Offer is what a runner says about itself.
type Offer struct {
	Checks  []CheckInfo `json:"checks"`
	Sandbox string      `json:"sandbox"`
	System  string      `json:"system"`
	Slots   int         `json:"slots"`
	Running int         `json:"running"`
	Queued  int         `json:"queued"`
	Queue   int         `json:"queue"`
	Have    []string    `json:"have"`
	Max     int64       `json:"max_bytes"`
}

// Has reports whether the runner offers the check.
func (o *Offer) Has(check string) bool {
	return slices.ContainsFunc(o.Checks, func(c CheckInfo) bool { return c.Name == check })
}

// Room reports whether the runner takes another job now.
func (o *Offer) Room() bool { return o.Running+o.Queued < o.Slots+o.Queue }

// valid holds an offer to its rules: it is shown to a person and used to choose a machine.
func (o *Offer) valid() bool {
	return len(o.Checks) <= maxChecks && !slices.ContainsFunc(o.Checks, func(c CheckInfo) bool {
		return !checkName.MatchString(c.Name) || !isHex(c.Digest, 64) || c.TimeoutS < 1 || c.DiskMB < 1
	}) && slices.Contains([]string{SandboxNative, SandboxWrites, SandboxNone}, o.Sandbox) && systemName(o.System) &&
		o.Slots > 0 && o.Running >= 0 && o.Queued >= 0 && o.Queue > 0 && o.Max > 0 && len(o.Have) <= 256
}

// message is one line, in either direction. T says which fields count.
type message struct {
	T      string  `json:"t"`
	Job    string  `json:"job,omitempty"`
	Check  string  `json:"check,omitempty"`
	Word   string  `json:"word,omitempty"`
	State  string  `json:"state,omitempty"`
	Ahead  int     `json:"ahead,omitempty"`
	Offer  *Offer  `json:"offer,omitempty"`
	Jobs   []Job   `json:"jobs,omitempty"`
	Result *Result `json:"result,omitempty"`
	// A borrowed box (SHP-N8, box.go).
	Box   string     `json:"box,omitempty"`
	Lease int        `json:"lease_s,omitempty"`
	Argv  []string   `json:"argv,omitempty"`
	Stdin []byte     `json:"stdin,omitempty"`
	Boxes []Box      `json:"boxes,omitempty"`
	Ran   *BoxResult `json:"ran,omitempty"`
}

func writeMessage(w io.Writer, m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// readMessage reads one line of at most max bytes.
func readMessage(r *bufio.Reader, limit int) (message, error) {
	var m message
	b, err := r.ReadSlice('\n') // SECURITY: the reader's buffer is the limit (CWE-770)
	if err != nil && err != bufio.ErrBufferFull {
		return m, refuse(teleport.RefusedCut, "the connection to the other machine ended")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err != nil || len(b) > limit || dec.Decode(&m) != nil || dec.More() {
		return m, refuse(teleport.RefusedMalformed, "the other machine sent something that cannot be read")
	}
	return m, nil
}

// stepConn gives every read and write its own time limit, so a slow transfer may take long but a dead one does not.
type stepConn struct{ net.Conn }

func (c stepConn) Read(p []byte) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(stepWait))
	return c.Conn.Read(p)
}

func (c stepConn) Write(p []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(stepWait))
	return c.Conn.Write(p)
}

// short is the beginning of a key or id, enough to tell a person's own devices apart.
func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	if id == "" {
		return "unknown"
	}
	return id
}
