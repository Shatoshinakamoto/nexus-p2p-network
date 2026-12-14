// Package embodiedwitness holds the shared, signed statements that make remote-hands results checkable by someone
// other than the node that did the work (rows ENW-5 "witnessed done" and ENW-15 "physical rehearsal" of
// docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-trust.md). Both the gateway and nodes
// import it, so the bytes that are signed are defined once.
//
// What it defines:
//   - Criterion: what "done" means in a form a second machine can check without seeing the first machine's screen:
//     url_sha256 (the SHA-256 of an https resource) or page_contains (an https page contains a short text). Values are
//     bounded and must be https with a public-looking host (the fetching node still guards against SSRF itself);
//   - Statement: a witness's verdict (confirmed | rejected) over task id + receipt digest + criterion, signed with the
//     witness node's Ed25519 key over "P2P-EMBODIED-WITNESS-V1\n" + canonical JSON (keys sorted, no spaces). Anyone
//     holding the witness's public key can check it later, so the co-signature travels with the receipt;
//   - Rehearsal: the simulator run a physical task must name before its "done" counts (simulator word, run digest,
//     result pass|fail).
//
// Trust boundaries: criteria come from requesters (untrusted), statements from witness nodes (untrusted until the
// signature verifies), rehearsal records from the providing node (an untrusted claim that the gateway only shapes).
//
// Security controls: domain-separated Ed25519 (NIST SC-13, CWE-347); canonical bytes rebuilt from parsed values, never
// signed raw input (CWE-347); strict allow-list grammars for every field (CWE-20); bounded sizes (CWE-400); https only
// and no credentials or private-looking hosts in criterion URLs (CWE-918 first line; the fetcher re-checks).
//
// Dependencies: Go standard library only.
package embodiedwitness

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Prefix domain-separates witness signatures from every other signature in the network.
const Prefix = "P2P-EMBODIED-WITNESS-V1\n"

// Criterion kinds.
const (
	KindURLSHA256    = "url_sha256"
	KindPageContains = "page_contains"
)

// Verdicts.
const (
	Confirmed = "confirmed"
	Rejected  = "rejected"
)

// ErrBad is returned for any malformed criterion, statement or rehearsal; ErrSignature for a wrong signature.
var (
	ErrBad       = errors.New("bad_witness")
	ErrSignature = errors.New("bad_witness_signature")
)

var (
	hex64Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	taskRe   = regexp.MustCompile(`^ht_[0-9a-f]{16}$`)
	simRe    = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,31}$`)
	hostWord = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)
)

// Criterion is a done-criterion a second node can check on its own.
type Criterion struct {
	Kind string `json:"kind"`
	URL  string `json:"url"`
	// Value is a 64-hex SHA-256 for url_sha256, or 1-200 characters of text for page_contains.
	Value string `json:"value"`
}

// Check validates a criterion.
//
// Security: https only, no user info, no IP-literal or single-label/local hosts (CWE-918 first line; a witness's
// fetcher must still refuse private addresses after DNS), no control characters (CWE-117), bounded lengths.
func (c Criterion) Check() error {
	if len(c.URL) > 512 {
		return ErrBad
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Host == "" {
		return ErrBad
	}
	host := strings.ToLower(u.Hostname())
	if !hostWord.MatchString(host) || net.ParseIP(host) != nil || !strings.Contains(host, ".") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localhost") ||
		host == "localhost" || (u.Port() != "" && u.Port() != "443") {
		return ErrBad
	}
	switch c.Kind {
	case KindURLSHA256:
		if !hex64Re.MatchString(c.Value) {
			return ErrBad
		}
	case KindPageContains:
		n := utf8.RuneCountInString(c.Value)
		if !utf8.ValidString(c.Value) || n < 1 || n > 200 || strings.ContainsAny(c.Value, "\x00\r\n\t") {
			return ErrBad
		}
	default:
		return ErrBad
	}
	return nil
}

// Statement is a witness's verdict on one remote-hands result.
type Statement struct {
	Task      string    `json:"task"`
	Receipt   string    `json:"receipt"`
	Criterion Criterion `json:"criterion"`
	Verdict   string    `json:"verdict"`
}

// Canonical returns the exact bytes that are signed (after the prefix): keys sorted, no spaces. encoding/json
// escapes <, > and & and sorts nothing by itself, so the layout is spelled out here and string values are encoded one
// by one (json.Marshal of a string is deterministic).
func (s Statement) Canonical() ([]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	q := func(v string) string { b, _ := json.Marshal(v); return string(b) }
	out := `{"criterion":{"kind":` + q(s.Criterion.Kind) + `,"url":` + q(s.Criterion.URL) + `,"value":` + q(s.Criterion.Value) +
		`},"receipt":` + q(s.Receipt) + `,"task":` + q(s.Task) + `,"verdict":` + q(s.Verdict) + `}`
	return []byte(out), nil
}

func (s Statement) check() error {
	if !taskRe.MatchString(s.Task) || !hex64Re.MatchString(s.Receipt) || (s.Verdict != Confirmed && s.Verdict != Rejected) {
		return ErrBad
	}
	return s.Criterion.Check()
}

// Sign signs a statement with the witness node's key and returns the 128-hex signature.
func Sign(s Statement, priv ed25519.PrivateKey) (string, error) {
	c, err := s.Canonical()
	if err != nil {
		return "", err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return "", ErrBad
	}
	return hex.EncodeToString(ed25519.Sign(priv, append([]byte(Prefix), c...))), nil
}

// Verify checks a statement's signature against the witness node's public key (64 hex).
func Verify(s Statement, nodeKey, sig string) error {
	c, err := s.Canonical()
	if err != nil {
		return err
	}
	pk, err1 := hex.DecodeString(nodeKey)
	sg, err2 := hex.DecodeString(sig)
	if err1 != nil || err2 != nil || len(pk) != ed25519.PublicKeySize || len(sg) != ed25519.SignatureSize {
		return ErrBad
	}
	if !ed25519.Verify(ed25519.PublicKey(pk), append([]byte(Prefix), c...), sg) {
		return ErrSignature
	}
	return nil
}

// Rehearsal names the simulator run a physical task did before the real device moved (ENW-15).
type Rehearsal struct {
	// Sim is the simulator's short name (e.g. "mujoco", "gazebo", "isaac.sim"); a-z 0-9 _ . -, 1-32 characters.
	Sim string `json:"sim"`
	// Run is the SHA-256 of the simulator run's record (its log or trace), so the run can be produced later.
	Run string `json:"run"`
	// Result is pass or fail. A failed rehearsal means the real device must not move.
	Result string `json:"result"`
}

// Check validates a rehearsal record.
func (r Rehearsal) Check() error {
	if !simRe.MatchString(r.Sim) || !hex64Re.MatchString(r.Run) || (r.Result != "pass" && r.Result != "fail") {
		return ErrBad
	}
	return nil
}

// PhysicalCapabilities lists the capabilities whose "done" needs a passing rehearsal first (ENW-15).
var PhysicalCapabilities = []string{"robot.move"}

// IsPhysical reports whether a capability moves something in the real world.
func IsPhysical(capability string) bool {
	for _, c := range PhysicalCapabilities {
		if c == capability {
			return true
		}
	}
	return false
}
