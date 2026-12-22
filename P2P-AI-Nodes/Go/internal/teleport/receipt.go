package teleport

// receipt.go -- the receiver's signed "it is here", and what the sending machine does with it.
//
// Purpose: a receipt says that one pack became a workspace on the device it was made for. The sending machine checks it,
// looks at its own checkout once more, and marks it as moved only when it is still exactly what the pack holds. The mark
// is a note next to the checkout and an entry in the log. Nothing is ever deleted: that is the person's decision.
//
// Inputs / trust boundaries: the receipt is untrusted until its signature was checked with the key of the device the pack
// was for; it can come over the network or as a file somebody carried. Outputs: a note file outside the checkout, a log
// entry.
//
// Security controls: CWE-347 / CWE-345 (signature with its own domain text over every field; pack, manifest and both
// devices must fit the log), CWE-367 (the checkout is compared after the receipt arrived, not before), CWE-59 / CWE-377
// (the note is made with O_EXCL and never replaces a file), CWE-20 (every field on an allow-list).
//
// Dependencies: Go standard library; git (source.go).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	receiptSchema = "nexus-teleport-receipt/1"
	receiptDomain = "nexus-teleport-receipt-v1"
	// MaxReceipt is the largest receipt that is read, in bytes.
	MaxReceipt = 4 << 10
)

// Receipt is the receiver's signed answer.
type Receipt struct {
	Schema string `json:"schema"`
	PackID string `json:"pack_id"`
	Digest string `json:"digest"` // SHA-256 of the manifest
	From   string `json:"from"`   // device that made the pack
	To     string `json:"to"`     // device that unpacked it and signs here
	Folder string `json:"folder"` // name of the new folder there, without its place
	At     string `json:"at"`     // UTC, RFC 3339
	Sig    string `json:"sig"`    // Ed25519, 128 hex
}

// signed is the text under the signature: the fields joined by NUL, which none of them can hold.
func (r *Receipt) signed() []byte {
	return []byte(strings.Join([]string{receiptDomain, r.Schema, r.PackID, r.Digest, r.From, r.To, r.Folder, r.At}, "\x00"))
}

func signReceipt(key ed25519.PrivateKey, m *Manifest, digest, folder string, now time.Time) Receipt {
	r := Receipt{Schema: receiptSchema, PackID: m.PackID, Digest: digest, From: m.From, To: m.To, Folder: folder, At: now.UTC().Format(time.RFC3339)}
	r.Sig = hex.EncodeToString(ed25519.Sign(key, r.signed()))
	return r
}

// check holds the fields to their rules and verifies the signature of the device named in To.
func (r *Receipt) check() error {
	_, terr := time.Parse(time.RFC3339, r.At)
	if r.Schema != receiptSchema || !isHex(r.PackID, 32) || !isHex(r.Digest, 64) || !isHex(r.From, 64) || !isHex(r.To, 64) ||
		!isHex(r.Sig, 128) || terr != nil || checkComponent(r.Folder) != nil {
		return refuse(RefusedMalformed, "this is not a receipt of a workspace")
	}
	pub, _ := hex.DecodeString(r.To)
	sig, _ := hex.DecodeString(r.Sig)
	if !ed25519.Verify(pub, r.signed(), sig) {
		return refuse(RefusedForged, "the signature of the receipt is wrong: it was changed or forged")
	}
	return nil
}

// ParseReceipt reads a receipt from JSON and checks its signature.
func ParseReceipt(b []byte) (*Receipt, error) {
	r := &Receipt{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if len(b) > MaxReceipt || dec.Decode(r) != nil || dec.More() {
		return nil, refuse(RefusedMalformed, "this is not a receipt of a workspace")
	}
	return r, r.check()
}

// digest is one SHA-256 over everything of a checkout that a pack carries: branch, commit and every uncommitted file.
func (l *Look) digest() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00", l.Branch, l.Head)
	for _, f := range l.Files {
		fmt.Fprintf(h, "%s\x00%s\x00%t\x00%d\x00%s\x00", f.Path, f.State, f.Exec, f.Size, f.SHA256)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Remember enters a finished pack into the log of the machine that made it.
func (p *Pack) Remember(log *Log, dir string, now time.Time) error {
	m := &p.Manifest
	dir, err := filepath.Abs(dir)
	if err != nil {
		return refuse(RefusedFailed, "the folder cannot be found")
	}
	l := Look{Branch: m.Branch, Head: m.Head, Files: m.Files}
	return log.add(Record{PackID: m.PackID, Way: WayOut, State: StatePacked, Peer: m.To, Folder: dir, Branch: m.Branch, Head: m.Head,
		Digest: p.Digest, Source: l.digest(), LeftOut: m.LeftOut, Made: m.Created, Expires: m.Expires}, now)
}

// Forget takes a pack out of the log that certainly did not become a workspace.
func (p *Pack) Forget(log *Log) error { return log.drop(p.Manifest.PackID, WayOut) }

// Settled is what became of the checkout after its receipt arrived.
type Settled struct {
	State  string // StateMoved or StateDiverged
	Folder string // the checkout here
	Note   string // the note file; "" when it could not be written
	Why    string // for StateDiverged: what is different, in one sentence
}

// Settle takes the receipt of a pack made on this machine.
//
// Errors: a receipt that does not fit a pack in the log, or a checkout that cannot be read; the log then stays as it is.
// Security: a receipt for a pack that was settled before changes nothing any more, so an old receipt cannot mark a
// checkout that lives again (CWE-294).
func Settle(ctx context.Context, log *Log, r *Receipt, self, label string, now time.Time) (*Settled, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	rec, err := log.Find(r.PackID, WayOut)
	if err != nil {
		return nil, err
	}
	if rec.Digest != r.Digest || rec.Peer != r.To || r.From != self {
		return nil, refuse(RefusedForged, "the receipt does not belong to the pack this machine made")
	}
	if rec.State != StatePacked {
		return &Settled{State: rec.State, Folder: rec.Folder, Note: rec.Note, Why: "this was settled before"}, nil
	}
	s := &Settled{State: StateMoved, Folder: rec.Folder}
	private, done, err := privateFolder(os.TempDir())
	if err != nil {
		return nil, err
	}
	defer done()
	g, err := openRepo(ctx, rec.Folder, private)
	if err != nil {
		return nil, err
	}
	l, err := look(ctx, g, lookOptions{person: true, leaveOut: rec.LeftOut, loose: true})
	switch {
	case ctx.Err() != nil:
		return nil, refuse(RefusedFailed, "stopped")
	case Word(err) == RefusedFailed:
		return nil, err
	case err != nil: // a merge under way, a new link, ...: whatever it is, the pack does not hold it
		s.State, s.Why = StateDiverged, "the checkout is in another state than when it was packed: "+err.Error()
	case l.Head != rec.Head || l.Branch != rec.Branch:
		s.State, s.Why = StateDiverged, "another branch or commit is checked out than the one that was packed"
	case l.digest() != rec.Source:
		s.State, s.Why = StateDiverged, "files were changed after the workspace was packed"
	default:
		s.Note = writeNote(rec, r, label)
	}
	return s, log.edit(r.PackID, WayOut, func(o *Record) {
		if o.State == StatePacked { // SECURITY: another run may have settled it since Find; the first one counts (CWE-367)
			o.State, o.Note, o.Receipt = s.State, s.Note, r
		}
	})
}

// writeNote puts a note next to the checkout and returns its name, or "" when no new file can be made there.
func writeNote(rec Record, r *Receipt, label string) string {
	to := device(r.To, label)
	text := "This workspace was moved to another of your machines.\n\n" +
		"Old copy:    " + rec.Folder + "\n" +
		"Branch:      " + rec.Branch + " at commit " + rec.Head[:12] + "\n" +
		"New copy:    folder \"" + r.Folder + "\" on device " + to + "\n" +
		"Confirmed:   " + r.At + " (receipt for pack " + r.PackID[:8] + ")\n\n" +
		"Nothing was deleted here. Go on working in the new copy: changes you make in both have to be brought together by\n" +
		"hand. When you have looked at the new copy, you can delete the old folder and this note yourself.\n"
	if len(rec.LeftOut) > 0 {
		text += "\nThese changes stayed here, because you left them out:\n"
		for _, p := range rec.LeftOut {
			text += "  " + p + "\n"
		}
	}
	for _, end := range []string{"", "-2", "-3", "-4", "-5"} {
		name := rec.Folder + ".MOVED" + end + ".txt"
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return ""
		}
		_, err = f.WriteString(text)
		if cerr := f.Close(); err != nil || cerr != nil {
			_ = os.Remove(name)
			return ""
		}
		return name
	}
	return ""
}
