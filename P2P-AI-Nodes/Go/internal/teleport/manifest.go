// Package teleport moves a git checkout, with its unpushed commits and its uncommitted changes, from one of a person's
// machines to another machine of the same fleet (SHP-N7, docs/features/teleport-workspace.md).
package teleport

// manifest.go -- what a pack says about itself, and the frame around it.
//
// Purpose: a pack is one stream of bytes, the same in a file and over the network:
//
//	magic                "NXTELEPORT1\n"
//	device key           32 bytes, the Ed25519 public key of the machine that made the pack
//	signature            64 bytes, over packDomain and the manifest bytes
//	manifest length      4 bytes, big endian
//	manifest             JSON (Manifest)
//	bundle               a git bundle with the commits the other machine lacks (Manifest.Bundle.Size bytes, may be 0)
//	files                the uncommitted files, one after the other in the order of Manifest.Files
//
// Everything after the manifest is covered by the SHA-256 values in it, and the manifest by the signature. A pack names
// the one device it is for and the fleet both belong to, and it runs out.
//
// Inputs / trust boundaries: the whole stream is untrusted. ReadHead checks the signature before the JSON is parsed;
// whether the key that signed belongs to the fleet is the caller's question (unpack.go).
// Outputs: a checked Manifest; refusals with one fixed word (Refused*), the only text that ever crosses the network.
//
// Security controls: CWE-347 / CWE-345 (signature first, own domain text), CWE-20 (strict JSON in exactly the form this
// program writes, every field on an allow-list), CWE-400 / CWE-770 / CWE-789 (every length is bounded before anything is
// read or stored), CWE-294 (random pack id, receiver, expiry), CWE-354 (SHA-256 per part), CWE-117 / CWE-209 (fixed
// words), NIST SI-7, SC-8, AU-10; FIPS 186-5 (Ed25519), FIPS 180-4 (SHA-256).
//
// Dependencies: Go standard library.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	// Schema is the version of the manifest.
	Schema     = "nexus-teleport/1"
	magic      = "NXTELEPORT1\n"
	packDomain = "nexus-teleport-pack-v1\n" // SECURITY: a signature made for anything else never fits a pack (CWE-347)

	maxManifest = 8 << 20 // bytes of manifest JSON
	// MaxFiles is the most uncommitted files one pack carries.
	MaxFiles     = 10000
	maxTreeFiles = 200000    // files of the committed tree
	maxTreeBytes = 8 << 30   // bytes of the committed tree once it is written out
	maxFileBytes = 100 << 20 // one file, committed or not
	maxBase      = 1024      // commits the other machine must have
	maxHave      = 256       // commits a receiver offers as already there
	// DefaultMaxPack and MaxMaxPack bound a whole pack; a person can choose a value in between.
	DefaultMaxPack = 512 << 20
	MaxMaxPack     = 4 << 30
	// DefaultLifetime is how long a pack can be unpacked; MaxLifetime is the most a receiver accepts.
	DefaultLifetime = 24 * time.Hour
	MaxLifetime     = 7 * 24 * time.Hour
	clockSkew       = 5 * time.Minute
)

// Refusal words. They are the whole vocabulary of what one machine tells another and of the audit lines.
const (
	RefusedMalformed   = "malformed"              // not a pack, or a field outside its rules
	RefusedForged      = "forged"                 // a signature or a hash does not match
	RefusedCut         = "cut"                    // the pack ends early, or goes on after its end
	RefusedNotForMe    = "other_receiver"         // made for another device
	RefusedNotMember   = "not_member"             // the other device is not a member of this fleet
	RefusedRemoved     = "removed_device"         // the other device was removed from this fleet
	RefusedSelf        = "this_device_not_member" // this device is not, or no longer, a member
	RefusedOtherFleet  = "other_fleet"            // made in another fleet
	RefusedTime        = "expired"                // too old, made in the future, or valid for too long
	RefusedReplay      = "used_before"            // a pack is unpacked once
	RefusedTooLarge    = "too_large"              // over a limit
	RefusedBadName     = "bad_name"               // a path, folder or branch name that is not allowed
	RefusedCaseClash   = "case_clash"             // two paths that differ only by case
	RefusedLink        = "symlink"                // a symbolic link, or another thing that is not a plain file
	RefusedSubmodule   = "submodule"              // a submodule, or a repository inside the repository
	RefusedLFS         = "lfs"                    // a Git LFS pointer: the real file is somewhere else
	RefusedSecret      = "secret"                 // the secret scan found something
	RefusedState       = "bad_state"              // the checkout is in a state that cannot be packed (merge, detached, ...)
	RefusedBundle      = "bad_bundle"             // other refs or commits than the manifest names, or broken objects
	RefusedBaseMissing = "base_missing"           // the commits the pack builds on are not here
	RefusedMismatch    = "mismatch"               // the unpacked workspace is not what the manifest describes
	RefusedExists      = "folder_exists"          // never over an existing folder
	RefusedBusy        = "busy"                   // another workspace is arriving
	RefusedFailed      = "failed"                 // this machine could not do it (disk, git, a program in the way)
)

// refusalWords is the allow-list for a word that came from the other machine.
var refusalWords = []string{RefusedMalformed, RefusedForged, RefusedCut, RefusedNotForMe, RefusedNotMember, RefusedRemoved,
	RefusedSelf, RefusedOtherFleet, RefusedTime, RefusedReplay, RefusedTooLarge, RefusedBadName, RefusedCaseClash, RefusedLink,
	RefusedSubmodule, RefusedLFS, RefusedSecret, RefusedState, RefusedBundle, RefusedBaseMissing, RefusedMismatch,
	RefusedExists, RefusedBusy, RefusedFailed}

// Refusal is why something was refused: Word is one of Refused*, Detail is a sentence for the person at this machine. The
// detail is never sent and never written to an audit line.
type Refusal struct{ Word, Detail string }

func (r *Refusal) Error() string { return r.Detail + " (" + r.Word + ")" }

func refuse(word, detail string, args ...any) error {
	return &Refusal{Word: word, Detail: fmt.Sprintf(detail, args...)}
}

// Word returns the refusal word of err: "" for nil, RefusedFailed for an error that is not a Refusal.
func Word(err error) string {
	var r *Refusal
	switch {
	case err == nil:
		return ""
	case errors.As(err, &r):
		return r.Word
	}
	return RefusedFailed
}

// Blob is one part of the pack by size and SHA-256 (lowercase hex).
type Blob struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Tree describes the committed files at Manifest.Head: how many, how many bytes, and one SHA-256 over the list of all of
// them (treeDigest), so that the result can be compared without relying on git's own SHA-1 names.
type Tree struct {
	Files  int    `json:"files"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// States of a file that differs from the last commit.
const (
	StateChanged = "changed"
	StateNew     = "new"
	StateDeleted = "deleted"
)

// File is one uncommitted change, always with the whole file, never as a patch.
type File struct {
	Path   string `json:"path"`
	State  string `json:"state"`
	Exec   bool   `json:"exec"`   // may be run as a program
	Added  bool   `json:"added"`  // a new file that "git add" was used on
	Size   int64  `json:"size"`   // 0 for a deleted file
	SHA256 string `json:"sha256"` // "" for a deleted file
}

// Manifest describes one pack.
type Manifest struct {
	Schema  string   `json:"schema"`
	PackID  string   `json:"pack_id"`  // 32 hex, random
	FleetID string   `json:"fleet_id"` // the fleet both devices belong to
	From    string   `json:"from"`     // device key (64 hex) of the machine that made the pack
	To      string   `json:"to"`       // device key (64 hex) of the only machine that may unpack it
	Created string   `json:"created"`  // UTC, RFC 3339, whole seconds
	Expires string   `json:"expires"`
	Repo    string   `json:"repo"`   // name of the folder it was in
	Branch  string   `json:"branch"` // without refs/heads/
	Remote  string   `json:"remote"` // address of "origin", or ""
	Head    string   `json:"head"`   // commit the branch is at
	Base    []string `json:"base"`   // commits the receiver must have already; empty: the bundle has the whole history
	Commits int      `json:"commits"`
	Bundle  Blob     `json:"bundle"`
	Tree    Tree     `json:"tree"`
	Files   []File   `json:"files"`    // sorted by path
	LeftOut []string `json:"left_out"` // changes the person left behind on purpose
}

// isHex reports whether s is exactly n lowercase hex characters.
func isHex(s string, n int) bool {
	return len(s) == n && strings.Trim(s, "0123456789abcdef") == ""
}

// bodySize is the number of bytes after the manifest. Call it after check.
func (m *Manifest) bodySize() int64 {
	n := m.Bundle.Size
	for _, f := range m.Files {
		n += f.Size
	}
	return n
}

// times returns the two times of a manifest.
func (m *Manifest) times() (created, expires time.Time, err error) {
	if created, err = time.Parse(time.RFC3339, m.Created); err == nil {
		expires, err = time.Parse(time.RFC3339, m.Expires)
	}
	if err != nil || created.UTC().Format(time.RFC3339) != m.Created || expires.UTC().Format(time.RFC3339) != m.Expires {
		return created, expires, refuse(RefusedMalformed, "the pack has no proper dates")
	}
	return created, expires, nil
}

// check holds every field to its rules. maxPack is this machine's limit for the body.
//
// Security: nothing of the pack beyond the manifest is read before this passed; sizes are added up here with every
// summand bounded first, so the sum cannot overflow (CWE-190, CWE-770).
func (m *Manifest) check(now time.Time, maxPack int64) error {
	bad := func(what string) error {
		return refuse(RefusedMalformed, "the pack's description is not valid: %s", what)
	}
	switch {
	case m.Schema != Schema:
		return bad("it has another version than this program knows")
	case !isHex(m.PackID, 32) || !isHex(m.FleetID, 64) || !isHex(m.From, 64) || !isHex(m.To, 64):
		return bad("pack id, fleet id or device key")
	case m.From == m.To:
		return bad("it goes to the device it comes from")
	case !isHex(m.Head, 40) || !isHex(m.Tree.SHA256, 64) || !isHex(m.Bundle.SHA256, 64):
		return bad("commit or hash")
	case m.Base == nil || m.Files == nil || m.LeftOut == nil || len(m.Base) > maxBase:
		return bad("lists")
	case m.Commits < 0 || (m.Commits == 0) != (m.Bundle.Size == 0) || (m.Commits == 0 && !slices.Equal(m.Base, []string{m.Head})):
		return bad("commits")
	case m.Remote != cleanRemote(m.Remote):
		return bad("address of the remote")
	}
	if err := checkComponent(m.Repo); err != nil {
		return err
	}
	if err := checkBranch(m.Branch); err != nil {
		return err
	}
	for i, b := range m.Base {
		if !isHex(b, 40) || slices.Contains(m.Base[:i], b) {
			return bad("commits it builds on")
		}
	}
	created, expires, err := m.times()
	if err != nil {
		return err
	}
	// SECURITY: a pack is good for a short time only, so an old copy of one is useless even to a machine that lost its
	// record of used packs (CWE-294).
	if now.Before(created.Add(-clockSkew)) || !now.Before(expires) || expires.Sub(created) > MaxLifetime || !created.Before(expires) {
		return refuse(RefusedTime, "the pack is no longer valid, or a clock is wrong: it was made at %s and is valid until %s", m.Created, m.Expires)
	}

	if m.Bundle.Size < 0 || m.Bundle.Size > maxPack || m.Tree.Files < 0 || m.Tree.Files > maxTreeFiles || m.Tree.Bytes < 0 || m.Tree.Bytes > maxTreeBytes {
		return refuse(RefusedTooLarge, "the history or the committed files are larger than this machine accepts")
	}
	if len(m.Files) > MaxFiles || len(m.LeftOut) > MaxFiles {
		return refuse(RefusedTooLarge, "more than %d uncommitted files", MaxFiles)
	}
	sum, last := m.Bundle.Size, ""
	for i, f := range m.Files {
		if err := CheckPath(f.Path); err != nil {
			return err
		}
		if i > 0 && f.Path <= last {
			return bad("the files are not in order, or one is listed twice")
		}
		last = f.Path
		switch f.State {
		case StateDeleted:
			if f.Size != 0 || f.SHA256 != "" || f.Exec || f.Added {
				return bad("a deleted file with content")
			}
			continue
		case StateChanged, StateNew:
			if !isHex(f.SHA256, 64) || (f.Added && f.State != StateNew) {
				return bad("a file")
			}
		default:
			return bad("the state of a file")
		}
		if f.Size < 0 || f.Size > maxFileBytes {
			return refuse(RefusedTooLarge, "a file is larger than %d MiB", maxFileBytes>>20)
		}
		if sum += f.Size; sum > maxPack {
			return refuse(RefusedTooLarge, "the pack is larger than this machine accepts (%d MiB)", maxPack>>20)
		}
	}
	for i, p := range m.LeftOut {
		if p == "" || len(p) > maxPath || strings.ContainsFunc(p, hiddenRune) || (i > 0 && p <= m.LeftOut[i-1]) {
			return bad("the list of files left out")
		}
	}
	return nil
}

// Head is the verified beginning of a pack.
type Head struct {
	Manifest Manifest
	Digest   string // SHA-256 of the manifest bytes: what a receipt names
}

// sealHead returns the first part of a pack: everything up to and including the manifest.
func sealHead(key ed25519.PrivateKey, m *Manifest) (head []byte, digest string, err error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, "", err
	}
	size := len(raw)
	if size < 1 || size > maxManifest { // also the reason why the length below fits into 32 bits (CWE-190)
		return nil, "", refuse(RefusedTooLarge, "the list of files is too long for one pack")
	}
	sum := sha256.Sum256(raw)
	b := bytes.NewBufferString(magic)
	b.Write(key.Public().(ed25519.PublicKey))
	b.Write(ed25519.Sign(key, append([]byte(packDomain), raw...)))
	b.Write(binary.BigEndian.AppendUint32(nil, uint32(size)))
	b.Write(raw)
	return b.Bytes(), hex.EncodeToString(sum[:]), nil
}

// readFull is io.ReadFull with a refusal for a stream that ends early.
func readFull(r io.Reader, b []byte) error {
	if _, err := io.ReadFull(r, b); err != nil {
		return refuse(RefusedCut, "the pack ends before its end")
	}
	return nil
}

// ReadHead reads the beginning of a pack from r and checks it: the frame, the signature, then every field. It does not
// decide whether the device that signed may send anything here.
//
// Security: the signature is checked over the raw bytes before they are parsed (CWE-347), the length before anything is
// allocated (CWE-789). The JSON must be byte for byte what this program would write for the same manifest, so a doubled
// or unknown field, or a name in another case, is refused (CWE-20).
func ReadHead(r io.Reader, now time.Time, maxPack int64) (*Head, error) {
	fixed := make([]byte, len(magic)+ed25519.PublicKeySize+ed25519.SignatureSize+4)
	if err := readFull(r, fixed[:len(magic)]); err != nil {
		return nil, err
	}
	if string(fixed[:len(magic)]) != magic {
		return nil, refuse(RefusedMalformed, "this is not a workspace pack")
	}
	if err := readFull(r, fixed[len(magic):]); err != nil {
		return nil, err
	}
	rest := fixed[len(magic):]
	pub, sig := ed25519.PublicKey(rest[:ed25519.PublicKeySize]), rest[ed25519.PublicKeySize:len(rest)-4]
	n := binary.BigEndian.Uint32(rest[len(rest)-4:])
	if n == 0 || n > maxManifest {
		return nil, refuse(RefusedTooLarge, "the pack's description is larger than allowed")
	}
	raw := make([]byte, n)
	if err := readFull(r, raw); err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, append([]byte(packDomain), raw...), sig) {
		return nil, refuse(RefusedForged, "the signature of the pack is wrong: it was changed or forged")
	}
	h := &Head{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h.Manifest); err != nil {
		return nil, refuse(RefusedMalformed, "the pack's description cannot be read")
	}
	if again, err := json.Marshal(&h.Manifest); err != nil || !bytes.Equal(again, raw) {
		return nil, refuse(RefusedMalformed, "the pack's description is not in the expected form")
	}
	if h.Manifest.From != hex.EncodeToString(pub) {
		return nil, refuse(RefusedForged, "the pack names another device than the one that signed it")
	}
	if err := h.Manifest.check(now, maxPack); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	h.Digest = hex.EncodeToString(sum[:])
	return h, nil
}
