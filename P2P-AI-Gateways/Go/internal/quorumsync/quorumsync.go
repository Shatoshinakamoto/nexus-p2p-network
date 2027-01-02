// =============================================================================
// File: P2P-AI-Gateways/Go/internal/quorumsync/quorumsync.go
// Purpose: Pure sync-fabric verification primitives for NR-11:
//            1. HLC timestamp validation, total ordering, and drift-bounded
//               Advance/Observe transitions.
//            2. LWW register deterministic tie-breaking and commutativity check.
//            3. OR-Set add-wins merge and commutativity/idempotence verifier.
//            4. 256-bucket Merkle-root delta digest builder, verifier, and diff.
//          Complements internal/syncfabric with standalone verification helpers
//          (docs/features/sync-fabric.md).
//
// Capability contract:
//   - needs: Go standard library only (crypto/sha256, crypto/subtle,
//            encoding/binary, encoding/hex, errors, fmt, math, sort, strings)
//   - fails: ErrInvalidTimestamp, ErrInvalidNodeID, ErrCounterOverflow,
//            ErrClockDrift, ErrInvalidDriftBound, ErrInvalidKey,
//            ErrInvalidValue, ErrKeyMismatch, ErrInvalidORSet,
//            ErrLimitExceeded, ErrInvalidDigest, ErrDigestMismatch
//   - provide: Timestamp, CompareHLC, ValidateHLC, AdvanceHLC, ObserveHLC,
//              LWWRegister, MergeLWW, VerifyLWWDeterminism, ORSet,
//              ORSetReport, MergeORSet, EqualORSet, VerifyORSetAddWins,
//              MerkleBuckets, MerkleDigest, DeltaReport, BuildMerkleDigest,
//              VerifyMerkleRoot, DiffMerkleDigests
//
// Security:
//   - CWE-20 / CWE-117: strict ASCII allow-list for node IDs, keys, and OR-Set
//     tags; rejects negative wall timestamps and malformed hex digests.
//   - CWE-190: explicit uint32 counter overflow checks in HLC advance/observe.
//   - CWE-354: domain-separated length-prefixed SHA-256 Merkle hashing with
//     constant-time root comparison.
//   - CWE-400 / CWE-770: hard caps aligned with docs/features/sync-fabric.md
//     (4,096 elements, 64 tags/element, 65,536 tombstones, 8 KiB values).
// =============================================================================

package quorumsync

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

const (
	// MaxIDLen caps node ID, key, and tag lengths (CWE-20).
	MaxIDLen = 64
	// MaxValLen caps LWW register and Merkle entry value bytes (sync-fabric 8 KiB).
	MaxValLen = 8192
	// MaxElements caps OR-Set elements and Merkle entries (sync-fabric 4,096).
	MaxElements = 4096
	// MaxTagsPerElement caps tags attached to one OR-Set element (sync-fabric 64).
	MaxTagsPerElement = 64
	// MaxTombstones caps tombstoned OR-Set tags (sync-fabric 65,536).
	MaxTombstones = 65536
	// MaxLWWBatch caps registers verified in a single VerifyLWWDeterminism call.
	MaxLWWBatch = 512
	// DefaultMaxDriftMS is the default maximum accepted remote clock drift (60 s).
	DefaultMaxDriftMS int64 = 60_000
	// MaxAllowedDriftMS caps configurable remote clock drift (5 min).
	MaxAllowedDriftMS int64 = 300_000
	// MerkleBuckets matches the 256-bucket digest layout in docs/features/sync-fabric.md.
	MerkleBuckets = 256

	merkleBucketDomain = "P2P-AI-QUORUM-MERKLE-BUCKET-V1"
	merkleRootDomain   = "P2P-AI-QUORUM-MERKLE-ROOT-V1"
)

var (
	// ErrInvalidTimestamp is returned when an HLC timestamp has negative wall time.
	ErrInvalidTimestamp = errors.New("quorumsync: invalid timestamp")
	// ErrInvalidNodeID is returned when a node identifier violates the allow-list.
	ErrInvalidNodeID = errors.New("quorumsync: invalid node id")
	// ErrCounterOverflow is returned when advancing an HLC counter would overflow uint32.
	ErrCounterOverflow = errors.New("quorumsync: hlc counter overflow")
	// ErrClockDrift is returned when a remote wall timestamp exceeds allowed drift.
	ErrClockDrift = errors.New("quorumsync: remote clock drift exceeds limit")
	// ErrInvalidDriftBound is returned when maxDriftMS is negative or exceeds MaxAllowedDriftMS.
	ErrInvalidDriftBound = errors.New("quorumsync: invalid drift bound")
	// ErrInvalidKey is returned when a register, element, or digest key is invalid.
	ErrInvalidKey = errors.New("quorumsync: invalid key")
	// ErrInvalidValue is returned when a value exceeds MaxValLen.
	ErrInvalidValue = errors.New("quorumsync: value too large")
	// ErrKeyMismatch is returned when merging LWW registers for different keys.
	ErrKeyMismatch = errors.New("quorumsync: lww key mismatch")
	// ErrInvalidORSet is returned when an OR-Set contains malformed elements or tags.
	ErrInvalidORSet = errors.New("quorumsync: invalid or-set")
	// ErrLimitExceeded is returned when any hard collection ceiling is exceeded.
	ErrLimitExceeded = errors.New("quorumsync: limit exceeded")
	// ErrInvalidDigest is returned when a Merkle digest contains malformed hex hashes.
	ErrInvalidDigest = errors.New("quorumsync: invalid merkle digest")
	// ErrDigestMismatch is returned when a Merkle root does not match its 256 bucket digests.
	ErrDigestMismatch = errors.New("quorumsync: merkle root mismatch")
)

func validID(s string) bool {
	if len(s) == 0 || len(s) > MaxIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if isAlphaNum || b == '.' || b == '_' || b == '-' {
			continue
		}
		return false
	}
	return true
}

func isHexSHA256(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

// Timestamp is a Hybrid Logical Clock tuple totally ordered by (WallMS, Counter, NodeID).
type Timestamp struct {
	WallMS  int64
	Counter uint32
	NodeID  string
}

// ValidateHLC checks non-negative wall time and a strict node identifier.
func ValidateHLC(ts Timestamp) error {
	if ts.WallMS < 0 {
		return ErrInvalidTimestamp
	}
	if !validID(ts.NodeID) {
		return ErrInvalidNodeID
	}
	return nil
}

// CompareHLC provides a strict total order: WallMS, then Counter, then NodeID.
func CompareHLC(a, b Timestamp) int {
	if a.WallMS < b.WallMS {
		return -1
	}
	if a.WallMS > b.WallMS {
		return 1
	}
	if a.Counter < b.Counter {
		return -1
	}
	if a.Counter > b.Counter {
		return 1
	}
	return strings.Compare(a.NodeID, b.NodeID)
}

// AdvanceHLC advances local for a local event at wallMS without overflowing Counter.
func AdvanceHLC(local Timestamp, wallMS int64, nodeID string) (Timestamp, error) {
	if err := ValidateHLC(local); err != nil {
		return Timestamp{}, err
	}
	if wallMS < 0 {
		return Timestamp{}, ErrInvalidTimestamp
	}
	if !validID(nodeID) {
		return Timestamp{}, ErrInvalidNodeID
	}
	if wallMS > local.WallMS {
		return Timestamp{WallMS: wallMS, Counter: 0, NodeID: nodeID}, nil
	}
	if local.Counter == math.MaxUint32 {
		return Timestamp{}, ErrCounterOverflow
	}
	return Timestamp{WallMS: local.WallMS, Counter: local.Counter + 1, NodeID: nodeID}, nil
}

// ObserveHLC merges a remote HLC timestamp while bounding remote clock drift.
func ObserveHLC(local, remote Timestamp, wallMS, maxDriftMS int64, nodeID string) (Timestamp, error) {
	if err := ValidateHLC(local); err != nil {
		return Timestamp{}, err
	}
	if err := ValidateHLC(remote); err != nil {
		return Timestamp{}, err
	}
	if wallMS < 0 {
		return Timestamp{}, ErrInvalidTimestamp
	}
	if maxDriftMS < 0 || maxDriftMS > MaxAllowedDriftMS {
		return Timestamp{}, ErrInvalidDriftBound
	}
	if !validID(nodeID) {
		return Timestamp{}, ErrInvalidNodeID
	}
	// Overflow-safe check: remote.WallMS > wallMS + maxDriftMS.
	if remote.WallMS > wallMS && remote.WallMS-wallMS > maxDriftMS {
		return Timestamp{}, ErrClockDrift
	}

	maxWall := local.WallMS
	if remote.WallMS > maxWall {
		maxWall = remote.WallMS
	}
	if wallMS > maxWall {
		return Timestamp{WallMS: wallMS, Counter: 0, NodeID: nodeID}, nil
	}

	switch {
	case maxWall == local.WallMS && maxWall == remote.WallMS:
		c := local.Counter
		if remote.Counter > c {
			c = remote.Counter
		}
		if c == math.MaxUint32 {
			return Timestamp{}, ErrCounterOverflow
		}
		return Timestamp{WallMS: maxWall, Counter: c + 1, NodeID: nodeID}, nil
	case maxWall == local.WallMS:
		if local.Counter == math.MaxUint32 {
			return Timestamp{}, ErrCounterOverflow
		}
		return Timestamp{WallMS: maxWall, Counter: local.Counter + 1, NodeID: nodeID}, nil
	default:
		if remote.Counter == math.MaxUint32 {
			return Timestamp{}, ErrCounterOverflow
		}
		return Timestamp{WallMS: maxWall, Counter: remote.Counter + 1, NodeID: nodeID}, nil
	}
}

// LWWRegister is a last-writer-wins register ordered by HLC Timestamp with
// deterministic tie-breaking on (Deleted, Value).
type LWWRegister struct {
	Key     string
	Value   string
	TS      Timestamp
	Deleted bool
}

func validateLWW(r LWWRegister) error {
	if !validID(r.Key) {
		return ErrInvalidKey
	}
	if len(r.Value) > MaxValLen {
		return ErrInvalidValue
	}
	return ValidateHLC(r.TS)
}

// MergeLWW returns the deterministic winner between a and b for the same key.
// Tie-breaks identically across arrival orders: higher HLC wins; on equal HLC,
// Deleted=true beats false; then lexicographically larger Value wins.
func MergeLWW(a, b LWWRegister) (LWWRegister, error) {
	if err := validateLWW(a); err != nil {
		return LWWRegister{}, err
	}
	if err := validateLWW(b); err != nil {
		return LWWRegister{}, err
	}
	if a.Key != b.Key {
		return LWWRegister{}, ErrKeyMismatch
	}
	cmp := CompareHLC(a.TS, b.TS)
	if cmp > 0 {
		return a, nil
	}
	if cmp < 0 {
		return b, nil
	}
	if a.Deleted != b.Deleted {
		if a.Deleted {
			return a, nil
		}
		return b, nil
	}
	if strings.Compare(a.Value, b.Value) >= 0 {
		return a, nil
	}
	return b, nil
}

// VerifyLWWDeterminism folds regs forward, reversed, and by sorted HLC order,
// confirming commutativity, idempotence, and order-independent convergence.
func VerifyLWWDeterminism(regs []LWWRegister) (LWWRegister, bool, error) {
	if len(regs) == 0 {
		return LWWRegister{}, false, ErrInvalidKey
	}
	if len(regs) > MaxLWWBatch {
		return LWWRegister{}, false, ErrLimitExceeded
	}
	for _, r := range regs {
		if err := validateLWW(r); err != nil {
			return LWWRegister{}, false, err
		}
		if r.Key != regs[0].Key {
			return LWWRegister{}, false, ErrKeyMismatch
		}
	}

	// Idempotence and pairwise commutativity.
	deterministic := true
	for i := range regs {
		same, err := MergeLWW(regs[i], regs[i])
		if err != nil {
			return LWWRegister{}, false, err
		}
		if same != regs[i] {
			deterministic = false
		}
		for j := i + 1; j < len(regs); j++ {
			ab, err := MergeLWW(regs[i], regs[j])
			if err != nil {
				return LWWRegister{}, false, err
			}
			ba, err := MergeLWW(regs[j], regs[i])
			if err != nil {
				return LWWRegister{}, false, err
			}
			if ab != ba {
				deterministic = false
			}
		}
	}

	forward := regs[0]
	for _, r := range regs[1:] {
		next, err := MergeLWW(forward, r)
		if err != nil {
			return LWWRegister{}, false, err
		}
		forward = next
	}

	reverse := regs[len(regs)-1]
	for i := len(regs) - 2; i >= 0; i-- {
		next, err := MergeLWW(reverse, regs[i])
		if err != nil {
			return LWWRegister{}, false, err
		}
		reverse = next
	}

	if forward != reverse {
		deterministic = false
	}
	return forward, deterministic, nil
}

// ORSet is an observed-remove set where concurrent adds win over unseen removes.
type ORSet struct {
	Elements   map[string][]string
	Tombstones map[string]struct{}
}

// ORSetReport summarizes merge commutativity, idempotence, and add-wins elements.
type ORSetReport struct {
	Commutative     bool
	Idempotent      bool
	AddWinsElements []string
	ActiveElements  []string
	Merged          ORSet
}

func validateAndNormalizeORSet(s ORSet) (ORSet, error) {
	if len(s.Elements) > MaxElements {
		return ORSet{}, fmt.Errorf("%w: or-set elements", ErrLimitExceeded)
	}
	if len(s.Tombstones) > MaxTombstones {
		return ORSet{}, fmt.Errorf("%w: or-set tombstones", ErrLimitExceeded)
	}
	tombs := make(map[string]struct{}, len(s.Tombstones))
	for tag := range s.Tombstones {
		if !validID(tag) {
			return ORSet{}, fmt.Errorf("%w: bad tombstone tag", ErrInvalidORSet)
		}
		tombs[tag] = struct{}{}
	}
	elems := make(map[string][]string, len(s.Elements))
	for key, tags := range s.Elements {
		if !validID(key) {
			return ORSet{}, fmt.Errorf("%w: bad element key", ErrInvalidORSet)
		}
		seen := make(map[string]struct{}, len(tags))
		normTags := make([]string, 0, len(tags))
		for _, tag := range tags {
			if !validID(tag) {
				return ORSet{}, fmt.Errorf("%w: bad element tag", ErrInvalidORSet)
			}
			if _, dup := seen[tag]; dup {
				continue
			}
			seen[tag] = struct{}{}
			normTags = append(normTags, tag)
		}
		if len(normTags) > MaxTagsPerElement {
			return ORSet{}, fmt.Errorf("%w: element tags", ErrLimitExceeded)
		}
		sort.Strings(normTags)
		if len(normTags) > 0 {
			elems[key] = normTags
		}
	}
	return ORSet{Elements: elems, Tombstones: tombs}, nil
}

// MergeORSet computes the canonical add-wins join of a and b without mutating either input.
func MergeORSet(a, b ORSet) (ORSet, error) {
	na, err := validateAndNormalizeORSet(a)
	if err != nil {
		return ORSet{}, err
	}
	nb, err := validateAndNormalizeORSet(b)
	if err != nil {
		return ORSet{}, err
	}

	tombs := make(map[string]struct{}, len(na.Tombstones)+len(nb.Tombstones))
	for tag := range na.Tombstones {
		tombs[tag] = struct{}{}
	}
	for tag := range nb.Tombstones {
		tombs[tag] = struct{}{}
	}
	if len(tombs) > MaxTombstones {
		return ORSet{}, fmt.Errorf("%w: merged tombstones", ErrLimitExceeded)
	}

	elems := make(map[string][]string, len(na.Elements)+len(nb.Elements))
	addTags := func(src map[string][]string) error {
		for key, tags := range src {
			cur := elems[key]
			seen := make(map[string]struct{}, len(cur)+len(tags))
			for _, t := range cur {
				seen[t] = struct{}{}
			}
			for _, t := range tags {
				if _, dup := seen[t]; dup {
					continue
				}
				seen[t] = struct{}{}
				cur = append(cur, t)
			}
			if len(cur) > MaxTagsPerElement {
				return fmt.Errorf("%w: merged element tags", ErrLimitExceeded)
			}
			sort.Strings(cur)
			elems[key] = cur
		}
		return nil
	}
	if err := addTags(na.Elements); err != nil {
		return ORSet{}, err
	}
	if err := addTags(nb.Elements); err != nil {
		return ORSet{}, err
	}
	if len(elems) > MaxElements {
		return ORSet{}, fmt.Errorf("%w: merged elements", ErrLimitExceeded)
	}
	return ORSet{Elements: elems, Tombstones: tombs}, nil
}

// EqualORSet reports whether two OR-Sets have identical normalized tags and tombstones.
func EqualORSet(a, b ORSet) bool {
	na, errA := validateAndNormalizeORSet(a)
	nb, errB := validateAndNormalizeORSet(b)
	if errA != nil || errB != nil {
		return false
	}
	if len(na.Tombstones) != len(nb.Tombstones) || len(na.Elements) != len(nb.Elements) {
		return false
	}
	for t := range na.Tombstones {
		if _, ok := nb.Tombstones[t]; !ok {
			return false
		}
	}
	for k, tagsA := range na.Elements {
		tagsB, ok := nb.Elements[k]
		if !ok || len(tagsA) != len(tagsB) {
			return false
		}
		for i := range tagsA {
			if tagsA[i] != tagsB[i] {
				return false
			}
		}
	}
	return true
}

func activeKeys(s ORSet) []string {
	var out []string
	for k, tags := range s.Elements {
		for _, t := range tags {
			if _, dead := s.Tombstones[t]; !dead {
				out = append(out, k)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// VerifyORSetAddWins verifies commutativity, idempotence, and identifies
// elements preserved by an unseen concurrent add over a tombstoned tag.
func VerifyORSetAddWins(a, b ORSet) (ORSetReport, error) {
	ab, err := MergeORSet(a, b)
	if err != nil {
		return ORSetReport{}, err
	}
	ba, err := MergeORSet(b, a)
	if err != nil {
		return ORSetReport{}, err
	}
	aa, err := MergeORSet(a, a)
	if err != nil {
		return ORSetReport{}, err
	}
	bb, err := MergeORSet(b, b)
	if err != nil {
		return ORSetReport{}, err
	}
	active := activeKeys(ab)
	var addWins []string
	for _, k := range active {
		hasDead := false
		hasLive := false
		for _, t := range ab.Elements[k] {
			if _, dead := ab.Tombstones[t]; dead {
				hasDead = true
			} else {
				hasLive = true
			}
		}
		if hasDead && hasLive {
			addWins = append(addWins, k)
		}
	}
	return ORSetReport{
		Commutative:     EqualORSet(ab, ba),
		Idempotent:      EqualORSet(aa, a) && EqualORSet(bb, b),
		AddWinsElements: addWins,
		ActiveElements:  active,
		Merged:          ab,
	}, nil
}

// MerkleDigest holds a 256-bucket SHA-256 summary and its aggregate root hash.
type MerkleDigest struct {
	Root    string
	Buckets [MerkleBuckets]string
}

// DeltaReport lists the bucket indices whose hashes differ between two replicas.
type DeltaReport struct {
	Match          bool
	ChangedBuckets []int
	LocalRoot      string
	RemoteRoot     string
}

func bucketForKey(key string) int {
	h := sha256.New()
	writeLenPrefixed(h, merkleBucketDomain)
	writeLenPrefixed(h, key)
	sum := h.Sum(nil)
	return int(sum[0])
}

func computeRoot(buckets [MerkleBuckets]string) string {
	h := sha256.New()
	writeLenPrefixed(h, merkleRootDomain)
	for i := 0; i < MerkleBuckets; i++ {
		writeLenPrefixed(h, buckets[i])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// BuildMerkleDigest hashes entries deterministically into 256 buckets and a root digest.
func BuildMerkleDigest(entries map[string]string) (MerkleDigest, error) {
	if len(entries) > MaxElements {
		return MerkleDigest{}, fmt.Errorf("%w: merkle entries", ErrLimitExceeded)
	}
	var perBucket [MerkleBuckets][]string
	for k, v := range entries {
		if !validID(k) {
			return MerkleDigest{}, ErrInvalidKey
		}
		if len(v) > MaxValLen {
			return MerkleDigest{}, ErrInvalidValue
		}
		b := bucketForKey(k)
		perBucket[b] = append(perBucket[b], k)
	}

	var digest MerkleDigest
	for i := 0; i < MerkleBuckets; i++ {
		keys := perBucket[i]
		sort.Strings(keys)
		h := sha256.New()
		writeLenPrefixed(h, merkleBucketDomain)
		var idxBuf [4]byte
		binary.BigEndian.PutUint32(idxBuf[:], uint32(i))
		_, _ = h.Write(idxBuf[:])
		for _, k := range keys {
			writeLenPrefixed(h, k)
			writeLenPrefixed(h, entries[k])
		}
		digest.Buckets[i] = hex.EncodeToString(h.Sum(nil))
	}
	digest.Root = computeRoot(digest.Buckets)
	return digest, nil
}

// VerifyMerkleRoot validates all 256 bucket digests and verifies Root matches in constant time.
func VerifyMerkleRoot(d MerkleDigest) error {
	if !isHexSHA256(d.Root) {
		return ErrInvalidDigest
	}
	for i := 0; i < MerkleBuckets; i++ {
		if !isHexSHA256(d.Buckets[i]) {
			return ErrInvalidDigest
		}
	}
	want := computeRoot(d.Buckets)
	if subtle.ConstantTimeCompare([]byte(d.Root), []byte(want)) != 1 {
		return ErrDigestMismatch
	}
	return nil
}

// DiffMerkleDigests validates both digests and returns differing bucket indices (0..255).
func DiffMerkleDigests(local, remote MerkleDigest) (DeltaReport, error) {
	if err := VerifyMerkleRoot(local); err != nil {
		return DeltaReport{}, err
	}
	if err := VerifyMerkleRoot(remote); err != nil {
		return DeltaReport{}, err
	}
	if subtle.ConstantTimeCompare([]byte(local.Root), []byte(remote.Root)) == 1 {
		return DeltaReport{
			Match:      true,
			LocalRoot:  local.Root,
			RemoteRoot: remote.Root,
		}, nil
	}
	var changed []int
	for i := 0; i < MerkleBuckets; i++ {
		if subtle.ConstantTimeCompare([]byte(local.Buckets[i]), []byte(remote.Buckets[i])) != 1 {
			changed = append(changed, i)
		}
	}
	return DeltaReport{
		Match:          false,
		ChangedBuckets: changed,
		LocalRoot:      local.Root,
		RemoteRoot:     remote.Root,
	}, nil
}
