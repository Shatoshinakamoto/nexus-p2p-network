// =============================================================================
// File: P2P-AI-Gateways/Go/internal/trustslice/trustslice.go
// Purpose: Read-only trust-boundary snapshot accessors for the six ADR-051
//          gateway domains (registry, attach, api, agent, federation, master),
//          enforcing immutable defensive copies and deny-by-default cross-domain
//          calls (PRC-F-28a..d, ADR-051; matches import_boundary_test.go).
//
// Capability contract:
//   - needs: Go standard library only (errors, fmt, sort, strings)
//   - fails: ErrInvalidDomain, ErrInvalidSnapshot, ErrDuplicateEntry,
//            ErrDuplicateDomain, ErrCrossDomainDenied, ErrActionDenied
//   - provide: Domain, DomainRegistry, DomainAttach, DomainAPI, DomainAgent,
//              DomainFederation, DomainMaster, ValidDomain, AllDomains,
//              ActionRead, Decision, CheckCall, Authorize, Entry,
//              SnapshotInput, Snapshot, NewSnapshot, Bundle, NewBundle
//
// Security:
//   - CWE-1057 / NIST AC-6 / SC-3: mirrors ADR-051 one-way trust boundaries in
//     runtime policy (registry and agent are isolated leaves; api and attach
//     cannot read federation or master; federation cannot read master, api,
//     attach, or agent; master cannot read api, attach, or agent).
//   - Deny-by-default: unknown domains, missing allow-list edges, and any
//     non-read action on read-only snapshots are rejected.
//   - Immutability: unexported snapshot state with deep-copied maps and slices
//     on both construction and every accessor read.
//   - CWE-20 / CWE-400: bounds entry counts, tags, metadata pairs, and string
//     lengths; rejects control characters.
// =============================================================================

package trustslice

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Domain identifies one of the six ADR-051 gateway trust boundaries.
type Domain string

const (
	// DomainRegistry holds catalog, fit, and lane registry read snapshots.
	DomainRegistry Domain = "registry"
	// DomainAttach holds attached-node wire and session read snapshots.
	DomainAttach Domain = "attach"
	// DomainAPI holds API key scope and rate-limit read snapshots.
	DomainAPI Domain = "api"
	// DomainAgent holds agent tool-contract read snapshots (isolated leaf).
	DomainAgent Domain = "agent"
	// DomainFederation holds federation hub/member read snapshots.
	DomainFederation Domain = "federation"
	// DomainMaster holds master-gateway grant/origin read snapshots.
	DomainMaster Domain = "master"

	// ActionRead is the sole action permitted on read-only trust slices.
	ActionRead = "read"

	// Audit decision codes.
	CodeOK                = "ok"
	CodeInvalidDomain     = "invalid_domain"
	CodeCrossDomainDenied = "cross_domain_denied"
	CodeActionDenied      = "action_denied"

	// Hard snapshot bounds (CWE-400).
	MaxEntries  = 512
	MaxTags     = 16
	MaxMetadata = 32
	MaxIDLen    = 128
	MaxKeyLen   = 64
	MaxValLen   = 512
)

var (
	// ErrInvalidDomain is returned when a domain is outside the six ADR-051 domains.
	ErrInvalidDomain = errors.New("trustslice: invalid domain")
	// ErrInvalidSnapshot is returned when snapshot inputs violate bounds or character rules.
	ErrInvalidSnapshot = errors.New("trustslice: invalid snapshot")
	// ErrDuplicateEntry is returned when two snapshot entries share an ID.
	ErrDuplicateEntry = errors.New("trustslice: duplicate entry id")
	// ErrDuplicateDomain is returned when a Bundle receives two snapshots for one domain.
	ErrDuplicateDomain = errors.New("trustslice: duplicate domain snapshot")
	// ErrCrossDomainDenied is returned when caller is not permitted to read target.
	ErrCrossDomainDenied = errors.New("trustslice: cross-domain call denied")
	// ErrActionDenied is returned when a non-read action is requested on a read-only slice.
	ErrActionDenied = errors.New("trustslice: action denied on read-only slice")
)

// allowedCrossDomain mirrors P2P-AI-Gateways/Go/internal/gateway/import_boundary_test.go
// as a closed allow-list (deny by default).
var allowedCrossDomain = map[Domain]map[Domain]struct{}{
	DomainRegistry:   {},
	DomainAgent:      {},
	DomainAttach:     {DomainRegistry: {}},
	DomainAPI:        {DomainRegistry: {}, DomainAttach: {}},
	DomainFederation: {DomainRegistry: {}},
	DomainMaster:     {DomainRegistry: {}, DomainFederation: {}},
}

// AllDomains returns a fresh slice containing all six ADR-051 domains.
func AllDomains() []Domain {
	return []Domain{
		DomainRegistry,
		DomainAttach,
		DomainAPI,
		DomainAgent,
		DomainFederation,
		DomainMaster,
	}
}

// ValidDomain reports whether d is one of the six closed ADR-051 domains.
func ValidDomain(d Domain) bool {
	_, ok := allowedCrossDomain[d]
	return ok
}

// Decision records the deny-by-default cross-domain authorization result.
type Decision struct {
	Allowed bool
	Code    string
	Caller  Domain
	Target  Domain
}

// CheckCall enforces ADR-051 one-way trust boundaries (same-domain allowed,
// cross-domain allowed only along explicit edges, unknown domains denied).
func CheckCall(caller, target Domain) Decision {
	if !ValidDomain(caller) || !ValidDomain(target) {
		return Decision{Allowed: false, Code: CodeInvalidDomain, Caller: caller, Target: target}
	}
	if caller == target {
		return Decision{Allowed: true, Code: CodeOK, Caller: caller, Target: target}
	}
	if _, ok := allowedCrossDomain[caller][target]; ok {
		return Decision{Allowed: true, Code: CodeOK, Caller: caller, Target: target}
	}
	return Decision{Allowed: false, Code: CodeCrossDomainDenied, Caller: caller, Target: target}
}

// Authorize checks both the cross-domain trust edge and that action is read-only.
func Authorize(caller, target Domain, action string) Decision {
	dec := CheckCall(caller, target)
	if !dec.Allowed {
		return dec
	}
	if action != ActionRead {
		return Decision{Allowed: false, Code: CodeActionDenied, Caller: caller, Target: target}
	}
	return dec
}

// Entry represents one immutable record stored inside a domain snapshot.
type Entry struct {
	ID       string
	Labels   map[string]string
	Tags     []string
	Version  uint64
	ReadOnly bool
}

// SnapshotInput supplies data used to construct an immutable Snapshot.
type SnapshotInput struct {
	Owner    Domain
	Revision uint64
	Entries  []Entry
	Metadata map[string]string
}

// Snapshot holds unexported, defensively copied read-only state for one domain.
type Snapshot struct {
	owner    Domain
	revision uint64
	entries  []Entry
	byID     map[string]int
	metadata map[string]string
}

func validID(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if i == 0 && !isAlphaNum {
			return false
		}
		if isAlphaNum || b == '.' || b == '_' || b == '-' || b == ':' || b == '/' {
			continue
		}
		return false
	}
	return true
}

func validText(s string, maxLen int) bool {
	if len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func cloneMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneSlice(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	dst := make([]string, len(src))
	copy(dst, src)
	return dst
}

func cloneEntry(e Entry) Entry {
	return Entry{
		ID:       e.ID,
		Labels:   cloneMap(e.Labels),
		Tags:     cloneSlice(e.Tags),
		Version:  e.Version,
		ReadOnly: true,
	}
}

func validateKVMap(m map[string]string, maxCount int) error {
	if len(m) > maxCount {
		return ErrInvalidSnapshot
	}
	for k, v := range m {
		if !validID(k, MaxKeyLen) || !validText(v, MaxValLen) {
			return ErrInvalidSnapshot
		}
	}
	return nil
}

// NewSnapshot validates and deep-copies input into an immutable read-only Snapshot.
func NewSnapshot(in SnapshotInput) (*Snapshot, error) {
	if !ValidDomain(in.Owner) {
		return nil, ErrInvalidDomain
	}
	if len(in.Entries) > MaxEntries {
		return nil, fmt.Errorf("%w: too many entries", ErrInvalidSnapshot)
	}
	if err := validateKVMap(in.Metadata, MaxMetadata); err != nil {
		return nil, fmt.Errorf("%w: metadata", err)
	}

	seen := make(map[string]struct{}, len(in.Entries))
	entries := make([]Entry, 0, len(in.Entries))
	for _, e := range in.Entries {
		if !validID(e.ID, MaxIDLen) {
			return nil, fmt.Errorf("%w: entry id", ErrInvalidSnapshot)
		}
		if _, dup := seen[e.ID]; dup {
			return nil, ErrDuplicateEntry
		}
		seen[e.ID] = struct{}{}
		if len(e.Tags) > MaxTags {
			return nil, fmt.Errorf("%w: too many tags", ErrInvalidSnapshot)
		}
		for _, tag := range e.Tags {
			if !validID(tag, MaxKeyLen) {
				return nil, fmt.Errorf("%w: tag", ErrInvalidSnapshot)
			}
		}
		if err := validateKVMap(e.Labels, MaxMetadata); err != nil {
			return nil, fmt.Errorf("%w: entry labels", err)
		}
		entries = append(entries, cloneEntry(e))
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ID < entries[j].ID
	})
	byID := make(map[string]int, len(entries))
	for i, e := range entries {
		byID[e.ID] = i
	}
	return &Snapshot{
		owner:    in.Owner,
		revision: in.Revision,
		entries:  entries,
		byID:     byID,
		metadata: cloneMap(in.Metadata),
	}, nil
}

// Owner returns the trust domain that owns this snapshot.
func (s *Snapshot) Owner() Domain {
	if s == nil {
		return ""
	}
	return s.owner
}

// Revision returns the snapshot revision counter.
func (s *Snapshot) Revision() uint64 {
	if s == nil {
		return 0
	}
	return s.revision
}

func (s *Snapshot) checkRead(caller Domain) error {
	if s == nil {
		return ErrInvalidSnapshot
	}
	dec := Authorize(caller, s.owner, ActionRead)
	if !dec.Allowed {
		if dec.Code == CodeInvalidDomain {
			return ErrInvalidDomain
		}
		return fmt.Errorf("%w: %s -> %s", ErrCrossDomainDenied, caller, s.owner)
	}
	return nil
}

// EntryCount returns the number of entries if caller is permitted to read this snapshot.
func (s *Snapshot) EntryCount(caller Domain) (int, error) {
	if err := s.checkRead(caller); err != nil {
		return 0, err
	}
	return len(s.entries), nil
}

// ListIDs returns a fresh sorted slice of entry IDs if caller is permitted.
func (s *Snapshot) ListIDs(caller Domain) ([]string, error) {
	if err := s.checkRead(caller); err != nil {
		return nil, err
	}
	out := make([]string, len(s.entries))
	for i, e := range s.entries {
		out[i] = e.ID
	}
	return out, nil
}

// GetEntry returns a defensive deep copy of the named entry if caller is permitted.
func (s *Snapshot) GetEntry(caller Domain, id string) (Entry, bool, error) {
	if err := s.checkRead(caller); err != nil {
		return Entry{}, false, err
	}
	idx, ok := s.byID[id]
	if !ok {
		return Entry{}, false, nil
	}
	return cloneEntry(s.entries[idx]), true, nil
}

// ListEntries returns defensive deep copies of all entries if caller is permitted.
func (s *Snapshot) ListEntries(caller Domain) ([]Entry, error) {
	if err := s.checkRead(caller); err != nil {
		return nil, err
	}
	out := make([]Entry, len(s.entries))
	for i, e := range s.entries {
		out[i] = cloneEntry(e)
	}
	return out, nil
}

// Metadata returns a defensive copy of snapshot metadata if caller is permitted.
func (s *Snapshot) Metadata(caller Domain) (map[string]string, error) {
	if err := s.checkRead(caller); err != nil {
		return nil, err
	}
	return cloneMap(s.metadata), nil
}

// Bundle aggregates read-only snapshots across the six ADR-051 domains behind
// deny-by-default cross-domain accessors.
type Bundle struct {
	slices map[Domain]*Snapshot
}

// NewBundle builds a Bundle from unique, non-nil domain snapshots.
func NewBundle(snaps ...*Snapshot) (*Bundle, error) {
	m := make(map[Domain]*Snapshot, len(snaps))
	for _, s := range snaps {
		if s == nil || !ValidDomain(s.owner) {
			return nil, ErrInvalidSnapshot
		}
		if _, dup := m[s.owner]; dup {
			return nil, ErrDuplicateDomain
		}
		m[s.owner] = s
	}
	return &Bundle{slices: m}, nil
}

// Read returns defensive deep copies of target's entries if caller is authorized.
func (b *Bundle) Read(caller, target Domain) ([]Entry, error) {
	dec := Authorize(caller, target, ActionRead)
	if !dec.Allowed {
		if dec.Code == CodeInvalidDomain {
			return nil, ErrInvalidDomain
		}
		return nil, fmt.Errorf("%w: %s -> %s", ErrCrossDomainDenied, caller, target)
	}
	if b == nil {
		return nil, ErrInvalidSnapshot
	}
	s, ok := b.slices[target]
	if !ok {
		return nil, fmt.Errorf("%w: missing %s", ErrInvalidSnapshot, strings.TrimSpace(string(target)))
	}
	return s.ListEntries(caller)
}

// GetEntry reads one defensively copied entry from target on behalf of caller.
func (b *Bundle) GetEntry(caller, target Domain, id string) (Entry, bool, error) {
	dec := Authorize(caller, target, ActionRead)
	if !dec.Allowed {
		if dec.Code == CodeInvalidDomain {
			return Entry{}, false, ErrInvalidDomain
		}
		return Entry{}, false, fmt.Errorf("%w: %s -> %s", ErrCrossDomainDenied, caller, target)
	}
	if b == nil {
		return Entry{}, false, ErrInvalidSnapshot
	}
	s, ok := b.slices[target]
	if !ok {
		return Entry{}, false, fmt.Errorf("%w: missing %s", ErrInvalidSnapshot, string(target))
	}
	return s.GetEntry(caller, id)
}

// ReadRegistry returns a read-only copy of the registry slice if caller is authorized.
func (b *Bundle) ReadRegistry(caller Domain) ([]Entry, error) {
	return b.Read(caller, DomainRegistry)
}

// ReadAttach returns a read-only copy of the attach slice if caller is authorized.
func (b *Bundle) ReadAttach(caller Domain) ([]Entry, error) {
	return b.Read(caller, DomainAttach)
}

// ReadAPI returns a read-only copy of the api slice if caller is authorized.
func (b *Bundle) ReadAPI(caller Domain) ([]Entry, error) {
	return b.Read(caller, DomainAPI)
}

// ReadAgent returns a read-only copy of the agent slice if caller is authorized.
func (b *Bundle) ReadAgent(caller Domain) ([]Entry, error) {
	return b.Read(caller, DomainAgent)
}

// ReadFederation returns a read-only copy of the federation slice if caller is authorized.
func (b *Bundle) ReadFederation(caller Domain) ([]Entry, error) {
	return b.Read(caller, DomainFederation)
}

// ReadMaster returns a read-only copy of the master slice if caller is authorized.
func (b *Bundle) ReadMaster(caller Domain) ([]Entry, error) {
	return b.Read(caller, DomainMaster)
}
