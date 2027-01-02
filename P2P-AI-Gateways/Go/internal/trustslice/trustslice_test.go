package trustslice

import (
	"errors"
	"testing"
)

func makeSnap(t *testing.T, owner Domain, id string) *Snapshot {
	t.Helper()
	labels := map[string]string{"tier": "prod"}
	tags := []string{"v1", "pinned"}
	snap, err := NewSnapshot(SnapshotInput{
		Owner:    owner,
		Revision: 7,
		Entries: []Entry{
			{
				ID:       id,
				Labels:   labels,
				Tags:     tags,
				Version:  3,
				ReadOnly: false, // constructor must force true
			},
		},
		Metadata: map[string]string{"source": "slice"},
	})
	if err != nil {
		t.Fatalf("NewSnapshot(%s): %v", owner, err)
	}
	// Mutating caller inputs must not affect the stored snapshot.
	labels["tier"] = "mutated"
	tags[0] = "tampered"
	return snap
}

func TestCrossDomainMatrixDenyByDefault(t *testing.T) {
	allowed := map[Domain][]Domain{
		DomainRegistry:   {DomainRegistry},
		DomainAgent:      {DomainAgent},
		DomainAttach:     {DomainAttach, DomainRegistry},
		DomainAPI:        {DomainAPI, DomainRegistry, DomainAttach},
		DomainFederation: {DomainFederation, DomainRegistry},
		DomainMaster:     {DomainMaster, DomainRegistry, DomainFederation},
	}

	domains := AllDomains()
	if len(domains) != 6 {
		t.Fatalf("expected 6 domains, got %d", len(domains))
	}
	for _, caller := range domains {
		allowSet := make(map[Domain]bool)
		for _, target := range allowed[caller] {
			allowSet[target] = true
		}
		for _, target := range domains {
			dec := CheckCall(caller, target)
			if dec.Allowed != allowSet[target] {
				t.Fatalf("CheckCall(%s -> %s): got %v (code=%s), want %v", caller, target, dec.Allowed, dec.Code, allowSet[target])
			}
			// Non-read actions must always be refused even for same-domain calls.
			w := Authorize(caller, target, "write")
			if w.Allowed {
				t.Fatalf("Authorize(%s -> %s, write) unexpectedly allowed", caller, target)
			}
			if dec.Allowed && w.Code != CodeActionDenied {
				t.Fatalf("expected action_denied, got %s", w.Code)
			}
		}
	}

	if d := CheckCall(Domain("unknown"), DomainRegistry); d.Allowed || d.Code != CodeInvalidDomain {
		t.Fatalf("expected invalid_domain, got %+v", d)
	}
}

func TestImmutableDefensiveCopiesAndTypedBundleAccessors(t *testing.T) {
	snaps := []*Snapshot{
		makeSnap(t, DomainRegistry, "model/qwen"),
		makeSnap(t, DomainAttach, "node/a1"),
		makeSnap(t, DomainAPI, "key/k1"),
		makeSnap(t, DomainAgent, "tool/read_file"),
		makeSnap(t, DomainFederation, "hub/h1"),
		makeSnap(t, DomainMaster, "grant/g1"),
	}
	bundle, err := NewBundle(snaps...)
	if err != nil {
		t.Fatalf("NewBundle: %v", err)
	}

	// Permitted read returns forced ReadOnly=true deep copy.
	entries, err := bundle.ReadRegistry(DomainAPI)
	if err != nil {
		t.Fatalf("api -> registry: %v", err)
	}
	if len(entries) != 1 || !entries[0].ReadOnly || entries[0].Labels["tier"] != "prod" || entries[0].Tags[0] != "v1" {
		t.Fatalf("unexpected entry: %+v", entries)
	}

	// Mutating returned slice/map/tags must not affect subsequent reads.
	entries[0].Labels["tier"] = "corrupted"
	entries[0].Tags[0] = "corrupted"
	entries[0].ReadOnly = false

	again, ok, err := bundle.GetEntry(DomainMaster, DomainRegistry, "model/qwen")
	if err != nil || !ok {
		t.Fatalf("master -> registry GetEntry: ok=%v err=%v", ok, err)
	}
	if !again.ReadOnly || again.Labels["tier"] != "prod" || again.Tags[0] != "v1" {
		t.Fatalf("snapshot state was mutated: %+v", again)
	}

	// Cross-domain denials through all typed accessors.
	if _, err := bundle.ReadMaster(DomainAPI); !errors.Is(err, ErrCrossDomainDenied) {
		t.Fatalf("expected api -> master denied, got %v", err)
	}
	if _, err := bundle.ReadFederation(DomainAttach); !errors.Is(err, ErrCrossDomainDenied) {
		t.Fatalf("expected attach -> federation denied, got %v", err)
	}
	if _, err := bundle.ReadRegistry(DomainAgent); !errors.Is(err, ErrCrossDomainDenied) {
		t.Fatalf("expected agent -> registry denied, got %v", err)
	}
	if _, err := bundle.ReadAPI(DomainMaster); !errors.Is(err, ErrCrossDomainDenied) {
		t.Fatalf("expected master -> api denied, got %v", err)
	}
	if _, err := bundle.ReadAgent(DomainFederation); !errors.Is(err, ErrCrossDomainDenied) {
		t.Fatalf("expected federation -> agent denied, got %v", err)
	}
	if _, err := bundle.ReadAttach(DomainAPI); err != nil {
		t.Fatalf("expected api -> attach allowed, got %v", err)
	}

	// Duplicate domain rejected by NewBundle.
	if _, err := NewBundle(snaps[0], makeSnap(t, DomainRegistry, "model/dup")); !errors.Is(err, ErrDuplicateDomain) {
		t.Fatalf("expected ErrDuplicateDomain, got %v", err)
	}
}

func TestSnapshotValidationAndBounds(t *testing.T) {
	if _, err := NewSnapshot(SnapshotInput{Owner: Domain("bogus")}); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("expected ErrInvalidDomain, got %v", err)
	}
	if _, err := NewSnapshot(SnapshotInput{
		Owner:   DomainRegistry,
		Entries: []Entry{{ID: "dup"}, {ID: "dup"}},
	}); !errors.Is(err, ErrDuplicateEntry) {
		t.Fatalf("expected ErrDuplicateEntry, got %v", err)
	}
	if _, err := NewSnapshot(SnapshotInput{
		Owner:   DomainRegistry,
		Entries: []Entry{{ID: "bad\nid"}},
	}); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("expected ErrInvalidSnapshot for control char, got %v", err)
	}
}
