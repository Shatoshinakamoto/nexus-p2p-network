package gateway

// route_snapshot_test.go -- ADR-051 R-2 acceptance: the snapshot ranks exactly like the live registry, concurrent
// rankers race-free (run with -race), capacity stays exact through AcquireKV's live re-check, a node that left is
// refused, every Node field is copied by decision, and the settings are validated.
// SECURITY focus: CWE-362 (no shared mutable state between copy and live), CWE-367/CWE-770 (stale plan, exact
// lease), CWE-200 (credential fields stay out of the copy), CWE-20 (settings).

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
)

// snapRegistry is a registry of n nodes with varied memory, speed, load and models, snapshot mode on.
func snapRegistry(t testing.TB, n int, now *float64) *Registry {
	t.Helper()
	r := NewRegistry(DefaultConfig().Clusters, 30, func() float64 { return *now })
	r.sched = SchedulerConfig{IdleTTLSec: 600, QuarantineSec: 60}
	r.rt = RuntimeRouting{Snapshot: true, SnapshotMS: 50}
	for i := 0; i < n; i++ {
		nd := &Node{Name: fmt.Sprintf("n%04d", i), Kind: "gpu", VRAMGB: float64(8 + (i%10)*8), JobLimit: 1 + i%3}
		if i%4 == 0 {
			nd.Models = []string{"m:7b"}
		}
		if _, err := r.Register(nd); err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		nd.sched.TPS = float64(10 + i%50)
		nd.sched.FailRate = float64(i%7) / 10
		nd.sched.Residents = []*resident{{Name: "m:7b", GB: 5, Device: 0, LastUsed: float64(i)}}
		r.mu.Unlock()
	}
	return r
}

func nodeNames(ns []*Node) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = n.Name
	}
	return out
}

func TestSnapshotRanksLikeLive(t *testing.T) {
	now := 1000.0
	r := snapRegistry(t, 200, &now)
	snap := r.CandidatesHint("m:7b", 5, 0.5, TrustPublic, nil)
	r.rt.Snapshot = false
	live := r.CandidatesHint("m:7b", 5, 0.5, TrustPublic, nil)
	if len(live) == 0 || strings.Join(nodeNames(snap), ",") != strings.Join(nodeNames(live), ",") {
		t.Fatalf("snapshot order differs from live:\n%v\n%v", nodeNames(snap), nodeNames(live))
	}
	// The returned nodes are the live ones, never the copies.
	for _, n := range snap {
		if r.Nodes[n.ID] != n {
			t.Fatal("snapshot returned a copy instead of the live node")
		}
	}
}

func TestSnapshotConcurrentRankersAndWriters(t *testing.T) {
	now := 1000.0
	r := snapRegistry(t, 64, &now)
	r.rt.SnapshotMS = 1 // rebuild often, so rebuilds overlap with rankers and writers
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				for _, n := range r.CandidatesHint("m:7b", 5, 0, TrustPublic, nil) {
					if l, ok := r.AcquireKV(n, "m:7b", 5, 0); ok {
						r.Release(l, Outcome{})
						break
					}
				}
			}
		}()
	}
	var ww sync.WaitGroup
	ww.Add(1)
	go func() { // a writer that changes what ranking reads: heartbeats with new model lists
		defer ww.Done()
		for i := 0; i < 300; i++ {
			for _, n := range r.CandidatesKV("m:7b", 5, 0, TrustPublic) {
				_ = r.Heartbeat(n, []string{"m:7b", fmt.Sprintf("x:%d", i%3)})
				break
			}
		}
	}()
	ww.Wait() // the writer ends first; then the rankers stop
	close(stop)
	wg.Wait()
}

func TestSnapshotCapacityStaysExact(t *testing.T) {
	now := 1000.0
	r := NewRegistry(DefaultConfig().Clusters, 30, func() float64 { return now })
	r.sched = SchedulerConfig{IdleTTLSec: 600, QuarantineSec: 60}
	r.rt = RuntimeRouting{Snapshot: true, SnapshotMS: 1000} // stale on purpose
	n := &Node{Name: "only", Kind: "gpu", VRAMGB: 24, JobLimit: 1}
	if _, err := r.Register(n); err != nil {
		t.Fatal(err)
	}
	if got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, nil); len(got) != 1 {
		t.Fatalf("candidates: %v", nodeNames(got))
	}
	l, ok := r.AcquireKV(n, "m:7b", 5, 0)
	if !ok {
		t.Fatal("first lease refused")
	}
	// The snapshot still shows the node idle, but the live re-check refuses a second job (JobLimit 1).
	got := r.CandidatesHint("m:7b", 5, 0, TrustPublic, nil)
	if len(got) != 1 {
		t.Fatalf("stale snapshot should still list the node: %v", nodeNames(got))
	}
	if _, ok := r.AcquireKV(got[0], "m:7b", 5, 0); ok {
		t.Fatal("a stale snapshot let a node exceed its job limit")
	}
	r.Release(l, Outcome{})
	// A node that left after the snapshot was built is refused at acquire.
	if err := r.Remove(n.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.AcquireKV(got[0], "m:7b", 5, 0); ok {
		t.Fatal("a removed node was leased")
	}
}

func TestSnapshotCopyIsIndependent(t *testing.T) {
	now := 1000.0
	r := snapRegistry(t, 4, &now)
	r.mu.Lock()
	s := r.buildSnapshotLocked()
	r.mu.Unlock()
	var live *Node
	for _, n := range r.Nodes {
		live = n
		break
	}
	var cp *Node
	for c, l := range s.live {
		if l == live {
			cp = c
		}
	}
	r.mu.Lock()
	live.Models = append(live.Models[:0], "changed")
	live.sched.Residents[0].Refs = 9
	live.Inflight = 5
	r.mu.Unlock()
	if cp.sched.Residents[0].Refs == 9 || cp.Inflight == 5 || (len(cp.Models) > 0 && cp.Models[0] == "changed") {
		t.Fatal("the snapshot shares mutable state with the live node")
	}
	if cp.TokenHash != "" || cp.MediaKey != nil {
		t.Fatal("credential fields were copied into the snapshot")
	}
	if !s.reg.frozen {
		t.Fatal("snapshot registry not frozen")
	}
}

// TestCloneNodeCoversEveryField: adding a Node field must come with a decision in cloneNodeLocked.
func TestCloneNodeCoversEveryField(t *testing.T) {
	known := map[string]bool{}
	for _, f := range strings.Fields(`ID Name Kind Endpoint TokenHash Cluster VRAMGB RAMGB CPUCores Models AcceptsGzip
		IsStatic StageEngines ServesPublic ServesMaster Embeds ModelInfo LicencePools ModelEngine NexusVersion NexusParity
		Lanes Role Shard NexusFeatures MediaKinds MediaTools MediaKey ModelLicences Attached attachPeer relayHome fedMember Platform LastSeen
		Inflight Failures seenAt Devices MaxLoaded JobLimit RatePerMin upKnown upStandby upQueued upSlotLimit orchHold
		orchOverflow openEnrolled InjectRelay Digests sched trust Fit FitHost PowerEco Draftless fitSeen BenchHosts
		held claimed modeRefuses`) {
		known[f] = true
	}
	var got []string
	tp := reflect.TypeOf(Node{})
	for i := 0; i < tp.NumField(); i++ {
		if !known[tp.Field(i).Name] {
			got = append(got, tp.Field(i).Name)
		}
	}
	sort.Strings(got)
	if len(got) > 0 || tp.NumField() != len(known) {
		t.Fatalf("Node fields changed (new: %v, %d fields, %d known): update cloneNodeLocked and this list", got,
			tp.NumField(), len(known))
	}
}

func TestRouteSnapshotSettings(t *testing.T) {
	for _, kv := range [][2]string{{"ROUTE_SNAPSHOT", "yes"}, {"ROUTE_SNAPSHOT_MS", "1001"}, {"ROUTE_SNAPSHOT_MS", "-1"}} {
		var c Config
		runtimeRoutingFromEnv(&c, func(k, d string) string {
			if k == kv[0] {
				return kv[1]
			}
			return d
		}, func(k string, d float64) float64 {
			if k == kv[0] {
				var v float64
				fmt.Sscanf(kv[1], "%g", &v)
				return v
			}
			return d
		})
		if err := validRuntimeRouting(&c); err == nil {
			t.Errorf("%s=%s accepted", kv[0], kv[1])
		}
	}
	var c Config
	runtimeRoutingFromEnv(&c, func(_, d string) string { return d }, func(_ string, d float64) float64 { return d })
	if err := validRuntimeRouting(&c); err != nil || c.Runtime.Snapshot || c.Runtime.SnapshotMS != 50 {
		t.Fatalf("defaults: %+v %v", c.Runtime, err)
	}
}

// BenchmarkRank1024Parallel ranks 1,024 nodes from 8+ goroutines, with the live lock and with the snapshot
// (brainstorm 17 acceptance: at least 2x better with concurrent rankers).
func BenchmarkRank1024Parallel(b *testing.B) {
	for _, mode := range []bool{false, true} {
		b.Run(fmt.Sprintf("snapshot=%v", mode), func(b *testing.B) {
			now := 1000.0
			r := snapRegistry(b, 1024, &now)
			r.rt.Snapshot = mode
			b.SetParallelism(8)
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if len(r.CandidatesHint("m:7b", 5, 0, TrustPublic, nil)) == 0 {
						b.Fatal("no candidates")
					}
				}
			})
		})
	}
}
