package gateway

// shared_attached_vram_test.go -- shared GPU memory reservations for attached nodes (GATEWAY_RELAY_SHARED_VRAM,
// PRC-B-16, scheduler.go AcquireKV): replica A holds the node, replica B routes it through the relay. With the switch
// on, both replicas reserve the node's device in Redis under its peer id, so together they cannot promise it more
// memory than it has (CWE-770, CWE-362); with it off, each replica counts only its own requests (the old behaviour).

import (
	"testing"
)

func gpuNode(f *fakeNode) {
	// One 8 GiB GPU: the requests below each want 5 GiB of context memory on it.
	f.extraCaps = Map{"devices": []Map{{"index": 0, "vendor": "nvidia", "model": "test-gpu", "vram_total_bytes": 8 << 30, "backend": "cuda"}}}
}

func TestRelaySharedVRAMForAttachedNodes(t *testing.T) {
	for _, on := range []bool{false, true} {
		p := newRelayPair(t, gpuNode)
		for _, g := range []*Gateway{p.a.gw, p.b.gw} {
			g.Reg.SetAttachedVRAM(on)
		}
		local, remote := attachedNodes(p.a.gw), relayed(p.b.gw)
		if len(local) != 1 || len(remote) != 1 {
			t.Fatalf("setup: %d local, %d relayed", len(local), len(remote))
		}
		// The model takes 4 GiB of the 8 GiB GPU (the ledger's estimate); each replica alone admits 2 GiB of context.
		la, ok := p.a.gw.Reg.AcquireKV(local[0], "m", 0.5, 2)
		if !ok {
			t.Fatalf("on=%v: a 3 GiB request on the home replica was refused", on)
		}
		lb, ok := p.b.gw.Reg.AcquireKV(remote[0], "m", 0.5, 2)
		if !ok {
			t.Fatalf("on=%v: a 3 GiB request through the relay was refused", on)
		}
		if on {
			// Both reservations are in Redis under the node's peer id, on the same device.
			held, n, err := p.a.gw.shared.vramHeld("peer:"+p.f.peer, 0)
			if err != nil || n != 2 || held < 7.9 || held > 8.1 {
				t.Fatalf("shared reservations = %v GiB in %d (%v), want 8 (model once + 2 x 2) in 2", held, n, err)
			}
		}
		// B's request ends and a third replica takes 2 GiB of context: the shared view is full again (8 of 8), so a
		// new request on B (2 more) is refused; without the switch B only sees its own ledger and over-commits.
		p.b.gw.Reg.Release(lb, Outcome{})
		third, ok3, err := p.a.gw.shared.AcquireVRAM("peer:"+p.f.peer, 0, "m", 4, 2, 8)
		if err != nil || !ok3 && !on {
			t.Fatalf("third replica's reservation: %v %v", ok3, err)
		}
		lb2, ok := p.b.gw.Reg.AcquireKV(remote[0], "m", 0.5, 2)
		if on && ok {
			t.Fatal("replicas together promised 10 GiB on an 8 GiB GPU")
		}
		if !on && !ok {
			t.Fatal("with the switch off, the relayed replica's own ledger should admit the request")
		}
		if lb2 != nil {
			p.b.gw.Reg.Release(lb2, Outcome{})
		}
		if third != nil {
			third.Release()
		}
		p.a.gw.Reg.Release(la, Outcome{})
	}
}
