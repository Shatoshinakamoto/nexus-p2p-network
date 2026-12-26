// nexus_swarm_test.go tests the NEXUS swarm grant relay (ADR-038 E10 / E9d, nexus_swarm.go) against a fake runtime:
// deny by default, the capability record, grant and revoke relays with shape checks, and a grant-covered swarm run.
package node

import (
	"strings"
	"testing"
)

var (
	swarmIDA = strings.Repeat("3", 64)
	swarmKey = strings.Repeat("4", 64)
	swarmB   = strings.Repeat("5", 64) // base digest of the swarm model
)

func swarmRuntimeRecord() map[string]any {
	return map[string]any{"ok": true, "running": true, "key": swarmKey, "inference": true, "training": true, "grants_accept": true,
		"models": []any{
			map[string]any{"swarm_id": swarmIDA, "base_sha256": swarmB, "name": "qwen.gguf", "layers": 24.0},
			map[string]any{"swarm_id": swarmIDA, "base_sha256": swarmB, "name": "odd.gguf", "layers": 1e9}, // layers dropped
			map[string]any{"swarm_id": "BAD", "base_sha256": swarmB, "name": "x.gguf"},                     // refused id
			map[string]any{"swarm_id": swarmIDA, "base_sha256": swarmB, "name": "../evil.gguf"},            // refused name
		}}
}

func TestParseSwarmRecordFailsClosed(t *testing.T) {
	if parseSwarmRecord(map[string]any{"running": false}) != nil {
		t.Fatal("not running must give no record")
	}
	r := swarmRuntimeRecord()
	r["grants_accept"] = false
	if parseSwarmRecord(r) != nil {
		t.Fatal("grants not accepted in NEXUS must give no record")
	}
	r = swarmRuntimeRecord()
	r["key"] = "zz"
	if parseSwarmRecord(r) != nil {
		t.Fatal("bad key must give no record")
	}
	rec := parseSwarmRecord(swarmRuntimeRecord())
	if rec == nil || len(rec.Models) != 2 || rec.Models[0].Name != "qwen.gguf" || rec.Models[0].Layers != 24 || rec.Models[1].Layers != 0 {
		t.Fatalf("record %#v", rec)
	}
	w := toJSON(rec.wire())
	// The gateway plans stage ranges from layers (found missing in the 2026-12-07 live run): sent when known only.
	if !strings.Contains(w, `"layers":24,"name":"qwen.gguf"`) || strings.Contains(w, `"layers":0`) || !strings.Contains(w, `"training":["`+swarmB+`"]`) || !strings.Contains(w, `"grants_v1":true`) {
		t.Fatalf("wire %s", w)
	}
	// ADR-039 M6 option B: own_peering is passed on only as a real true, and the layers stay.
	if strings.Contains(w, "own_peering") {
		t.Fatalf("own_peering sent while off: %s", w)
	}
	for v, want := range map[any]bool{true: true, "true": false, 1.0: false} {
		r := swarmRuntimeRecord()
		r["own_peering"] = v
		got := parseSwarmRecord(r)
		if got.OwnPeering != want || strings.Contains(toJSON(got.wire()), `"own_peering":true`) != want ||
			!strings.Contains(toJSON(got.wire()), `"layers":24`) {
			t.Fatalf("own_peering %v: %#v", v, got)
		}
	}
	if _, err := parseSwarmRun(map[string]any{"model": "other.gguf", "stages": 1.0}, rec); err == nil {
		t.Fatal("unknown swarm model accepted")
	}
	if _, err := parseSwarmRun(map[string]any{"model": "qwen.gguf", "stages": 5.0}, rec); err == nil {
		t.Fatal("5 stages accepted")
	}
	if _, err := parseSwarmRun(map[string]any{"model": "qwen.gguf", "stages": 1.0}, nil); err == nil {
		t.Fatal("run without a record accepted")
	}
}

func TestValidateSwarmGrantsNeedsRuntime(t *testing.T) {
	c := Config{NexusSwarmGrants: true}
	if err := validateNativeLane(c); err == nil || !strings.Contains(err.Error(), "nexus_swarm_grants") {
		t.Fatalf("err = %v", err)
	}
}

func TestNodeRelaysSwarmGrantsAndRunsSwarmJobs(t *testing.T) {
	gw, _, n := setup(t)
	f := newFakeRuntime(t)
	n.parity = nativeParity(t)
	lane := attachRuntime(t, n.Ol, f, n.parity, nil)
	f.set(func(f *fakeRuntime) { f.swarm = swarmRuntimeRecord() })

	// Off by default: no record in capabilities, grant commands refused, nothing reaches the runtime.
	n.handshakeNexusNow()
	if strings.Contains(toJSON(n.Capabilities()), swarmKey) {
		t.Fatal("swarm record advertised without nexus_swarm_grants")
	}
	cycle(t, n)
	sig := strings.Repeat("c", 128)
	gw.Send(cmd("sg0", "nexus_swarm_grant", map[string]any{"grant": "{}", "sig": sig}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("sg0") != nil })
	if gw.Result("sg0")["ok"] != false || len(f.swarmCalls) != 0 {
		t.Fatalf("grant with the switch off: %v (runtime calls %d)", gw.Result("sg0"), len(f.swarmCalls))
	}

	// On: the record is advertised under nexus_native.swarm, never the runtime token.
	lane.swarmOn = true
	n.handshakeNexusNow()
	caps := n.Capabilities()
	nn, _ := caps["nexus_native"].(map[string]any)
	sw, _ := nn["swarm"].(map[string]any)
	if sw["key"] != swarmKey || strings.Contains(toJSON(caps), testNexusToken) {
		t.Fatalf("nexus_native = %s", toJSON(nn))
	}

	// Shape checks before the runtime sees anything.
	cycle(t, n)
	gw.Send(cmd("sg1", "nexus_swarm_grant", map[string]any{"grant": "{}", "sig": "short"}), EnvOpts{})
	gw.Send(cmd("sg2", "nexus_swarm_grant", map[string]any{"grant": strings.Repeat("x", maxSwarmGrantBytes+1), "sig": sig}), EnvOpts{})
	gw.Send(cmd("sr1", "nexus_swarm_revoke", map[string]any{"grant_id": "../x"}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("sg1") != nil && gw.Result("sg2") != nil && gw.Result("sr1") != nil })
	for _, id := range []string{"sg1", "sg2", "sr1"} {
		if gw.Result(id)["ok"] != false || sub(gw.Result(id), "error")["code"] != "invalid_argument" {
			t.Fatalf("%s = %v", id, gw.Result(id))
		}
	}
	if len(f.swarmCalls) != 0 {
		t.Fatal("malformed commands reached the runtime")
	}

	// Relays.
	gw.Send(cmd("sg3", "nexus_swarm_grant", map[string]any{"grant": `{"v":1}`, "sig": sig}), EnvOpts{})
	gw.Send(cmd("sr2", "nexus_swarm_revoke", map[string]any{"grant_id": strings.Repeat("ab", 16)}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("sg3") != nil && gw.Result("sr2") != nil })
	if gw.Result("sg3")["ok"] != true || gw.Result("sg3")["grant_id"] != strings.Repeat("ab", 16) || gw.Result("sr2")["revoked"] != true {
		t.Fatalf("relays: %v %v", gw.Result("sg3"), gw.Result("sr2"))
	}
	// A runtime refusal comes back as a fixed code.
	f.set(func(f *fakeRuntime) { f.grantCode = 403 })
	gw.Send(cmd("sg4", "nexus_swarm_grant", map[string]any{"grant": `{"v":1}`, "sig": sig}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("sg4") != nil })
	if sub(gw.Result("sg4"), "error")["code"] != "permission_denied" {
		t.Fatalf("refused grant: %v", gw.Result("sg4"))
	}
	f.set(func(f *fakeRuntime) { f.grantCode = 0 })

	// Hybrid PQ v2 grant: all-or-nothing validation refuses partial or malformed fields (CWE-757).
	pqPub := strings.Repeat("a", swarmPQPubHexLen)
	pqSig := strings.Repeat("b", swarmPQSigHexLen)
	callsBefore := len(f.swarmCalls)
	gw.Send(cmd("sgp1", "nexus_swarm_grant", map[string]any{"grant": `{"v":1}`, "sig": sig, "pq_alg": swarmPQAlg}), EnvOpts{})
	gw.Send(cmd("sgp2", "nexus_swarm_grant", map[string]any{"grant": `{"v":1}`, "sig": sig, "pq_alg": "other", "pq_issuer_key": pqPub, "pq_sig": pqSig}), EnvOpts{})
	gw.Send(cmd("sgp3", "nexus_swarm_grant", map[string]any{"grant": `{"v":1}`, "sig": sig, "pq_alg": swarmPQAlg, "pq_issuer_key": strings.ToUpper(pqPub), "pq_sig": pqSig}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("sgp1") != nil && gw.Result("sgp2") != nil && gw.Result("sgp3") != nil })
	for _, id := range []string{"sgp1", "sgp2", "sgp3"} {
		if gw.Result(id)["ok"] != false || sub(gw.Result(id), "error")["code"] != "invalid_argument" {
			t.Fatalf("%s = %v", id, gw.Result(id))
		}
	}
	if len(f.swarmCalls) != callsBefore {
		t.Fatal("partial or malformed hybrid PQ grant reached the runtime")
	}
	gw.Send(cmd("sgp4", "nexus_swarm_grant", map[string]any{"grant": `{"v":1}`, "sig": sig, "pq_alg": swarmPQAlg, "pq_issuer_key": pqPub, "pq_sig": pqSig}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("sgp4") != nil })
	if gw.Result("sgp4")["ok"] != true {
		t.Fatalf("valid hybrid PQ grant refused: %v", gw.Result("sgp4"))
	}

	// A grant-covered swarm run: the digest is the swarm model's base, the answer comes from /nexus/p2p/swarm/generate.
	gw.Send(cmd("sj1", "run_inference", map[string]any{"job_id": "js1", "model_digest": swarmB,
		"messages":    []any{map[string]any{"role": "user", "content": "hi"}, map[string]any{"role": "tool", "content": "dropped"}},
		"nexus_swarm": map[string]any{"model": "qwen.gguf", "stages": 1.0, "local_layers": 12.0}}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return completed(gw.EventsFor("js1")) })
	ev := gw.EventsFor("js1")
	if last := ev[len(ev)-1]; last["type"] != "completed" || !strings.Contains(toJSON(ev), "from-swarm") {
		t.Fatalf("swarm job events %v", ev)
	}
	f.mu.Lock()
	gen := f.swarmCalls[len(f.swarmCalls)-1]
	f.mu.Unlock()
	if gen["_path"] != "/nexus/p2p/swarm/generate" || gen["model"] != "qwen.gguf" || num(gen, "stages") != 1 || num(gen, "local_layers") != 12 ||
		strings.Contains(toJSON(gen), "dropped") {
		t.Fatalf("generate body %v", gen)
	}
	// A swarm run naming a model the node is not in the swarm of is refused before any work.
	gw.Send(cmd("sj2", "run_inference", map[string]any{"job_id": "js2", "model_digest": swarmB, "prompt": "hi",
		"nexus_swarm": map[string]any{"model": "other.gguf", "stages": 1.0}}), EnvOpts{})
	cycle(t, n)
	waitFor(t, func() bool { return gw.Result("sj2") != nil })
	if gw.Result("sj2")["ok"] != false {
		t.Fatalf("unknown swarm model ran: %v", gw.Result("sj2"))
	}
}
