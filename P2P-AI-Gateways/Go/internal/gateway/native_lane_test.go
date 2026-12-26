package gateway

// native_lane_test.go — NR-8: the gateway routes a node's native NEXUS models (`nexus/`) only when the node offers
// the nexus-native lane, reports a valid runtime version, and the gateway's own pass list pins the same container;
// /v1/models names each model's engine.

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var nativeDigest = strings.Repeat("11", 32) // valid-native-pin.json: qwen2.5-0.5b-q8 on engine 0.1.0

func nativeCaps(mut func(c Map)) Map {
	c := Map{
		"engines":      []any{Map{"kind": "ollama"}, Map{"kind": "nexus-native", "features": []any{"stateless"}}},
		"nexus_native": Map{"profile_version": 1.0, "engine_version": "0.1.0"},
		"loaded": []any{
			Map{"name": "m", "digest": strings.Repeat("a", 64)},
			Map{"name": "nexus/qwen2.5-0.5b-q8", "digest": nativeDigest},
		},
	}
	if mut != nil {
		mut(c)
	}
	return c
}

func TestNativeModelsNeedTheLaneTheVersionAndTheGatewaysList(t *testing.T) {
	l, err := loadParityList(filepath.Join(parityVectors, "valid-native-pin.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	loaded := func(name, digest string) func(c Map) {
		return func(c Map) { c["loaded"] = []any{Map{"name": name, "digest": digest}} }
	}
	cases := []struct {
		name string
		caps Map
		list *parityList
		want int
	}{
		{"confirmed", nativeCaps(nil), l, 1},
		{"no gateway list", nativeCaps(nil), nil, 0},
		{"no native lane", nativeCaps(func(c Map) { c["engines"] = []any{Map{"kind": "ollama"}} }), l, 0},
		{"no engines at all", nativeCaps(func(c Map) { delete(c, "engines") }), l, 0},
		{"no runtime record", nativeCaps(func(c Map) { delete(c, "nexus_native") }), l, 0},
		{"other runtime version", nativeCaps(func(c Map) { c["nexus_native"] = Map{"profile_version": 1.0, "engine_version": "0.1.1"} }), l, 0},
		{"profile version 2", nativeCaps(func(c Map) { c["nexus_native"] = Map{"profile_version": 2.0, "engine_version": "0.1.0"} }), l, 0},
		{"other container", nativeCaps(loaded("nexus/qwen2.5-0.5b-q8", strings.Repeat("22", 32))), l, 0},
		{"other name", nativeCaps(loaded("nexus/other", nativeDigest)), l, 0},
		{"two levels", nativeCaps(loaded("nexus/a/qwen2.5-0.5b-q8", nativeDigest)), l, 0},
		{"upper-case digest", nativeCaps(loaded("nexus/qwen2.5-0.5b-q8", strings.ToUpper(nativeDigest))), l, 1},
		{"loaded not a list", nativeCaps(func(c Map) { c["loaded"] = "x" }), l, 0},
	}
	for _, c := range cases {
		if got := nativeModelsOf(c.caps, c.list, now); len(got) != c.want {
			t.Errorf("%s: got %v, want %d", c.name, got, c.want)
		}
	}
	// An Ollama-only pass (no pin) never confirms a native model.
	l2, _ := loadParityList(filepath.Join(parityVectors, "valid-two-entries.json"))
	if got := nativeModelsOf(nativeCaps(loaded("nexus/qwen2.5:0.5b", parityDigest)), l2, now); len(got) != 0 {
		t.Fatalf("Ollama-only pass confirmed a native model: %v", got)
	}
}

func TestSetLoadedDropsUnconfirmedNativeNames(t *testing.T) {
	p := &attachedPeer{native: map[string]string{"nexus/qwen2.5-0.5b-q8": nativeDigest}}
	setLoaded(p, []any{
		Map{"name": "m", "digest": strings.Repeat("a", 64)},
		Map{"name": "nexus/qwen2.5-0.5b-q8", "digest": nativeDigest},
		Map{"name": "nexus/fake", "digest": nativeDigest},                         // not confirmed
		Map{"name": "nexus/qwen2.5-0.5b-q8x", "digest": strings.Repeat("22", 32)}, // not confirmed
	})
	if len(p.loaded) != 2 || p.loaded["nexus/qwen2.5-0.5b-q8"] != nativeDigest || p.loaded["m"] == "" {
		t.Fatalf("loaded = %v", p.loaded)
	}
	// Same name, other digest (a swapped container): dropped.
	setLoaded(p, []any{Map{"name": "nexus/qwen2.5-0.5b-q8", "digest": strings.Repeat("22", 32)}})
	if len(p.loaded) != 0 {
		t.Fatalf("swapped container kept: %v", p.loaded)
	}
}

func TestModelsListNamesTheEngine(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { c.NexusParityListFile = filepath.Join(parityVectors, "valid-native-pin.json") })
	n := newFakeNode(t, ae)
	n.extraCaps = nativeCaps(nil)
	n.attach(enroll)
	user := ae.userKey(-1)
	var byID map[string]Map
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		byID = map[string]Map{}
		data, _ := ae.call("GET", "/v1/models", user, nil).json["data"].([]any)
		for _, d := range data {
			m := d.(Map)
			byID[m["id"].(string)] = m["p2p"].(Map)
		}
		if len(byID) == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	nat, plain := byID["nexus/qwen2.5-0.5b-q8"], byID["m"]
	if nat == nil || plain == nil {
		t.Fatalf("catalog %v", byID)
	}
	if nat["engine"] != "nexus-native" || string(mustJSON(nat["engines"])) != `["nexus-native"]` {
		t.Fatalf("native model p2p = %v", nat)
	}
	if plain["engine"] != "ollama" || string(mustJSON(plain["engines"])) != `["ollama"]` {
		t.Fatalf("ollama model p2p = %v", plain)
	}
}

// TestNativeModelEmbeds (ADR-038 E9b): a confirmed `nexus/` model on a node with embed_v1 gets embeddings through the
// signed embed command with the native container's digest, so the context pool can build vectors on NEXUS nodes; an
// unconfirmed `nexus/` name is never sent.
func TestNativeModelEmbeds(t *testing.T) {
	ae := setupAttach(t, func(c *Config) { c.NexusParityListFile = filepath.Join(parityVectors, "valid-native-pin.json") })
	f := newFakeNode(t, ae)
	en := &embedNode{f: f}
	f.onCmd = en.handle
	f.extraCaps = nativeCaps(func(c Map) {
		c["features"] = []any{"embed_v1"}
		c["loaded"] = append(c["loaded"].([]any), Map{"name": "nexus/fake", "digest": strings.Repeat("33", 32)})
	})
	// Keep the periodic heartbeat reporting the native model instead of fakeNode's default "m",
	// which otherwise wipes p.loaded right after waitFor succeeds (Windows CI no_capacity flake).
	f.hbExtra = Map{"loaded": []Map{{"name": "nexus/qwen2.5-0.5b-q8", "digest": nativeDigest, "vram_bytes": 0}}}
	f.attach(enroll)
	f.run()
	t.Cleanup(f.shutdown)
	waitFor(t, func() bool {
		nodes, err := ae.gw.embedNodes("nexus/qwen2.5-0.5b-q8", TrustPublic)
		return err == nil && len(nodes) == 1 && nodes[0].HasLane(laneNexusNative)
	}, "node routed with native embed model")
	user := ae.userKey(-1)
	r := ae.call("POST", "/v1/embeddings", user, Map{"model": "nexus/qwen2.5-0.5b-q8", "input": []string{"abc", "de"}})
	eq(t, r.status, 200, "native embeddings: "+r.text)
	eq(t, len(r.json["data"].([]any)), 2, "two vectors")
	if last := en.last(); last == nil || last["model_digest"] != nativeDigest {
		t.Fatalf("embed command %v", last)
	}
	en.mu.Lock()
	before := len(en.reqs)
	en.mu.Unlock()
	if r := ae.call("POST", "/v1/embeddings", user, Map{"model": "nexus/fake", "input": "x"}); r.status == 200 {
		t.Fatalf("unconfirmed native name embedded: %s", r.text)
	}
	en.mu.Lock()
	after := len(en.reqs)
	en.mu.Unlock()
	if after != before {
		t.Fatal("an embed for an unconfirmed native name reached the node")
	}
}
