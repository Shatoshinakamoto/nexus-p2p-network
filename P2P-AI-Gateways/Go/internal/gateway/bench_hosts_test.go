package gateway

// bench_hosts_test.go — tests for bench_hosts.go (NBS-45): two attached nodes serve the same model; a chat request with
// a minimum score reaches only the node whose signed results meet it, is refused with reasons when none does, and is
// never served unchecked (CWE-636). Stolen cards, forged proofs, oversized lists and public nodes' own claims do not
// count (CWE-345, CWE-347, CWE-400). The score rule itself is tested in sharepkg against nexus-engine's vectors.

import (
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

const (
	hostCID   = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	hostOther = "bafkreif5brd76kx2p5zbqb7gsxz2ljlcl23vzcmwgudjipnvqbopp46cyy"
)

// hostTestKey is the fixed test key hfRecord uses for seed (not a secret).
func hostTestKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(rune('A'+seed)), 32)))
}
func hostTestPub(seed byte) string {
	return hex.EncodeToString(hostTestKey(seed).Public().(ed25519.PublicKey))
}

// hostScoreRecord is a signed 100-item gsm8k result with right correct answers, one hour old.
func hostScoreRecord(t *testing.T, seed byte, right int) []byte {
	items := make([]int64, 100)
	for i := range right {
		items[i] = 1_000_000
	}
	return hfRecord(t, hostCID, "gsm8k", seed, items, func(o map[string]any) {
		o["hardware"], o["created_at"] = "gpu-24g", time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05Z")
	})
}

// hostTestEntry is the capability entry of node peer for tag "m", signed with seed's key.
func hostTestEntry(t *testing.T, peer string, seed byte, recs ...[]byte) Map {
	t.Helper()
	cids, texts := []any{}, []any{}
	for _, r := range recs {
		cids, texts = append(cids, sharepkg.CIDOf(r)), append(texts, string(r))
	}
	slices.SortFunc(cids, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
	now := time.Now().UTC()
	card, err := sharepkg.SignRecord(map[string]any{"format": sharepkg.BenchHostFormat, "node_key": hostTestPub(seed),
		"model_cid": hostCID, "hardware": "gpu-24g", "results": cids,
		"issued_at":  now.Add(-time.Minute).Format("2006-01-02T15:04:05Z"),
		"expires_at": now.Add(24 * time.Hour).Format("2006-01-02T15:04:05Z")}, hostTestKey(seed), now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	proof := ed25519.Sign(hostTestKey(seed), sharepkg.HostProofText(peer, "m", sharepkg.CIDOf(card)))
	return Map{"model": "m", "card": string(card), "results": texts, "proof": hex.EncodeToString(proof)}
}

// hostNode attaches a fake node that answers with its own name; entry builds its bench_hosts list (nil = none).
func hostNode(t *testing.T, ae *attachEnv, name string, entry func(peer string) []any) *fakeNode {
	t.Helper()
	n := newFakeNode(t, ae)
	n.reply = []string{name}
	n.extraCaps = Map{"node_name": name}
	if entry != nil {
		n.extraCaps["bench_hosts"] = entry(n.peer)
	}
	n.attach(enroll)
	n.run()
	t.Cleanup(n.shutdown)
	return n
}

func hostChat(ae *attachEnv, score any) resp {
	b := Map{"model": "m", "messages": []Map{{"role": "user", "content": "hi"}}}
	if score != nil {
		b["requirements"] = Map{"min_score": score}
	}
	return ae.call("POST", "/v1/chat/completions", adminKey, b)
}

func hostAnswer(t *testing.T, r resp) string {
	t.Helper()
	if r.status != 200 {
		t.Fatalf("chat: %d %s", r.status, r.text)
	}
	return r.json["choices"].([]any)[0].(Map)["message"].(Map)["content"].(string)
}

func hostRefused(t *testing.T, r resp, status int, want string) {
	t.Helper()
	if r.status != status || !strings.Contains(r.text, want) {
		t.Fatalf("got %d %s; want %d with %q", r.status, r.text, status, want)
	}
}

func hostEnv(t *testing.T, mod func(*Config)) *attachEnv {
	return setupAttach(t, func(c *Config) {
		c.Fabric.BenchHosts = "on"
		if mod != nil {
			mod(c)
		}
	})
}

func waitHostNodes(t *testing.T, ae *attachEnv, n int) {
	t.Helper()
	for range 250 {
		if len(attachedNodes(ae.gw)) == n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("not %d attached nodes", n)
}

func TestBenchHostMinScoreRoutesChat(t *testing.T) {
	ae := hostEnv(t, nil)
	hostNode(t, ae, "strong", func(p string) []any { return []any{hostTestEntry(t, p, 1, hostScoreRecord(t, 1, 80))} })
	hostNode(t, ae, "weak", func(p string) []any { return []any{hostTestEntry(t, p, 2, hostScoreRecord(t, 2, 40))} })
	hostNode(t, ae, "silent", nil)
	waitHostNodes(t, ae, 3)
	for range 6 { // more requests than nodes, so a node that slips through would be seen
		if got := hostAnswer(t, hostChat(ae, Map{"benchmark": "gsm8k", "min": 0.7})); got != "strong" {
			t.Fatalf("answered by %s", got)
		}
	}
	// Nobody is good enough: a refusal with counted reasons and no node names.
	r := hostChat(ae, Map{"benchmark": "gsm8k", "min": 0.9})
	hostRefused(t, r, 503, "below_minimum: 2, no_card: 1")
	if strings.Contains(r.text, "strong") || strings.Contains(r.text, "weak") {
		t.Fatalf("node names leaked: %s", r.text)
	}
	// 80 of 100 right has a lower bound of 0.711.
	hostRefused(t, hostChat(ae, Map{"benchmark": "gsm8k", "min": 0.72, "confident": true}), 503, "below_minimum")
	hostRefused(t, hostChat(ae, Map{"benchmark": "gsm8k", "min": 0.1, "min_items": 101}), 503, "too_few_items")
	hostRefused(t, hostChat(ae, Map{"benchmark": "gsm8k", "min": 0.1, "model_cid": hostOther}), 503, "other_model")
	hostRefused(t, hostChat(ae, Map{"benchmark": "gsm8k", "min": 0.1, "confirm": 1}), 503, "not_confirmed")
	hostRefused(t, hostChat(ae, Map{"benchmark": "mmlu", "min": 0.1}), 503, "no_result")
	// Without a floor every node may answer.
	hostAnswer(t, hostChat(ae, nil))
	// The admin explanation names the nodes and the score that counted.
	x := ae.call("POST", "/v1/admin/scheduler/explain", adminKey, Map{"model": "m", "min_score": Map{"benchmark": "gsm8k", "min": 0.7}})
	if x.status != 200 || len(x.json["candidates"].([]any)) != 1 || !strings.Contains(x.text, `"value":0.8`) ||
		!strings.Contains(x.text, "minimum score: below_minimum") || !strings.Contains(x.text, "minimum score: no_card") {
		t.Fatalf("explain: %d %s", x.status, x.text)
	}
}

func TestBenchHostTierFloor(t *testing.T) {
	ae := hostEnv(t, func(c *Config) {
		all := []string{}
		for _, cl := range c.Clusters {
			all = append(all, cl.Name+"=gsm8k:0.7")
		}
		c.Fabric.BenchTierFloors = strings.Join(all, ",")
	})
	hostNode(t, ae, "weak", func(p string) []any { return []any{hostTestEntry(t, p, 2, hostScoreRecord(t, 2, 40))} })
	waitHostNodes(t, ae, 1)
	hostRefused(t, hostChat(ae, nil), 503, "below_minimum: 1")
	hostNode(t, ae, "strong", func(p string) []any { return []any{hostTestEntry(t, p, 1, hostScoreRecord(t, 1, 80))} })
	waitHostNodes(t, ae, 2)
	if got := hostAnswer(t, hostChat(ae, nil)); got != "strong" {
		t.Fatalf("answered by %s", got)
	}
}

func TestBenchHostStolenAndForgedCards(t *testing.T) {
	ae := hostEnv(t, nil)
	var owner string
	hostNode(t, ae, "owner", func(p string) []any { owner = p; return nil })
	good := hostTestEntry(t, owner, 1, hostScoreRecord(t, 1, 80))
	hostNode(t, ae, "thief", func(string) []any { return []any{good} }) // the proof is for another node
	hostNode(t, ae, "selfmade", func(p string) []any {                  // another key signs the proof
		e := hostTestEntry(t, p, 1, hostScoreRecord(t, 1, 80))
		c := sharepkg.CIDOf([]byte(e["card"].(string)))
		e["proof"] = hex.EncodeToString(ed25519.Sign(hostTestKey(9), sharepkg.HostProofText(p, "m", c)))
		return []any{e}
	})
	hostNode(t, ae, "othertag", func(p string) []any {
		e := hostTestEntry(t, p, 1, hostScoreRecord(t, 1, 80))
		e["model"] = "not-served"
		return []any{e}
	})
	hostNode(t, ae, "flood", func(p string) []any {
		l := []any{}
		for range benchHostMaxCards + 1 {
			l = append(l, hostTestEntry(t, p, 1, hostScoreRecord(t, 1, 80)))
		}
		return l
	})
	waitHostNodes(t, ae, 5)
	hostRefused(t, hostChat(ae, Map{"benchmark": "gsm8k", "min": 0.1}), 503, "no_card: 5")
}

func TestBenchHostHiddenWorseRun(t *testing.T) {
	ae := hostEnv(t, nil)
	good := hostScoreRecord(t, 1, 80)
	hostNode(t, ae, "a", func(p string) []any {
		bad := hfRecord(t, hostCID, "gsm8k", 1, make([]int64, 100), func(o map[string]any) {
			o["hardware"], o["created_at"] = "gpu-24g", time.Now().Add(-time.Minute).UTC().Format("2006-01-02T15:04:05Z")
		})
		e := hostTestEntry(t, p, 1, good)
		e["results"] = []any{string(good), string(bad)} // known, but not listed on the card
		return []any{e}
	})
	waitHostNodes(t, ae, 1)
	hostRefused(t, hostChat(ae, Map{"benchmark": "gsm8k", "min": 0.1}), 503, "newest_result_not_listed")
}

// A public node needs an admitted key to confirm it, whatever the request says.
func TestBenchHostPublicNodeNeedsConfirmation(t *testing.T) {
	ae := hostEnv(t, func(c *Config) { c.NodeTrust = "public"; c.Fabric.BenchHostKeys = hostTestPub(3) })
	hostNode(t, ae, "a", func(p string) []any { return []any{hostTestEntry(t, p, 1, hostScoreRecord(t, 1, 80))} })
	waitHostNodes(t, ae, 1)
	ask := Map{"benchmark": "gsm8k", "min": 0.7, "confirm": 0}
	key := ae.call("POST", "/v1/admin/keys", adminKey, Map{"name": "pub", "min_trust": "public"}).json["key"].(string)
	post := func() resp {
		return ae.call("POST", "/v1/chat/completions", key, Map{"model": "m", "messages": []Map{{"role": "user", "content": "hi"}},
			"requirements": Map{"min_score": ask}})
	}
	hostRefused(t, post(), 503, "not_confirmed: 1")
	// A request for trusted nodes learns nothing about public ones.
	if r := hostChat(ae, ask); r.status != 503 || strings.Contains(r.text, "not_confirmed") {
		t.Fatalf("%d %s", r.status, r.text)
	}
	// A second node whose key is admitted ran the same items with the same answers.
	hostNode(t, ae, "b", func(p string) []any { return []any{hostTestEntry(t, p, 3, hostScoreRecord(t, 3, 80))} })
	waitHostNodes(t, ae, 2)
	if got := hostAnswer(t, post()); got != "a" { // b has nobody to confirm it: its own key does not count
		t.Fatalf("answered by %s", got)
	}
}

func TestBenchHostNeverIgnored(t *testing.T) {
	off := setupAttach(t, nil)
	floor := Map{"benchmark": "gsm8k", "min": 0.7}
	hostRefused(t, hostChat(off, floor), 400, "min_score_off")
	hostRefused(t, off.call("POST", "/v1/admin/scheduler/explain", adminKey, Map{"model": "m", "min_score": floor}), 400, "min_score_off")

	ae := hostEnv(t, nil)
	hostRefused(t, ae.call("GET", "/v1/models?requirements=%7B%22min_score%22%3A%7B%22benchmark%22%3A%22gsm8k%22%2C%22min%22%3A0.5%7D%7D", adminKey, nil), 400, "chat requests only")
	msg := []Map{{"role": "user", "content": "hi"}}
	hostRefused(t, ae.call("POST", "/v1/messages", adminKey, Map{"model": "m", "max_tokens": 5, "messages": msg, "requirements": Map{"min_score": floor}}), 400, "min_score")
	hostRefused(t, ae.call("POST", "/v1/chat/completions", adminKey, Map{"model": "m", "messages": msg, "p2p": Map{"tools": []string{"x"}}, "requirements": Map{"min_score": floor}}), 400, "tool runs")
	for name, bad := range map[string]any{
		"not an object":    "gsm8k",
		"no limit":         Map{"benchmark": "gsm8k"},
		"two limits":       Map{"benchmark": "gsm8k", "min": 0.1, "max": 0.2},
		"wrong direction":  Map{"benchmark": "gsm8k", "max": 0.2},
		"wrong direction2": Map{"benchmark": "librispeech-clean-wer", "min": 0.2},
		"unknown bench":    Map{"benchmark": "nope", "min": 0.1},
		"unknown key":      Map{"benchmark": "gsm8k", "min": 0.1, "note": "x"},
		"text limit":       Map{"benchmark": "gsm8k", "min": "0.1"},
		"huge limit":       Map{"benchmark": "gsm8k", "min": 1e300},
		"part item":        Map{"benchmark": "gsm8k", "min": 0.1, "min_items": 1.5},
		"old":              Map{"benchmark": "gsm8k", "min": 0.1, "max_age_days": 31},
		"bad cid":          Map{"benchmark": "gsm8k", "min": 0.1, "model_cid": "../x"},
		"confident text":   Map{"benchmark": "gsm8k", "min": 0.1, "confident": "yes"},
	} {
		if r := hostChat(ae, bad); r.status != 400 {
			t.Errorf("%s: %d %s", name, r.status, r.text)
		}
	}
}

func TestBenchHostSettings(t *testing.T) {
	ok := []FabricConfig{{}, {BenchHosts: "on"},
		{BenchHosts: "on", BenchHostKeys: hostTestPub(1) + ", " + hostTestPub(2), BenchTierFloors: "large=gsm8k:0.7:50, small=librispeech-clean-wer:0.1"}}
	for _, f := range ok {
		if err := f.validateBenchHosts(); err != nil {
			t.Errorf("%+v: %v", f, err)
		}
	}
	bad := []FabricConfig{{BenchHosts: "yes"}, {BenchHosts: "on", BenchHostKeys: "abc"}, {BenchTierFloors: "large=gsm8k:0.7"}}
	for _, s := range []string{"large", "large=gsm8k", "=gsm8k:0.7", "large=nope:0.7", "large=gsm8k:x", "large=gsm8k:0.7:x",
		"large=gsm8k:0.7,large=gsm8k:0.8", "large=gsm8k:NaN", "large=gsm8k:0.7:1:2"} {
		bad = append(bad, FabricConfig{BenchHosts: "on", BenchTierFloors: s})
	}
	for _, f := range bad {
		if f.validateBenchHosts() == nil {
			t.Errorf("accepted hosts=%q keys=%q floors=%q", f.BenchHosts, f.BenchHostKeys, f.BenchTierFloors)
		}
	}
}
