package gateway

// embodied_hub_bridge_test.go — tests of the commons-to-hub join (embodied_hub_bridge.go, ENW-21).
//
// Covers: a hub listing of kind embodied-pack whose signed compat block names a commons pack's key and Merkle
// root is joined to that pack and shows the commons score, which moves with replay votes; the commons list row
// names the hub listing; a listing naming another pack, a listing of another kind and a mature listing are not
// joined (CWE-345); uploader key ids are not shown to other keys (CWE-200); a malformed cid is refused (CWE-20);
// with the hub off the route is 404 and the commons list is unchanged.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
)

func bridgeEnv(t *testing.T, hub bool) *env {
	t.Helper()
	return setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.EmbodiedCommons, c.Fabric.EmbodiedWarnK = "on", 5
		if hub {
			c.Fabric.Hub = "on"
		}
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
	})
}

// packCompat builds the signed pack compat block of a share manifest for the stored pack text raw.
func packCompat(t *testing.T, raw json.RawMessage, publisher string) map[string]any {
	t.Helper()
	v, err := embodiedpack.Parse(raw, 0, time.Now())
	if err != nil {
		t.Fatalf("test pack: %v", err)
	}
	return map[string]any{"pack_format": "nexus-embodb-pack-v1", "pack_key": publisher, "pack_post_quantum": false,
		"apps": []any{"notepad"}, "segments": []any{"atlas", "skills"}, "merkle_root": v.Head.MerkleRoot}
}

func TestCommonsHubBridge(t *testing.T) {
	e := bridgeEnv(t, true)
	up, other := e.userKey(-1), e.userKey(-1)
	raw := rustVector(t)
	pub := e.call("POST", "/v1/embodied/packs", up, Map{"pack": raw, "app_version": "1.0"})
	if pub.status != 201 && pub.status != 200 {
		t.Fatalf("publish pack: %d %s", pub.status, pub.text)
	}
	id, publisher := pub.json["id"].(string), pub.json["publisher"].(string)

	_, share, _ := ed25519.GenerateKey(rand.Reader)
	list := func(kind, name string, mod func(map[string]any)) string {
		// A fresh key per listing: the hub allows one listing per 2 seconds per key.
		r := e.call("POST", "/v1/hub/listings", e.userKey(-1), Map{"manifest": goShare(t, share, kind, name, "1.0.0", mod)})
		if r.status != 201 {
			t.Fatalf("hub listing %s: %d %s", name, r.status, r.text)
		}
		return r.json["cid"].(string)
	}
	compat := packCompat(t, raw, publisher)
	cid := list("embodied-pack", "notepad-pack", func(m map[string]any) { m["compat"] = compat })
	// Not joined: a listing that names another pack, another kind, and a mature listing of the same pack.
	list("embodied-pack", "elsewhere", func(m map[string]any) {
		c := packCompat(t, raw, publisher)
		c["merkle_root"] = strings.Repeat("0", 64)
		m["compat"] = c
	})
	list("skill", "a-skill", nil)
	list("embodied-pack", "mature-pack", func(m map[string]any) {
		m["compat"] = compat
		m["labels"] = map[string]any{"contains_scripts": false, "mature": true}
	})

	got := e.call("GET", "/v1/embodied/hub", other, nil)
	data, _ := got.json["data"].([]any)
	if got.status != 200 || len(data) != 1 {
		t.Fatalf("one joined listing expected: %d %s", got.status, got.text)
	}
	row := data[0].(Map)
	pack := row["pack"].(Map)
	if row["cid"] != cid || row["name"] != "notepad-pack" || row["kind"] != "embodied-pack" || pack["id"] != id {
		t.Fatalf("joined row: %v", row)
	}
	if strings.Contains(got.text, "uploader") || strings.Contains(got.text, "mine") {
		t.Fatalf("another key must not see uploader details: %s", got.text)
	}
	before := pack["score"].(float64)
	// Replay votes in the commons move the score the hub page shows.
	for range 3 {
		vote(e, e.userKey(-1), id, "1.0", 3, 0)
	}
	after := e.call("GET", "/v1/embodied/hub?cid="+cid, other, nil).json["data"].([]any)[0].(Map)["pack"].(Map)["score"].(float64)
	if after <= before {
		t.Fatalf("score must rise with good replays: %v -> %v", before, after)
	}
	// The commons list names the hub listing.
	rows := e.call("GET", "/v1/embodied/packs", other, nil)
	if !strings.Contains(rows.text, `"hub":[{"cid":"`+cid+`","name":"notepad-pack","verified":false,"version":"1.0.0"}]`) {
		t.Fatalf("commons row must name the hub listing: %s", rows.text)
	}
	// Filters and refusals.
	if r := e.call("GET", "/v1/embodied/hub?cid=bafkreiadymqrq26nyqbryrn7iw3fhqj35uzqeiksdhwpr454ohrbxpocye", other, nil); r.status != 200 || len(r.json["data"].([]any)) != 0 {
		t.Fatalf("unknown cid: %d %s", r.status, r.text)
	}
	if r := e.call("GET", "/v1/embodied/hub?cid=../x", other, nil); r.status != 400 {
		t.Fatalf("malformed cid: %d", r.status)
	}
}

func TestCommonsHubBridgeHubOff(t *testing.T) {
	e := bridgeEnv(t, false)
	k := e.userKey(-1)
	e.call("POST", "/v1/embodied/packs", k, Map{"pack": rustVector(t), "app_version": "1.0"})
	if r := e.call("GET", "/v1/embodied/hub", k, nil); r.status != 404 {
		t.Fatalf("hub off: %d %s", r.status, r.text)
	}
	if r := e.call("GET", "/v1/embodied/packs", k, nil); r.status != 200 || strings.Contains(r.text, `"hub"`) {
		t.Fatalf("list without hub: %d %s", r.status, r.text)
	}
}
