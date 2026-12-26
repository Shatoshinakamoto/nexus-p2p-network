package gateway

// node_quantities_test.go -- tests of capabilities with units (OMS-N2): a wrong dimension, an unknown unit, a bare
// number or an unknown name refuses the message and changes nothing; good values are shown and can only lower a claim.
// Security: CWE-1284, CWE-20, CWE-345, CWE-117 (NIST SI-10, AC-6).

import (
	"encoding/json"
	"strings"
	"testing"
)

// quantityCaps is a capabilities message with 24 GiB of video memory, 64 GiB of memory and the given quantities.
func quantityCaps(f *fakeNode, q any) Map {
	c := Map{"peer_id": f.peer, "node_name": "docker-live-node", "cpu_cores": 8, "system_ram_bytes": 64 << 30,
		"devices": []Map{{"index": 0, "vendor": "nvidia", "model": "claimed", "vram_total_bytes": 24 << 30, "backend": "cuda"}},
		"loaded":  []Map{{"name": "m", "digest": strings.Repeat("a", 64), "vram_bytes": 0}}}
	if q != nil {
		c["quantities"] = q
	}
	return c
}

func TestNodeQuantitiesRefused(t *testing.T) {
	ae := setupAttach(t, approvalOn(""))
	f := newFakeNode(t, ae)
	f.attach(enroll)
	for name, c := range map[string]struct {
		q   any
		say string
	}{
		"time as memory":  {Map{"vram": "20ms"}, "quantities.vram must be an amount of data"},
		"size as latency": {Map{"latency": "24GiB"}, "quantities.latency must be a time"},
		"size as speed":   {Map{"bandwidth": "100MB"}, "quantities.bandwidth must be a data rate"},
		"bits":            {Map{"bandwidth": "100Mbit/s"}, "12.5MB/s"},
		"unknown unit":    {Map{"ram": "64gigs"}, "unknown unit"},
		"no unit":         {Map{"vram": "24"}, "with a unit"},
		"bare number":     {Map{"vram": 24}, "must be text with a unit"},
		"negative":        {Map{"ram": "-1GiB"}, "with a unit"},
		"too large":       {Map{"vram": "2000TiB"}, "out of range"},
		"unknown name":    {Map{"vramm": "24GiB"}, "unknown name"},
		"not an object":   {[]string{"24GiB"}, "must be an object"},
		"hostile text":    {Map{"vram": "1GB\n<script>"}, "with a unit"},
	} {
		st, m := f.post("/v1/node/capabilities", f.token, quantityCaps(f, c.q))
		text := strings.ToLower(jsonText(t, m))
		if st != 400 || !strings.Contains(text, strings.ToLower(c.say)) {
			t.Errorf("%s: %d %s, want 400 with %q", name, st, text, c.say)
		}
		if strings.Contains(text, "script") || strings.Contains(text, "gigs") { // SECURITY: never echoed (CWE-117)
			t.Errorf("%s: the answer repeats the node's text: %s", name, text)
		}
	}
	list := ae.call("GET", "/v1/admin/nodes/attached", adminKey, nil)
	if n := list.json["nodes"].([]any)[0].(Map); n["routed"] != false || n["claimed"].(Map)["vram_gb"] != 0.0 {
		t.Fatalf("a refused message left something behind: %v", n)
	}
}

func TestNodeQuantitiesNarrowAndShow(t *testing.T) {
	ae := setupAttach(t, approvalOn(""))
	f := newFakeNode(t, ae)
	f.attach(enroll)
	claimed := func(q any) Map {
		t.Helper()
		if st, m := f.post("/v1/node/capabilities", f.token, quantityCaps(f, q)); st != 200 {
			t.Fatalf("%v: %d %v", q, st, m)
		}
		return ae.call("GET", "/v1/admin/nodes/attached", adminKey, nil).json["nodes"].([]any)[0].(Map)["claimed"].(Map)
	}
	// A node that does not know the field yet stays exactly as before.
	if c := claimed(nil); c["vram_gb"] != 24.0 || c["ram_gb"] != 64.0 || c["quantities"] != nil {
		t.Fatalf("without the field: %v", c)
	}
	c := claimed(Map{"vram": "16GiB", "ram": "68719476736B", "bandwidth": "12.5MB/s", "latency": "20ms"})
	if c["vram_gb"] != 16.0 || c["ram_gb"] != 64.0 {
		t.Fatalf("narrowed: %v", c)
	}
	if q := c["quantities"].(Map); q["bandwidth"] != "12.5MB/s" || q["latency"] != "20ms" || q["vram"] != "16GiB" {
		t.Fatalf("shown: %v", q)
	}
	// SECURITY: a larger number never raises the claim (CWE-345).
	if c := claimed(Map{"vram": "80GiB", "ram": "1TiB"}); c["vram_gb"] != 24.0 || c["ram_gb"] != 64.0 {
		t.Fatalf("raised: %v", c)
	}
}

// jsonText is m as JSON text.
func jsonText(t *testing.T, m Map) string {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
