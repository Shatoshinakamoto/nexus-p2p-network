package node

// quantities_test.go -- tests of the `quantities` capability and its two config values (OMS-N2): what is sent, and that
// a wrong unit stops the node at start (CWE-1284, CWE-636, NIST SI-10). Constants only, no network.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/quantity"
)

func linkConfig(bandwidth, latency string) (Config, error) {
	return ParseConfig(fmt.Appendf(nil, `{"node_name":"n","gateway_url":"http://g","gateway_id":"g","gateway_public_key_hex":%q,"link_bandwidth":%q,"link_latency":%q}`,
		strings.Repeat("ab", 32), bandwidth, latency))
}

func TestLinkConfig(t *testing.T) {
	for _, ok := range [][2]string{{"", ""}, {"12.5MB/s", "20ms"}, {"1GB/s", "0.2s"}} {
		c, err := linkConfig(ok[0], ok[1])
		if err != nil || c.LinkBandwidth != ok[0] || c.LinkLatency != ok[1] {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][3]string{{"100Mbit/s", "", "link_bandwidth"}, {"100MB", "", "link_bandwidth"}, {"100", "", "link_bandwidth"},
		{"0B/s", "", "link_bandwidth"}, {"9999TB/s", "", "link_bandwidth"}, {"", "20", "link_latency"}, {"", "24GiB", "link_latency"}, {"", "2min", "link_latency"}} {
		if _, err := linkConfig(bad[0], bad[1]); err == nil || !strings.Contains(err.Error(), bad[2]) {
			t.Errorf("%v: %v, want an error about %s", bad, err, bad[2])
		}
	}
}

func TestQuantitiesWire(t *testing.T) {
	n := &Node{Cfg: Config{LinkBandwidth: "12.5MB/s"}, HW: Hardware{RAMGB: 64, GPUs: []GPU{{VRAMGB: 8}, {VRAMGB: 24}}}}
	q := n.quantitiesWire()
	if q["vram"] != "25769803776B" || q["ram"] != "68719476736B" || q["bandwidth"] != "12.5MB/s" || len(q) != 3 {
		t.Fatalf("wire %v", q)
	}
	for name, d := range map[string]quantity.Dim{"vram": quantity.Data, "ram": quantity.Data, "bandwidth": quantity.Rate} {
		if _, err := quantity.Parse(q[name].(string), d); err != nil { // what is sent must be what the gateway accepts
			t.Errorf("%s: %v", name, err)
		}
	}
	if q := (&Node{HW: Hardware{RAMGB: -1}}).quantitiesWire(); q["vram"] != "0B" || q["ram"] != "0B" {
		t.Fatalf("empty hardware: %v", q)
	}
}
