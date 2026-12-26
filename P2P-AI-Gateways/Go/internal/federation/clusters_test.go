package federation

import (
	"testing"
	"time"
)

func TestMonitorRouteHubKindAndClusters(t *testing.T) {
	if !MonitorRoute("GET", "/v1/admin/federation/hub") || MonitorRoute("POST", "/v1/admin/federation/hub") || MonitorRoute("GET", "/v1/chat/completions") {
		t.Fatal("MonitorRoute allow-list mismatch")
	}
	if HubKind("p2p-gateway-go/1.0") != "go" || HubKind("p2p-decentralized-gateway/2.0") != "decentralized" || HubKind("other") != "unknown" {
		t.Fatal("HubKind mismatch")
	}
	var rel HubRel
	now := time.Unix(1_700_000_000, 0)
	if v := rel.Value(now); v != 0.5 {
		t.Fatalf("empty reliability=%v, want 0.5", v)
	}
	rel.Add(now, true)
	rel.Add(now, true)
	if v := rel.Value(now); v != 0.75 {
		t.Fatalf("reliability after 2 ok=%v, want 0.75", v)
	}
	if v := rel.Value(now.Add(25 * time.Hour)); v != 0.5 {
		t.Fatalf("expired reliability=%v, want 0.5", v)
	}
	c := HubCluster{Name: "eu-west-1", Label: "EU West", CreatedAt: 1, CreatedBy: "admin"}
	if got, ok := ValidClusters([]HubCluster{c}); !ok || len(got) != 1 {
		t.Fatalf("ValidClusters rejected valid entry: %v %v", got, ok)
	}
	if _, ok := ValidClusters([]HubCluster{c, c}); ok {
		t.Fatal("ValidClusters accepted duplicate")
	}
	if _, ok := ValidClusters([]HubCluster{{Name: "BAD NAME"}}); ok {
		t.Fatal("ValidClusters accepted invalid name")
	}
}
