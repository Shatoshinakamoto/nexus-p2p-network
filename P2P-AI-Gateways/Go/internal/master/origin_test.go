package master

import "testing"

func TestFedOriginAndNodeServesOrigin(t *testing.T) {
	if got := FedOrigin(true, true, "master", "public_network"); got != "master" {
		t.Fatalf("expected master, got %q", got)
	}
	if got := FedOrigin(false, true, "master", "public_network"); got != "public_network" {
		t.Fatalf("expected public_network, got %q", got)
	}
	if got := FedOrigin(false, false, "master", "public_network"); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
	if !NodeServesOrigin("", "public_network", "master", false, false) {
		t.Fatal("expected empty origin allowed")
	}
	if NodeServesOrigin("public_network", "public_network", "master", false, true) {
		t.Fatal("expected public refused when opted out")
	}
	if !NodeServesOrigin("master", "public_network", "master", false, true) {
		t.Fatal("expected master allowed when opted in")
	}
	if NodeServesOrigin("unknown", "public_network", "master", true, true) {
		t.Fatal("expected unknown origin denied")
	}
}
