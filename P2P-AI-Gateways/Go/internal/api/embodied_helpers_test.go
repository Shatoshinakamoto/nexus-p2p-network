package api

import "testing"

func TestIsEmbodiedRoute(t *testing.T) {
	for _, yes := range []string{
		"/v1/embodied/packs",
		"/v1/embodied/packs/pk_123/replays",
		"/v1/embodied/warnings",
		"/v1/embodied/gaps",
		"/v1/embodied/gaps/board",
		"/v1/embodied/consensus",
		"/v1/embodied/hub",
	} {
		if !IsEmbodiedRoute(yes) {
			t.Fatalf("expected true for %q", yes)
		}
	}
	for _, no := range []string{"/v1/embodied", "/v1/embodied/other", "/v1/models"} {
		if IsEmbodiedRoute(no) {
			t.Fatalf("expected false for %q", no)
		}
	}
}
