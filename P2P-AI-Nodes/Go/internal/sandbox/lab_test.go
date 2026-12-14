package sandbox

// lab_test.go -- offline lab mode (ADR-063): spec parsing, lab-only service, attestation signing
// and verification, and the canary gate around a job (with a fake probe; the real probe set is
// exercised by lab_linux_test.go and the lab e2e script).

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func testLab(t *testing.T, ok bool) *Lab {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	return &Lab{Key: priv, Engines: []string{"native"}, Profile: "p",
		Probe: func([]int) CanaryReport { return CanaryReport{OK: ok, Canary: []Canary{{Name: "x", OK: ok}}} }}
}

func TestParseLabSpec(t *testing.T) {
	if l, err := parseLabSpec(map[string]any{"engine": "native"}); err != nil || l.Engine != "native" {
		t.Fatalf("native: %v %v", l, err)
	}
	for _, bad := range []any{"x", map[string]any{"engine": "nmap"}, map[string]any{"engine": "native", "url": "http://e"}, map[string]any{}} {
		if _, err := parseLabSpec(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	// A session can never be a lab.
	if _, err := ParseSession(map[string]any{"session_id": "s1", "lab": map[string]any{"engine": "native"}}, Limits{MaxSessionS: 600, MaxWallS: 60}); err == nil {
		t.Fatal("session lab accepted")
	}
}

func TestCheckLabJob(t *testing.T) {
	plain := &Server{}
	lab := &Server{Lab: testLab(t, true)}
	labJob := &Job{Lab: &LabSpec{Engine: "native"}, Steps: []Step{{Argv: []string{"p2plab", "run"}}}}
	if c, _ := plain.checkLabJob(labJob); c == "" {
		t.Fatal("ordinary runner took a lab")
	}
	if c, _ := plain.checkLabJob(&Job{}); c != "" {
		t.Fatal("ordinary runner refused an ordinary job")
	}
	if c, _ := lab.checkLabJob(&Job{Steps: []Step{{Argv: []string{"sh"}}}}); c == "" {
		t.Fatal("lab runner took an ordinary job")
	}
	if c, _ := lab.checkLabJob(labJob); c != "" {
		t.Fatalf("lab job refused: %s", c)
	}
	bad := &Job{Lab: &LabSpec{Engine: "native"}, Steps: []Step{{Argv: []string{"p2plab"}}, {Argv: []string{"curl", "http://x"}}}}
	if c, _ := lab.checkLabJob(bad); c != "invalid_argument" {
		t.Fatal("lab ran a step other than the driver")
	}
	if c, _ := lab.checkLabJob(&Job{Lab: &LabSpec{Engine: "artex"}, Steps: labJob.Steps}); c == "" {
		t.Fatal("engine the image lacks was accepted")
	}
	if c, _ := lab.checkLabJob(&Job{Lab: labJob.Lab, Steps: labJob.Steps, Workspace: &WorkspaceRef{}}); c == "" {
		t.Fatal("lab with a project copy accepted")
	}
}

func TestRunLabAttestation(t *testing.T) {
	s := &Server{Lab: testLab(t, true)}
	job := &Job{JobID: "j1", Lab: &LabSpec{Engine: "native"}, Env: map[string]string{"P2P_LAB_INFER_SOCKET": "/evil"},
		Inputs: []InputRef{{SHA256: strings.Repeat("a", 64)}}}
	ev, att, code, err := s.runLab(job, func() (*Evidence, error) { return &Evidence{JobID: "j1", Status: "succeeded"}, nil })
	if err != nil || code != "" || ev == nil {
		t.Fatalf("runLab: %v %s", err, code)
	}
	if _, set := job.Env["P2P_LAB_INFER_SOCKET"]; set {
		t.Fatal("job-set broker path kept")
	}
	a, err := VerifyAttestation(s.Lab.PublicKeyHex(), att)
	if err != nil || a.JobID != "j1" || !a.PreOK || !a.PostOK || len(a.Inputs) != 1 || a.Status != "succeeded" {
		t.Fatalf("verify: %v %+v", err, a)
	}
	// Any change to the record breaks the signature.
	att["record_b64"] = att["record_b64"].(string)[:8] + "A" + att["record_b64"].(string)[9:]
	if _, err := VerifyAttestation(s.Lab.PublicKeyHex(), att); err == nil {
		t.Fatal("tampered attestation verified")
	}
	_, other, _ := ed25519.GenerateKey(nil)
	att2 := (&Lab{Key: other}).Sign(*a)
	if _, err := VerifyAttestation(s.Lab.PublicKeyHex(), att2); err == nil {
		t.Fatal("other key verified")
	}
}

func TestRunLabCanaryFailure(t *testing.T) {
	l := testLab(t, true)
	s := &Server{Lab: l}
	calls := 0
	l.Probe = func([]int) CanaryReport {
		calls++
		return CanaryReport{OK: calls == 1} // pre passes, post fails
	}
	ran := false
	ev, att, code, _ := s.runLab(&Job{JobID: "j", Lab: &LabSpec{Engine: "native"}, Env: map[string]string{}},
		func() (*Evidence, error) { ran = true; return &Evidence{Status: "succeeded"}, nil })
	if !ran || ev != nil || att != nil || code != "lab_egress_detected" || !l.Refused() {
		t.Fatalf("post-flight failure not handled: ran=%v ev=%v code=%s refused=%v", ran, ev, code, l.Refused())
	}
	if c, _ := s.checkLabJob(&Job{Lab: &LabSpec{Engine: "native"}}); c == "" {
		t.Fatal("refused runner still takes labs")
	}
	// Pre-flight failure: the job never runs.
	l2 := testLab(t, false)
	ran = false
	_, _, code, _ = (&Server{Lab: l2}).runLab(&Job{JobID: "j", Lab: &LabSpec{Engine: "native"}, Env: map[string]string{}},
		func() (*Evidence, error) { ran = true; return nil, errors.New("x") })
	if ran || code != "lab_egress_detected" {
		t.Fatal("job ran after a failed pre-flight")
	}
}

func TestLabInfoArtexMode(t *testing.T) {
	// No artex engine: no artex_mode in the advert.
	l := testLab(t, true)
	if _, ok := l.Info()["artex_mode"]; ok {
		t.Fatal("artex_mode reported without the artex engine")
	}
	// With the artex engine and a mode: the mode is advertised (so it is attestable and visible).
	l.Engines = []string{"native", "artex"}
	l.ArtexMode = "static"
	if l.Info()["artex_mode"] != "static" {
		t.Fatalf("artex_mode not advertised: %v", l.Info()["artex_mode"])
	}
}

func TestRunLabSetsArtexModeFromRunner(t *testing.T) {
	// The runner's mode is written into the job env for the artex engine, and never for another.
	l := testLab(t, true)
	l.Engines = []string{"native", "artex"}
	l.ArtexMode = "dynamic"
	s := &Server{Lab: l}
	// artex job: the runner's mode is injected.
	job := &Job{JobID: "j", Lab: &LabSpec{Engine: "artex"}, Env: map[string]string{"P2P_LAB_ARTEX_MODE": "static"}}
	if _, _, code, err := s.runLab(job, func() (*Evidence, error) { return &Evidence{Status: "succeeded"}, nil }); err != nil || code != "" {
		t.Fatalf("runLab artex: %v %s", err, code)
	}
	if job.Env["P2P_LAB_ARTEX_MODE"] != "dynamic" {
		t.Fatalf("runner mode did not override the job: %q", job.Env["P2P_LAB_ARTEX_MODE"])
	}
	// native job: any job-set mode is cleared (the name is not reserved for other engines).
	njob := &Job{JobID: "j2", Lab: &LabSpec{Engine: "native"}, Env: map[string]string{"P2P_LAB_ARTEX_MODE": "static"}}
	if _, _, _, err := s.runLab(njob, func() (*Evidence, error) { return &Evidence{Status: "succeeded"}, nil }); err != nil {
		t.Fatalf("runLab native: %v", err)
	}
	if _, set := njob.Env["P2P_LAB_ARTEX_MODE"]; set {
		t.Fatal("artex mode kept on a native job")
	}
}

func TestParseCanaryPorts(t *testing.T) {
	if p, err := ParseCanaryPorts("11434, 8080"); err != nil || len(p) != 2 {
		t.Fatalf("%v %v", p, err)
	}
	for _, bad := range []string{"0", "65536", "80x", "1,2,a"} {
		if _, err := ParseCanaryPorts(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
