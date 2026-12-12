package gateway

// runs_test.go -- POST /v1/runs (runs.go): strict request validation, peer choice, the
// re-validation of what a peer returns, the result size bound, the exec modes, cancelling a
// job the gateway no longer waits for, and inputs by reference (records, grant, revocation).

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func sandboxRecord(network string) Map {
	return Map{"version": "0.1.0", "network": network, "limits": Map{"max_wall_s": 600.0, "max_steps": 16.0},
		"platform": samplePlatform()}
}

// sendCapsWith re-sends the fake node's capabilities with extra fields (sandbox, mode, ...).
func (f *fakeNode) sendCapsWith(extra Map) {
	f.t.Helper()
	caps := Map{"peer_id": f.peer, "node_name": "docker-live-node", "cpu_cores": 4, "system_ram_bytes": 16 << 30,
		"devices": []Map{{"index": 0, "vendor": "", "model": "cpu", "vram_total_bytes": 0, "backend": "cpu"}},
		"loaded":  []Map{{"name": "m", "digest": strings.Repeat("a", 64), "vram_bytes": 0}}}
	for k, v := range extra {
		caps[k] = v
	}
	if st, m := f.post("/v1/node/capabilities", f.token, caps); st != 200 {
		f.t.Fatalf("capabilities = %d %v", st, m)
	}
}

func (f *fakeNode) setRunJob(h func(body Map) Map) {
	f.mu.Lock()
	f.runJob = h
	f.mu.Unlock()
}

func (f *fakeNode) runJobs() []Map {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Map{}, f.jobs...)
}

// evidenceFor is what a well-behaved runner returns for body, with zip as the artifact.
func evidenceFor(body Map, zip []byte, stdout string) Map {
	n := len(body["steps"].([]any))
	steps := []any{}
	for i := 0; i < n; i++ {
		steps = append(steps, Map{"index": float64(i), "argv": []any{"true"}, "cwd": "", "exit_code": 0.0, "timed_out": false,
			"duration_ms": 3.0, "stdout": stdout, "stderr": "", "stdout_bytes": float64(len(stdout)), "stderr_bytes": 0.0,
			"truncated": false, "injected": "<script>"})
	}
	ev := Map{"job_id": body["job_id"], "runner_version": "0.1.0", "status": "succeeded",
		"started_at": "2026-11-08T07:00:00.123Z", "duration_ms": 10.0, "steps": steps, "extra_field": "dropped"}
	res := Map{"evidence": ev}
	if zip != nil {
		sum := sha256.Sum256(zip)
		ev["artifact"] = Map{"name": "artifact.zip", "bytes": float64(len(zip)), "sha256": hex.EncodeToString(sum[:]),
			"files": zipListing(zip), "skipped": 0.0, "truncated": false}
		res["artifact_zip_b64"] = base64.StdEncoding.EncodeToString(zip)
	}
	return Map{"ok": true, "result": res}
}

// zipListing is the per-file list an honest runner sends for zip: {path, bytes, sha256} for every
// member, sorted by path, as JSON numbers (float64). Not a zip gives an empty list.
func zipListing(z []byte) []any {
	out := []any{}
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		return out
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		sum := sha256.Sum256(buf.Bytes())
		out = append(out, Map{"path": f.Name, "bytes": float64(buf.Len()), "sha256": hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].(Map)["path"].(string) < out[j].(Map)["path"].(string) })
	return out
}

// zipOf builds a real ZIP archive of files.
func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// zipWith builds an archive with one member whose mode is set explicitly (e.g. a symlink).
func zipWith(t *testing.T, h *zip.FileHeader, mode fs.FileMode, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	h.SetMode(mode)
	w, err := zw.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(content))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// zipRawLonger builds an archive whose stored member holds more bytes than its header's
// uncompressed size, as a hostile peer could (a size lie, the start of a zip bomb).
func zipRawLonger(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{Name: "out/a.txt", Method: zip.Store, UncompressedSize64: 3, CompressedSize64: 10})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("0123456789"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sandboxRunBody(extra Map) Map {
	b := Map{"steps": []any{Map{"argv": []any{"python3", "-c", "print(1)"}}}, "wall_s": 30.0}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

func TestRunConfigValidation(t *testing.T) {
	base := func() Config {
		c := DefaultConfig()
		c.AdminKey, c.EnrollToken = adminKey, enroll
		return c
	}
	c := base()
	if err := c.Validate(); err != nil || c.Exec != "off" {
		t.Fatalf("default must be valid and off: %v %q", err, c.Exec)
	}
	for name, mod := range map[string]func(*Config){
		"unknown mode":         func(c *Config) { c.Exec = "yes" },
		"exec without nodes":   func(c *Config) { c.Exec = "all" },
		"request bound small":  func(c *Config) { c.RunMaxRequestBytes = 1024 },
		"request bound large":  func(c *Config) { c.RunMaxRequestBytes = 33 << 20 },
		"result bound small":   func(c *Config) { c.RunMaxResultBytes = 1024 },
		"result bound large":   func(c *Config) { c.RunMaxResultBytes = 65 << 20 },
		"no concurrent runs":   func(c *Config) { c.RunMaxConcurrent = 0 },
		"too many concurrency": func(c *Config) { c.RunMaxConcurrent = 65 },
	} {
		c := base()
		mod(&c)
		if err := validRunConfig(&c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	get := func(k string) string {
		return map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_EXEC": " Admin "}[k]
	}
	if _, err := ConfigFromEnv(get); err == nil || !strings.Contains(err.Error(), "GATEWAY_NODE_LISTEN") {
		t.Fatalf("GATEWAY_EXEC=admin without node attachment: %v", err)
	}
}

func TestParseRunRequestRefusesHostileInput(t *testing.T) {
	step := func(m Map) Map { return sandboxRunBody(Map{"steps": []any{m}}) }
	file := func(m Map) Map { return sandboxRunBody(Map{"files": []any{m}}) }
	okFile := Map{"name": "a.py", "gzip_b64": "H4sIAAAAAAAA/wMAAAAAAAAAAAA=", "sha256": strings.Repeat("a", 64)}
	cases := map[string]Map{
		"unknown key": sandboxRunBody(Map{"shell": "rm -rf /"}),
		"no steps":    sandboxRunBody(Map{"steps": []any{}}),
		"too many steps": sandboxRunBody(Map{"steps": func() []any {
			l := []any{}
			for i := 0; i < 17; i++ {
				l = append(l, Map{"argv": []any{"true"}})
			}
			return l
		}()}),
		"shell string":         step(Map{"argv": "rm -rf /"}),
		"NUL in argv":          step(Map{"argv": []any{"echo", "a\x00b"}}),
		"empty argv0":          step(Map{"argv": []any{""}}),
		"number in argv":       step(Map{"argv": []any{"echo", 1.0}}),
		"long argv":            step(Map{"argv": []any{"echo", strings.Repeat("x", 4097)}}),
		"unknown step key":     step(Map{"argv": []any{"true"}, "user": "root"}),
		"cwd traversal":        step(Map{"argv": []any{"true"}, "cwd": "../etc"}),
		"cwd absolute":         step(Map{"argv": []any{"true"}, "cwd": "/etc"}),
		"cwd backslash":        step(Map{"argv": []any{"true"}, "cwd": "a\\b"}),
		"cwd newline":          step(Map{"argv": []any{"true"}, "cwd": "a\nb"}),
		"timeout over wall":    step(Map{"argv": []any{"true"}, "timeout_s": 31.0}),
		"wall zero":            sandboxRunBody(Map{"wall_s": 0.0}),
		"wall too long":        sandboxRunBody(Map{"wall_s": 3601.0}),
		"wall fraction":        sandboxRunBody(Map{"wall_s": 1.5}),
		"wall string":          sandboxRunBody(Map{"wall_s": "30"}),
		"stop not bool":        sandboxRunBody(Map{"stop_on_failure": "yes"}),
		"file bad base64":      file(Map{"name": "a", "gzip_b64": "%%%", "sha256": strings.Repeat("a", 64)}),
		"file bad sha":         file(Map{"name": "a", "gzip_b64": "", "sha256": "ABC"}),
		"file traversal":       file(Map{"name": "../a", "gzip_b64": "", "sha256": strings.Repeat("a", 64)}),
		"file extra key":       file(Map{"name": "a", "gzip_b64": "", "sha256": strings.Repeat("a", 64), "mode": "4755"}),
		"file repeats":         sandboxRunBody(Map{"files": []any{okFile, okFile}}),
		"files not a list":     sandboxRunBody(Map{"files": okFile}),
		"env loader":           sandboxRunBody(Map{"env": Map{"LD_PRELOAD": "/tmp/x.so"}}),
		"env reserved":         sandboxRunBody(Map{"env": Map{"PATH": "/tmp"}}),
		"env lowercase":        sandboxRunBody(Map{"env": Map{"path": "/tmp"}}),
		"env NUL":              sandboxRunBody(Map{"env": Map{"A": "x\x00y"}}),
		"env not string":       sandboxRunBody(Map{"env": Map{"A": 1.0}}),
		"collect traversal":    sandboxRunBody(Map{"collect": []any{"../../etc/passwd"}}),
		"collect not string":   sandboxRunBody(Map{"collect": []any{1.0}}),
		"requirements unknown": sandboxRunBody(Map{"requirements": Map{"gpu": "any"}}),
	}
	for name, b := range cases {
		if _, e := parseRunRequest(b); e == nil || e.status != 400 {
			t.Errorf("%s: accepted (%v)", name, e)
		} else if strings.ContainsAny(e.msg, "\n\x00") || strings.Contains(e.msg, "/tmp") || strings.Contains(e.msg, "etc") {
			t.Errorf("%s: error echoes input: %q", name, e.msg)
		}
	}
	// A valid request is normalised: paths cleaned, defaults explicit.
	rr, e := parseRunRequest(sandboxRunBody(Map{"files": []any{okFile}, "env": Map{"MODE": "test"}, "collect": []any{"out/"},
		"steps": []any{Map{"argv": []any{"python3", "a.py"}, "cwd": "src/"}}, "requirements": Map{"languages": []any{"python>=3.12"}}}))
	if e != nil {
		t.Fatal(e)
	}
	st := rr.body["steps"].([]any)[0].(Map)
	if st["cwd"] != "src" || st["timeout_s"] != 30 || rr.body["collect"].([]any)[0] != "out" || rr.wallS != 30 || rr.req == nil {
		t.Fatalf("normalised body = %v", rr.body)
	}
	if rr, _ := parseRunRequest(Map{"steps": []any{Map{"argv": []any{"true"}}}}); rr.wallS != runDefaultWallS {
		t.Fatalf("default wall_s = %d", rr.wallS)
	}
}

func TestParseSandboxCaps(t *testing.T) {
	if s, err := parseSandboxCaps(sandboxRecord("none")); err != nil || s.MaxWallS != 600 || s.Platform == nil {
		t.Fatalf("valid record: %v %+v", err, s)
	}
	if s, err := parseSandboxCaps(nil); s != nil || err != nil {
		t.Fatal("absent record must be nil, nil")
	}
	bad := map[string]func(Map){
		"network present": func(m Map) { m["network"] = "present" },
		"no network":      func(m Map) { delete(m, "network") },
		"bad version":     func(m Map) { m["version"] = "1.0\n" },
		"no limits":       func(m Map) { delete(m, "limits") },
		"zero wall":       func(m Map) { m["limits"] = Map{"max_wall_s": 0.0, "max_steps": 1.0} },
		"bad platform":    func(m Map) { m["platform"] = Map{"capabilities_version": 2.0} },
	}
	for name, mod := range bad {
		m := sandboxRecord("none")
		mod(m)
		if _, err := parseSandboxCaps(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseSandboxCaps("x"); err == nil {
		t.Error("non-object accepted")
	}
	// Inputs by reference need the feature on both sides (runner and node).
	for _, c := range []struct {
		runner, node []any
		want         bool
	}{{nil, nil, false}, {[]any{"inputs_v1"}, nil, false}, {nil, []any{"inputs_v1"}, false},
		{[]any{"inputs_v1"}, []any{"inputs_v1"}, true}, {[]any{"other"}, []any{"inputs_v1"}, false}} {
		m := sandboxRecord("none")
		if c.runner != nil {
			m["features"] = c.runner
		}
		if c.node != nil {
			m["node_features"] = c.node
		}
		if s, err := parseSandboxCaps(m); err != nil || s.Inputs != c.want {
			t.Errorf("features %v / %v: inputs = %v, want %v", c.runner, c.node, s != nil && s.Inputs, c.want)
		}
	}
	// Limits are clamped to the gateway's own ceilings.
	m := sandboxRecord("none")
	m["limits"] = Map{"max_wall_s": 600.0, "max_steps": 16.0, "max_files": 1e9, "max_files_bytes": 1e12}
	if s, _ := parseSandboxCaps(m); s.MaxFiles != runMaxFiles || s.MaxFilesBytes != runMaxUnzipBytes {
		t.Errorf("limits not clamped: %+v", s)
	}
}

// inputsRecord is a sandbox record whose node and runner handle inputs by reference.
func inputsRecord(maxFilesBytes float64) Map {
	m := sandboxRecord("none")
	m["features"], m["node_features"] = []any{"inputs_v1"}, []any{"inputs_v1"}
	m["limits"] = Map{"max_wall_s": 600.0, "max_steps": 16.0, "max_files": 256.0, "max_files_bytes": maxFilesBytes}
	return m
}

func TestParseRunRequestInputs(t *testing.T) {
	id := strings.Repeat("a", 32)
	rr, e := parseRunRequest(sandboxRunBody(Map{"inputs": []any{Map{"name": "data/in.csv", "file_id": id}}}))
	if e != nil || len(rr.inputs) != 1 || rr.inputs[0] != (runInput{name: "data/in.csv", fileID: id}) || rr.nFiles != 1 {
		t.Fatalf("valid inputs: %v %+v", e, rr)
	}
	// The client never supplies size or digest; nothing reaches the body before resolveRunInputs.
	if _, has := rr.body["inputs"]; has {
		t.Fatal("inputs must not be in the body before they are resolved")
	}
	file := Map{"name": "a.txt", "gzip_b64": "", "sha256": strings.Repeat("0", 64)}
	bad := map[string]any{
		"not a list":      "x",
		"not an object":   []any{"x"},
		"extra field":     []any{Map{"name": "a", "file_id": id, "sha256": strings.Repeat("0", 64)}},
		"missing file_id": []any{Map{"name": "a"}},
		"short file_id":   []any{Map{"name": "a", "file_id": "abc"}},
		"upper file_id":   []any{Map{"name": "a", "file_id": strings.Repeat("A", 32)}},
		"traversal":       []any{Map{"name": "../a", "file_id": id}},
		"absolute":        []any{Map{"name": "/etc/passwd", "file_id": id}},
		"empty name":      []any{Map{"name": "", "file_id": id}},
		"repeat":          []any{Map{"name": "a", "file_id": id}, Map{"name": "a", "file_id": id}},
		"too many": func() []any {
			l := []any{}
			for i := 0; i <= runMaxFiles; i++ {
				l = append(l, Map{"name": "f" + strings.Repeat("x", i%5) + string(rune('a'+i%26)), "file_id": id})
			}
			return l
		}(),
	}
	for name, v := range bad {
		if _, e := parseRunRequest(sandboxRunBody(Map{"inputs": v})); e == nil || e.status != 400 {
			t.Errorf("%s: accepted", name)
		}
	}
	// An input may not reuse an inline file's name.
	if _, e := parseRunRequest(sandboxRunBody(Map{"files": []any{file}, "inputs": []any{Map{"name": "a.txt", "file_id": id}}})); e == nil {
		t.Error("input repeating a file name accepted")
	}
}

func TestRunsInputsByReference(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Exec, c.MaxBodyBytes, c.AttachmentDir = "all", 64<<10, t.TempDir()
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
		c.RunProbe = "off"
	})
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	content := []byte("a,b\n1,2\n")
	fid := simpleUpload(t, ae.env, k, "data.csv", content)
	sum := sha256.Sum256(content)
	in := Map{"inputs": []any{Map{"name": "data/in.csv", "file_id": fid}}}

	// A peer whose node or runner does not handle inputs by reference is never chosen.
	f.sendCapsWith(Map{"sandbox": sandboxRecord("none"), "mode": "PUBLIC"})
	r := ae.call("POST", "/v1/runs", k, sandboxRunBody(in))
	eq(t, r.status, 503, r.text)
	if !strings.Contains(r.text, "inputs by reference") {
		t.Fatalf("503 should say why: %s", r.text)
	}
	// Nor one whose runner's input budget is too small.
	f.sendCapsWith(Map{"sandbox": inputsRecord(float64(len(content) - 1)), "mode": "PUBLIC"})
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(in)).status, 503, "budget too small")
	if n := len(f.runJobs()); n != 0 {
		t.Fatalf("%d jobs sent to unsuitable peers", n)
	}

	f.sendCapsWith(Map{"sandbox": inputsRecord(8 << 20), "mode": "PUBLIC"})
	var mu sync.Mutex
	var got []byte
	var grant string
	var gotStatus int
	f.setRunJob(func(b Map) Map {
		g, _ := b["input_grant"].(string)
		// The node downloads the input with the grant from the signed command.
		st, data := f.get("/v1/node/files/"+fid, f.token, g)
		// Without the grant, or with another file id, the download is refused.
		noGrant, _ := f.get("/v1/node/files/"+fid, f.token, "")
		mu.Lock()
		grant, got, gotStatus = g, data, st
		if noGrant != 404 {
			gotStatus = -noGrant
		}
		mu.Unlock()
		return evidenceFor(b, nil, "")
	})
	r = ae.call("POST", "/v1/runs", k, sandboxRunBody(in))
	eq(t, r.status, 200, r.text)
	mu.Lock()
	eq(t, gotStatus, 200, "node download during the run")
	eq(t, string(got), string(content), "downloaded content")
	g := grant
	mu.Unlock()
	jobs := f.runJobs()
	refs, _ := jobs[len(jobs)-1]["inputs"].([]any)
	want := Map{"path": "data/in.csv", "sha256": hex.EncodeToString(sum[:]), "bytes": float64(len(content)), "file_id": fid}
	if len(refs) != 1 || !mapsEqual(refs[0].(Map), want) || !grantTokenRe.MatchString(g) {
		t.Fatalf("signed inputs = %v, grant %q", refs, g)
	}
	// The answer lists the inputs from the gateway's records.
	if l, _ := r.json["inputs"].([]any); len(l) != 1 || l[0].(Map)["sha256"] != want["sha256"] || l[0].(Map)["name"] != "data/in.csv" {
		t.Fatalf("answer inputs = %v", r.json["inputs"])
	}
	// A node that could not download an input (the record changed) gives a 409 with a fixed text.
	f.setRunJob(func(b Map) Map {
		return Map{"ok": false, "error": Map{"code": "aborted", "message": "<b>peer text</b>"}}
	})
	r2 := ae.call("POST", "/v1/runs", k, sandboxRunBody(in))
	eq(t, r2.status, 409, r2.text)
	if strings.Contains(r2.text, "peer text") {
		t.Fatal("peer text passed through")
	}
	// The grant ends with the run.
	if st, _ := f.get("/v1/node/files/"+fid, f.token, g); st != 403 {
		t.Fatalf("grant still valid after the run: %d", st)
	}

	// Another key's record is "not found", and nothing is sent to a peer.
	other := ae.userKey(-1)
	ofid := simpleUpload(t, ae.env, other, "x.txt", []byte("secret"))
	n := len(f.runJobs())
	r = ae.call("POST", "/v1/runs", k, sandboxRunBody(Map{"inputs": []any{Map{"name": "x.txt", "file_id": ofid}}}))
	eq(t, r.status, 404, r.text)
	if strings.Contains(r.text, ofid) {
		t.Fatal("the error must not echo the id")
	}
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(Map{"inputs": []any{Map{"name": "y", "file_id": strings.Repeat("0", 32)}}})).status, 404, "unknown id")
	// A quarantined record is refused.
	store := ae.gw.AttachmentStore
	store.mu.Lock()
	store.items[fid].State = AttachmentQuarantined
	store.mu.Unlock()
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(in)).status, 409, "quarantined input")
	store.mu.Lock()
	store.items[fid].State = AttachmentAvailable
	store.mu.Unlock()
	if len(f.runJobs()) != n {
		t.Fatal("a refused run reached the peer")
	}

	// SECURITY: inputs follow the trust level like inline files: a caller above the peer's level
	// gets no_eligible_node, and no download grant is made for that peer (NIST AC-4, CWE-639).
	ae.gw.attach.wsync.mu.Lock()
	grants := len(ae.gw.attach.wsync.grants)
	ae.gw.attach.wsync.mu.Unlock()
	wantNoEligible(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(in), "X-P2P-Trust", "private"), "inputs, header raised to private")
	ae.gw.attach.wsync.mu.Lock()
	eq(t, len(ae.gw.attach.wsync.grants), grants, "grants after a run refused for its trust level")
	ae.gw.attach.wsync.mu.Unlock()
	if len(f.runJobs()) != n {
		t.Fatal("a run above the peer's trust level reached the peer")
	}
}

// mapsEqual compares two flat JSON objects.
func mapsEqual(a, b Map) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestParseRunResultRevalidatesPeerAnswer(t *testing.T) {
	body := Map{"job_id": "run-1", "steps": []any{Map{}}}
	arc := zipOf(t, map[string]string{"out/a.txt": "hi\n", "out/b.txt": "b"})
	out, got, e := parseRunResult(evidenceFor(body, arc, "hi\n"), "run-1", 1, 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	ev := out["evidence"].(Map)
	if out["verification"] != "self_reported" || ev["extra_field"] != nil || ev["steps"].([]any)[0].(Map)["injected"] != nil {
		t.Fatalf("unknown peer fields must be dropped: %v", out)
	}
	if ev["artifact"].(Map)["bytes"] != int64(len(arc)) || out["artifact_zip_b64"] == "" || string(got) != string(arc) {
		t.Fatalf("artifact = %v", ev["artifact"])
	}
	// The per-file list is rebuilt with the gateway's own types and matches the archive.
	listed := ev["artifact"].(Map)["files"].([]any)
	if len(listed) != 2 || listed[0].(Map)["path"] != "out/a.txt" || listed[0].(Map)["bytes"] != int64(3) ||
		listed[0].(Map)["sha256"] != hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte("hi\n")); return s[:] }()) {
		t.Fatalf("files = %v", listed)
	}
	// An empty archive (nothing collected) is fine.
	empty := zipOf(t, map[string]string{})
	if _, _, e := parseRunResult(evidenceFor(body, empty, ""), "run-1", 1, 1<<20); e != nil {
		t.Fatalf("empty archive refused: %v", e)
	}
	mut := func(f func(r Map)) Map { r := evidenceFor(body, arc, "hi\n"); f(r); return r }
	evOf := func(r Map) Map { return r["result"].(Map)["evidence"].(Map) }
	filesOf := func(r Map) []any { return evOf(r)["artifact"].(Map)["files"].([]any) }
	step0 := func(r Map) Map { return evOf(r)["steps"].([]any)[0].(Map) }
	bad := map[string]Map{
		"other job id":        mut(func(r Map) { evOf(r)["job_id"] = "run-2" }),
		"bad status":          mut(func(r Map) { evOf(r)["status"] = "pwned" }),
		"bad started_at":      mut(func(r Map) { evOf(r)["started_at"] = "yesterday" }),
		"too many steps":      mut(func(r Map) { evOf(r)["steps"] = append(evOf(r)["steps"].([]any), step0(r)) }),
		"wrong index":         mut(func(r Map) { step0(r)["index"] = 3.0 }),
		"exit code range":     mut(func(r Map) { step0(r)["exit_code"] = 999.0 }),
		"stdout too long":     mut(func(r Map) { step0(r)["stdout"] = strings.Repeat("x", runMaxStreamOut+1) }),
		"stdout not utf8":     mut(func(r Map) { step0(r)["stdout"] = "\xff\xfe" }),
		"signal injection":    mut(func(r Map) { step0(r)["signal"] = "killed\nFAKE LOG LINE" }),
		"start_error text":    mut(func(r Map) { step0(r)["start_error"] = "<b>" }),
		"cwd traversal":       mut(func(r Map) { step0(r)["cwd"] = "../.." }),
		"sha mismatch":        mut(func(r Map) { evOf(r)["artifact"].(Map)["sha256"] = strings.Repeat("0", 64) }),
		"size mismatch":       mut(func(r Map) { evOf(r)["artifact"].(Map)["bytes"] = 1.0 }),
		"over result bound":   mut(func(r Map) { evOf(r)["artifact"].(Map)["bytes"] = float64(2 << 20) }),
		"file name traversal": mut(func(r Map) { filesOf(r)[0].(Map)["path"] = "../x" }),
		"listed size lies":    mut(func(r Map) { filesOf(r)[0].(Map)["bytes"] = 99.0 }),
		"listed hash lies":    mut(func(r Map) { filesOf(r)[0].(Map)["sha256"] = strings.Repeat("0", 64) }),
		"member not listed":   mut(func(r Map) { evOf(r)["artifact"].(Map)["files"] = filesOf(r)[:1] }),
		"listed, not a member": mut(func(r Map) {
			evOf(r)["artifact"].(Map)["files"] = append(filesOf(r), Map{"path": "out/zz", "bytes": 0.0, "sha256": strings.Repeat("0", 64)})
		}),
		"duplicate path": mut(func(r Map) {
			fl := filesOf(r)
			evOf(r)["artifact"].(Map)["files"] = []any{fl[0], fl[0]}
		}),
		"unsorted list": mut(func(r Map) {
			fl := filesOf(r)
			evOf(r)["artifact"].(Map)["files"] = []any{fl[1], fl[0]}
		}),
		"old string list":   mut(func(r Map) { evOf(r)["artifact"].(Map)["files"] = []any{"out/a.txt", "out/b.txt"} }),
		"unclean path":      mut(func(r Map) { filesOf(r)[0].(Map)["path"] = "out//a.txt" }),
		"traversing member": evidenceFor(body, zipOf(t, map[string]string{"../evil": "x"}), ""),
		"symlink member":    evidenceFor(body, zipWith(t, &zip.FileHeader{Name: "out/l"}, fs.ModeSymlink|0o777, "/etc/passwd"), ""),
		"directory member":  evidenceFor(body, zipOf(t, map[string]string{"out/": ""}), ""),
		"member over header": func() Map {
			// The list matches the header (3 bytes); the member really holds 10.
			r := evidenceFor(body, zipRawLonger(t), "")
			s := sha256.Sum256([]byte("012"))
			evOf(r)["artifact"].(Map)["files"] = []any{Map{"path": "out/a.txt", "bytes": 3.0, "sha256": hex.EncodeToString(s[:])}}
			return r
		}(),
		"not a zip":         evidenceFor(body, []byte("not a zip at all"), ""),
		"zip not described": mut(func(r Map) { delete(evOf(r), "artifact") }),
		"no evidence":       Map{"ok": true, "result": Map{}},
	}
	for name, r := range bad {
		if _, _, e := parseRunResult(r, "run-1", 1, 1<<20); e == nil || e.status != 502 {
			t.Errorf("%s: accepted (%v)", name, e)
		}
	}
	// Refusals: only allow-listed codes map to a client status; only safe text passes through.
	refusal := func(code, msg string) *apiErr {
		_, _, e := parseRunResult(Map{"ok": false, "error": Map{"code": code, "message": msg}}, "run-1", 1, 1<<20)
		return e
	}
	if e := refusal("invalid_argument", "files[].sha256 does not match"); e.status != 400 || !strings.Contains(e.msg, "sha256") {
		t.Fatalf("invalid_argument = %v", e)
	}
	if e := refusal("invalid_argument", "x\nINJECTED"); e.status != 400 || strings.Contains(e.msg, "INJECTED") {
		t.Fatalf("unsafe message passed through: %v", e)
	}
	if e := refusal("resource_exhausted", "busy"); e.status != 503 {
		t.Fatalf("busy = %v", e)
	}
	if e := refusal("permission_denied", "sandbox_disabled"); e.status != 502 || strings.Contains(e.msg, "sandbox_disabled") {
		t.Fatalf("other codes = %v", e)
	}
}

func TestRunsEndToEnd(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Exec, c.MaxBodyBytes, c.AttachmentDir = "all", 64<<10, t.TempDir()
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000 // this test makes more calls than the default burst
		// Requirements match the self-reported record here; probe_test.go covers probing.
		c.RunProbe = "off"
	})
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)

	// No peer has a sandbox yet.
	r := ae.call("POST", "/v1/runs", k, sandboxRunBody(nil))
	eq(t, r.status, 503, r.text)
	eq(t, ae.call("POST", "/v1/runs", "", sandboxRunBody(nil)).status, 401, "needs a key")
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(Map{"bogus": 1.0})).status, 400, "strict body")

	// A runner with network is never chosen.
	f.sendCapsWith(Map{"sandbox": sandboxRecord("present")})
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(nil)).status, 503, "networked runner refused")

	f.sendCapsWith(Map{"sandbox": sandboxRecord("none"), "mode": "PUBLIC"})
	zip := []byte("PK\x05\x06" + strings.Repeat("\x00", 18))
	// The output is larger than GATEWAY_MAX_BODY_BYTES (64 KiB here): the run result bound applies.
	big := strings.Repeat("y", 100<<10)
	f.setRunJob(func(b Map) Map { return evidenceFor(b, zip, big) })
	r = ae.call("POST", "/v1/runs", k, sandboxRunBody(nil))
	eq(t, r.status, 200, r.text)
	eq(t, r.json["status"], "succeeded", "status")
	eq(t, r.json["verification"], "self_reported", "verification")
	// An empty archive does not pass the registry's type check: it stays inline, with the reason.
	art := r.json["evidence"].(Map)["artifact"].(Map)
	if r.json["artifact_zip_b64"] != base64.StdEncoding.EncodeToString(zip) || r.json["peer"] == "" || art["store_error"] != "type" {
		t.Fatalf("run answer = %.300s", r.text)
	}
	jobs := f.runJobs()
	if len(jobs) != 1 || !strings.HasPrefix(jobs[0]["job_id"].(string), "run-") || jobs[0]["origin"] != "public" || jobs[0]["wall_s"] != 30.0 {
		t.Fatalf("run_job sent = %v", jobs)
	}
	// A real archive goes to the artifact registry, owned by the caller, and is downloadable there.
	realZip := zipOf(t, map[string]string{"out/a.txt": "result\n"})
	f.setRunJob(func(b Map) Map { return evidenceFor(b, realZip, "") })
	r = ae.call("POST", "/v1/runs", k, sandboxRunBody(nil))
	eq(t, r.status, 200, r.text)
	art = r.json["evidence"].(Map)["artifact"].(Map)
	id, _ := art["id"].(string)
	if id == "" || art["download_path"] != "/v1/artifacts/"+id+"/download" || r.json["artifact_zip_b64"] != nil {
		t.Fatalf("stored artifact = %v", art)
	}
	dl := ae.call("GET", "/v1/artifacts/"+id+"/download", k, nil)
	eq(t, dl.status, 200, "artifact download")
	eq(t, dl.text, string(realZip), "artifact bytes")
	l := ae.call("GET", "/v1/jobs/"+r.json["id"].(string)+"/files", k, nil)
	eq(t, l.status, 200, l.text)
	if !strings.Contains(l.text, id) || !strings.Contains(l.text, f.peer) {
		t.Fatalf("job files should list the artifact with the gateway's own peer id: %s", l.text)
	}
	// Another key cannot see it (object-level authorization lives in the registry).
	eq(t, ae.call("GET", "/v1/artifacts/"+id+"/download", ae.userKey(-1), nil).status, 404, "foreign artifact")
	f.setRunJob(func(b Map) Map { return evidenceFor(b, zip, big) })

	// Outside a run the normal body limit applies again.
	st, _ := f.post("/v1/node/command_result", f.token, Map{"command_id": "x", "ok": true, "pad": big})
	eq(t, st, 413, "large result without a run")

	// Requirements against the runner's platform record.
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(Map{"requirements": Map{"languages": []any{"python>=3.12"}}})).status, 200, "met")
	r = ae.call("POST", "/v1/runs", k, sandboxRunBody(Map{"requirements": Map{"languages": []any{"rust"}}}))
	eq(t, r.status, 503, r.text)
	if !strings.Contains(r.text, "rust") {
		t.Fatalf("503 should name the requirements: %s", r.text)
	}

	// A peer that answers for another job is refused.
	f.setRunJob(func(b Map) Map {
		b2 := Map{"job_id": "run-other", "steps": b["steps"]}
		return evidenceFor(b2, nil, "")
	})
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(nil)).status, 502, "foreign evidence")

	// One run at a time per runner.
	release := make(chan struct{})
	var once sync.Once
	f.setRunJob(func(b Map) Map { <-release; return evidenceFor(b, nil, "") })
	first := make(chan resp, 1)
	n0 := len(f.runJobs())
	go func() { first <- ae.call("POST", "/v1/runs", k, sandboxRunBody(nil)) }()
	deadline := time.Now().Add(5 * time.Second)
	for len(f.runJobs()) <= n0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	r = ae.call("POST", "/v1/runs", k, sandboxRunBody(nil))
	once.Do(func() { close(release) })
	eq(t, r.status, 503, r.text)
	if !strings.Contains(r.text, "busy") {
		t.Fatalf("second run: %s", r.text)
	}
	eq(t, (<-first).status, 200, "first run")

	// ADMIN_ONLY peers take admin runs only.
	f.sendCapsWith(Map{"sandbox": sandboxRecord("none"), "mode": "ADMIN_ONLY"})
	f.setRunJob(func(b Map) Map { return evidenceFor(b, nil, "") })
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(nil)).status, 503, "user run on ADMIN_ONLY peer")
	eq(t, ae.call("POST", "/v1/runs", adminKey, sandboxRunBody(nil)).status, 200, "admin run")
	if j := f.runJobs(); j[len(j)-1]["origin"] != "admin" {
		t.Fatalf("admin origin = %v", j[len(j)-1]["origin"])
	}
}

func TestRunsExecModes(t *testing.T) {
	off := setupAttach(t, nil)
	eq(t, off.call("POST", "/v1/runs", adminKey, sandboxRunBody(nil)).status, 404, "off by default")
	adm := setupAttach(t, func(c *Config) { c.Exec = "admin" })
	k := adm.userKey(-1)
	eq(t, adm.call("POST", "/v1/runs", k, sandboxRunBody(nil)).status, 403, "user key in admin mode")
	eq(t, adm.call("POST", "/v1/runs", adminKey, sandboxRunBody(nil)).status, 503, "admin key, no peer")
}

// TestRunsCancelAbandonedJob checks that when the client leaves during a run, the gateway sends
// the peer a signed cancel_run for exactly that job, frees the run slot, and that a run_job still
// waiting in the queue is withdrawn instead (never delivered).
func TestRunsCancelAbandonedJob(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Exec, c.AttachmentDir, c.RunProbe = "all", t.TempDir(), "off"
	})
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	f.sendCapsWith(Map{"sandbox": sandboxRecord("none"), "mode": "PUBLIC"})
	release := make(chan struct{})
	f.setRunJob(func(b Map) Map { <-release; return evidenceFor(b, nil, "") })
	defer close(release)

	// The client gives up after 1 s.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, _ := json.Marshal(sandboxRunBody(nil))
	req, _ := http.NewRequestWithContext(ctx, "POST", ae.srv.URL+"/v1/runs", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+k)
	if res, err := http.DefaultClient.Do(req); err == nil {
		res.Body.Close()
		t.Fatalf("the run should still be going when the client leaves (status %d)", res.StatusCode)
	}
	var jobID string
	waitFor(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.jobs) == 1 && len(f.runCancels) == 1 {
			jobID = f.jobs[0]["job_id"].(string)
			return true
		}
		return false
	}, "cancel_run after the client left")
	f.mu.Lock()
	got := f.runCancels[0]["job_id"]
	f.mu.Unlock()
	// SECURITY: the cancel names only the gateway's own job id for that run (CWE-284).
	if got != jobID || len(f.runCancels[0]) != 1 {
		t.Fatalf("cancel_run = %v, want job_id %s only", f.runCancels[0], jobID)
	}
	// The slot is free again.
	waitFor(t, func() bool {
		ae.gw.attach.mu.Lock()
		defer ae.gw.attach.mu.Unlock()
		return ae.gw.attach.peers[f.peer].runs == 0
	}, "run slot freed")

	// A run_job still in the queue is withdrawn, not cancelled on the peer.
	ae.gw.attach.mu.Lock()
	p := ae.gw.attach.peers[f.peer]
	cid, _, ok := ae.gw.attach.enqueueLocked(p, "run_job", Map{"job_id": "run-queued"}, false)
	if !ok {
		ae.gw.attach.mu.Unlock()
		t.Fatal("enqueue failed")
	}
	ae.gw.attach.abandonRunLocked(f.peer, cid, "run-queued")
	left := len(p.queue)
	ae.gw.attach.mu.Unlock()
	if left != 0 {
		t.Fatalf("queue after withdrawal has %d commands", left)
	}
	time.Sleep(100 * time.Millisecond) // several heartbeats
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.jobs) != 1 || len(f.runCancels) != 1 {
		t.Fatalf("withdrawn job reached the node: jobs %d cancels %d", len(f.jobs), len(f.runCancels))
	}
}

// TestRunsTrustLevels: a run's argv, environment and files are request data, so a run reaches
// only a peer whose node is at or above the caller's level (gateway-trust-levels.md; NIST AC-4):
// a private key, a header raised to private and a peer an admin lowered all get 503
// no_eligible_node with no run_job sent; a header cannot lower the level; a bad header is a 400
// that does not echo the value.
func TestRunsTrustLevels(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Exec = "all"
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
		// The trust filter alone; probe_test.go covers probing (and TestProbeTrustLevels the two together).
		c.RunProbe = "off"
	})
	f := newFakeNode(t, ae)
	f.attach(enroll) // GATEWAY_NODE_TRUST default: trusted
	f.run()
	defer f.shutdown()
	f.sendCapsWith(Map{"sandbox": sandboxRecord("none"), "mode": "PUBLIC"})
	zip := zipOf(t, map[string]string{"out/a.txt": "ok\n"})
	f.setRunJob(func(b Map) Map { return evidenceFor(b, zip, "") })
	k := ae.userKey(-1) // needs trusted (GATEWAY_DEFAULT_MIN_TRUST default)

	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(nil)).status, 200, "trusted key, trusted peer")
	eq(t, len(f.runJobs()), 1, "run_jobs")

	wantNoEligible(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(nil), "X-P2P-Trust", "private"), "header raised to private")
	eq(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(nil), "X-P2P-Trust", "public").status, 200, "header cannot lower")
	for _, bad := range []string{"secret", "PRIVATE", "trusted,public"} {
		r := ae.call("POST", "/v1/runs", k, sandboxRunBody(nil), "X-P2P-Trust", bad)
		eq(t, r.status, 400, "bad header "+bad)
		if strings.Contains(r.text, bad) {
			t.Fatalf("bad header echoed: %s", r.text)
		}
	}
	priv := trustKey(t, ae.env, "private")
	wantNoEligible(t, ae.call("POST", "/v1/runs", priv, sandboxRunBody(nil)), "private key")
	eq(t, len(f.runJobs()), 2, "run_jobs after the refusals")

	// An admin lowers the peer: trusted callers stop reaching it, public callers still do.
	nodes := attachedNodes(ae.gw)
	if len(nodes) != 1 {
		t.Fatalf("attached nodes: %d", len(nodes))
	}
	eq(t, setTrust(ae.env, adminKey, nodes[0].ID, "public").status, 200, "lower")
	wantNoEligible(t, ae.call("POST", "/v1/runs", k, sandboxRunBody(nil)), "trusted key, lowered peer")
	eq(t, len(f.runJobs()), 2, "no run_job to the lowered peer")
	pub := trustKey(t, ae.env, "public")
	eq(t, ae.call("POST", "/v1/runs", pub, sandboxRunBody(nil)).status, 200, "public key, public peer")
	eq(t, len(f.runJobs()), 3, "run_jobs at the end")
}

// TestParseRunRequestProjectInputs: the {project_id, path} form of inputs is checked against an
// allow-list; one run takes its inputs from the caller's own files or from one project, never a mix.
func TestParseRunRequestProjectInputs(t *testing.T) {
	pid, other, fid := strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("a", 32)
	one := func(m Map) *apiErr {
		_, e := parseRunRequest(sandboxRunBody(Map{"inputs": []any{m}}))
		return e
	}
	// Valid: the name defaults to the project path, or is given.
	rr, e := parseRunRequest(sandboxRunBody(Map{"inputs": []any{Map{"project_id": pid, "path": "src/a.txt"}, Map{"project_id": pid, "path": "b.txt", "name": "data/b.txt"}}}))
	if e != nil || len(rr.inputs) != 2 || rr.inputs[0] != (runInput{name: "src/a.txt", projectID: pid, path: "src/a.txt"}) ||
		rr.inputs[1] != (runInput{name: "data/b.txt", projectID: pid, path: "b.txt"}) || rr.nFiles != 2 {
		t.Fatalf("valid project inputs: %v %+v", e, rr)
	}
	bad := map[string]Map{
		"file_id and project_id": {"project_id": pid, "path": "a", "file_id": fid},
		"extra key":              {"project_id": pid, "path": "a", "size": 1},
		"no path":                {"project_id": pid},
		"empty path":             {"project_id": pid, "path": ""},
		"path too long":          {"project_id": pid, "path": strings.Repeat("a", maxWorkspacePathBytes+1)},
		"path not a string":      {"project_id": pid, "path": 7},
		"project id not hex":     {"project_id": "../x", "path": "a"},
		"project id not string":  {"project_id": 7, "path": "a"},
		"name invalid":           {"project_id": pid, "path": "a", "name": "../up"},
		"default name invalid":   {"project_id": pid, "path": "../up"},
		"no name for own file":   {"file_id": fid},
	}
	for what, m := range bad {
		if e := one(m); e == nil || e.status != 400 {
			t.Fatalf("%s accepted: %v", what, e)
		}
	}
	// No mixing of kinds or projects, and no repeated name.
	for what, list := range map[string][]any{
		"own then project": {Map{"name": "x", "file_id": fid}, Map{"project_id": pid, "path": "a"}},
		"project then own": {Map{"project_id": pid, "path": "a"}, Map{"name": "x", "file_id": fid}},
		"two projects":     {Map{"project_id": pid, "path": "a"}, Map{"project_id": other, "path": "b"}},
		"repeated name":    {Map{"project_id": pid, "path": "a"}, Map{"project_id": pid, "path": "b", "name": "a"}},
	} {
		if _, e := parseRunRequest(sandboxRunBody(Map{"inputs": list})); e == nil || e.status != 400 {
			t.Fatalf("%s accepted: %v", what, e)
		}
	}
}

// TestRunsInputsFromProject: a member who can read a project runs a job on its files. The grant
// covers the project's records and the listed ids only; outsiders, unknown projects and paths are
// the same 404; a project record id is not usable as a caller's own file id.
func TestRunsInputsFromProject(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Exec, c.MaxBodyBytes, c.AttachmentDir = "all", 64<<10, t.TempDir()
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
		c.RunProbe = "off"
	})
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	f.sendCapsWith(Map{"sandbox": inputsRecord(8 << 20), "mode": "PUBLIC"})
	owner, _ := projectKey(t, ae.env)
	viewer, viewerID := projectKey(t, ae.env)
	outsider, _ := projectKey(t, ae.env)
	pid := newProject(t, ae.env, owner, "Run inputs")
	mustStatus(t, ae.call("PATCH", "/v1/projects/"+pid, owner, Map{"members": Map{viewerID: "viewer"}}), 200, "member")
	content := []byte("print('hello from the project')\n")
	up := simpleUpload(t, ae.env, owner, "main.py", content)
	mustStatus(t, commitTo(ae.env, owner, pid, 0, Map{"path": "src/main.py", "file_id": up}), 200, "commit")
	secret := simpleUpload(t, ae.env, owner, "secret.txt", []byte("owner's own file\n"))
	sum := sha256.Sum256(content)

	var mu sync.Mutex
	var gotRef Map
	var dl, dlOwn, dlOther int
	var data []byte
	f.setRunJob(func(b Map) Map {
		refs, _ := b["inputs"].([]any)
		g, _ := b["input_grant"].(string)
		mu.Lock()
		defer mu.Unlock()
		if len(refs) == 1 {
			gotRef, _ = refs[0].(Map)
			rid, _ := gotRef["file_id"].(string)
			dl, data = f.get("/v1/node/files/"+rid, f.token, g)
			// The same grant does not open the owner's own upload or any other id (403, not in the grant).
			dlOwn, _ = f.get("/v1/node/files/"+secret, f.token, g)
			dlOther, _ = f.get("/v1/node/files/"+strings.Repeat("d", 32), f.token, g)
		}
		return evidenceFor(b, nil, "")
	})
	run := func(key string, inputs ...any) resp {
		return ae.call("POST", "/v1/runs", key, sandboxRunBody(Map{"inputs": inputs}))
	}

	// The owner runs on a project file; so does a viewer (reading is enough).
	for who, key := range map[string]string{"owner": owner, "viewer": viewer} {
		r := run(key, Map{"project_id": pid, "path": "src/main.py"})
		eq(t, r.status, 200, who+": "+r.text)
		mu.Lock()
		want := Map{"path": "src/main.py", "sha256": hex.EncodeToString(sum[:]), "bytes": float64(len(content))}
		if gotRef["path"] != want["path"] || gotRef["sha256"] != want["sha256"] || gotRef["bytes"] != want["bytes"] {
			t.Fatalf("%s: signed ref %v", who, gotRef)
		}
		if dl != 200 || string(data) != string(content) || dlOwn != 403 || dlOther != 403 {
			t.Fatalf("%s: node downloads: project file %d, owner's own upload %d, other id %d", who, dl, dlOwn, dlOther)
		}
		mu.Unlock()
		l, _ := r.json["inputs"].([]any)
		if len(l) != 1 || l[0].(Map)["project_id"] != pid || l[0].(Map)["path"] != "src/main.py" || l[0].(Map)["name"] != "src/main.py" {
			t.Fatalf("%s: answer inputs %v", who, r.json["inputs"])
		}
	}
	// A different name inside the job.
	r := run(owner, Map{"project_id": pid, "path": "src/main.py", "name": "app/run.py"})
	eq(t, r.status, 200, r.text)
	if l, _ := r.json["inputs"].([]any); len(l) != 1 || l[0].(Map)["name"] != "app/run.py" || l[0].(Map)["path"] != "src/main.py" {
		t.Fatalf("renamed input: %v", r.json["inputs"])
	}
	// Outsider, unknown project and unknown path are the same 404, and no job reaches the node.
	jobs := len(f.runJobs())
	for what, rr := range map[string]resp{
		"outsider":                   run(outsider, Map{"project_id": pid, "path": "src/main.py"}),
		"unknown project":            run(owner, Map{"project_id": strings.Repeat("e", 32), "path": "src/main.py"}),
		"unknown path":               run(owner, Map{"project_id": pid, "path": "src/none.py"}),
		"project record as own file": run(owner, Map{"name": "x", "file_id": gotRef["file_id"]}),
	} {
		if rr.status != 404 || strings.Contains(rr.text, pid) {
			t.Fatalf("%s: %d %s", what, rr.status, rr.text)
		}
	}
	if len(f.runJobs()) != jobs {
		t.Fatal("a refused request reached the node")
	}
	// A mixed request is refused before anything is looked up.
	eq(t, run(owner, Map{"project_id": pid, "path": "src/main.py"}, Map{"name": "y", "file_id": secret}).status, 400, "mixed")
}

// TestRunsOutputsAsArtifacts is the slice D end-to-end check (docs/features/job-artifacts.md): a run whose
// fake node returns several output files gets one artifact per file in the run answer, listed under the job,
// downloadable by the owner only; refused names, types and sizes are skipped with fixed codes.
func TestRunsOutputsAsArtifacts(t *testing.T) {
	ae := setupAttach(t, func(c *Config) {
		c.Exec, c.MaxBodyBytes, c.AttachmentDir = "all", 64<<10, t.TempDir()
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
		c.RunProbe = "off"
	})
	f := newFakeNode(t, ae)
	f.attach(enroll)
	f.run()
	defer f.shutdown()
	k := ae.userKey(-1)
	f.sendCapsWith(Map{"sandbox": sandboxRecord("none"), "mode": "PUBLIC"})

	files := map[string]string{
		"out/a.txt":  "alpha\n",
		"b.txt":      "beta\n",
		"out__a.txt": "collides with out/a.txt after flattening\n",
		"page.html":  "<html>x</html>",
	}
	arc := zipOf(t, files)
	f.setRunJob(func(b Map) Map { return evidenceFor(b, arc, "") })
	r := ae.call("POST", "/v1/runs", k, sandboxRunBody(nil))
	eq(t, r.status, 200, r.text)
	jobID := r.json["id"].(string)
	outs, _ := r.json["outputs"].(Map)
	arts, _ := outs["artifacts"].([]any)
	skipped, _ := outs["artifacts_skipped"].([]any)
	if len(arts) != 2 {
		t.Fatalf("outputs = %s", r.text)
	}
	codes := map[string]int{}
	for _, s := range skipped {
		codes[s.(Map)["code"].(string)]++
	}
	if codes["type_not_allowed"] != 1 || codes["invalid_name"] != 1 {
		t.Fatalf("skipped = %v", skipped)
	}
	for _, a := range arts {
		m := a.(Map)
		id, name := m["id"].(string), m["filename"].(string)
		if name != "b.txt" && name != "out__a.txt" {
			t.Fatalf("filename %q", name)
		}
		// out__a.txt is either the nested file or the literal one (archive order decides); never both.
		content := files["b.txt"]
		if name == "out__a.txt" {
			content = files["out/a.txt"]
			if m["sha256"] == sha256Hex([]byte(files["out__a.txt"])) {
				content = files["out__a.txt"]
			}
		}
		if m["download_url"] != "/v1/artifacts/"+id+"/download" || m["sha256"] != sha256Hex([]byte(content)) || m["bytes"] != float64(len(content)) {
			t.Fatalf("artifact record = %v", m)
		}
		dl := ae.call("GET", m["download_url"].(string), k, nil)
		eq(t, dl.status, 200, "owner download")
		eq(t, dl.text, content, "artifact bytes")
		// Another tenant cannot download it.
		eq(t, ae.call("GET", m["download_url"].(string), ae.userKey(-1), nil).status, 404, "foreign download")
		eq(t, ae.call("GET", m["download_url"].(string), "", nil).status, 401, "no key")
	}
	l := ae.call("GET", "/v1/jobs/"+jobID+"/files", k, nil)
	eq(t, l.status, 200, l.text)
	if !strings.Contains(l.text, "b.txt") || !strings.Contains(l.text, "out__a.txt") {
		t.Fatalf("job files = %s", l.text)
	}
	if o := ae.call("GET", "/v1/jobs/"+jobID+"/files", ae.userKey(-1), nil); o.status != 200 || strings.Contains(o.text, "b.txt") {
		t.Fatalf("foreign job files = %s", o.text)
	}
}

// TestRunOutputsFromZipRefusals covers hostile and oversize members at the helper level.
func TestRunOutputsFromZipRefusals(t *testing.T) {
	e, key := uploadTestEnv(t, func(c *Config) { c.UploadMaxFileBytes = 1 << 10 })
	owner := e.gw.Keys.Authenticate(key).ID
	arc := zipOf(t, map[string]string{"a/b": "x", "a__b": "y", "big.txt": strings.Repeat("z", 2<<10), "ok.txt": "fine"})
	res, err := e.gw.registerJobOutputs(owner, "run-d2", "", "", "", runOutputsFromZip(arc))
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]int{}
	for _, s := range res.Skipped {
		codes[s["code"].(string)]++
	}
	// a/b and a__b flatten to the same name: exactly one is kept (a type check may refuse both, they have no extension).
	if len(res.Artifacts)+len(res.Skipped) != 4 || codes["too_large"] != 1 {
		t.Fatalf("artifacts=%v skipped=%v", res.Artifacts, res.Skipped)
	}
	if runOutputsFromZip([]byte("not a zip")) != nil {
		t.Fatal("garbage archive produced outputs")
	}
}
