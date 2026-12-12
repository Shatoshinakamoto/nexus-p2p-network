// job_artifacts_test.go: slice D tests (job outputs as artifacts): registration with SHA-256,
// oversize, hostile names, project ACL and cross-tenant refusal.
package gateway

import (
	"bytes"
	"testing"
)

func TestRegisterJobOutputs(t *testing.T) {
	e, key := uploadTestEnv(t, func(c *Config) { c.UploadMaxFileBytes = 1 << 10 })
	owner := e.gw.Keys.Authenticate(key).ID
	good := []byte("result\n")
	res, err := e.gw.registerJobOutputs(owner, "job-d1", "", "", "m", []JobOutput{
		{Name: "ok.txt", Data: good},
		{Name: "../evil.txt", Data: good},
		{Name: `..\evil.txt`, Data: good},
		{Name: "a/b.txt", Data: good},
		{Name: "C:x.txt", Data: good},
		{Name: "nul\x00.txt", Data: good},
		{Name: "big.txt", Data: bytes.Repeat([]byte("a"), 1<<10+1)},
		{Name: "run.html", Data: []byte("<html>")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Artifacts) != 1 || res.Artifacts[0]["sha256"] != sha256Hex(good) || res.Artifacts[0]["bytes"] != int64(len(good)) {
		t.Fatalf("artifacts: %v", res.Artifacts)
	}
	codes := map[string]int{}
	for _, s := range res.Skipped {
		codes[s["code"].(string)]++
	}
	if codes["invalid_name"] != 5 || codes["too_large"] != 1 || codes["type_not_allowed"] != 1 {
		t.Fatalf("skipped: %v", res.Skipped)
	}
	if m := res.Map(); m["artifacts"] == nil || m["artifacts_skipped"] == nil {
		t.Fatalf("map: %v", m)
	}
	// The job record's artifact is served to the owner and only the owner.
	id := res.Artifacts[0]["id"].(string)
	if r := e.call("GET", "/v1/artifacts/"+id+"/download", key, nil); r.status != 200 || r.text != string(good) {
		t.Fatalf("owner download: %d", r.status)
	}
	other := e.userKey(-1)
	if r := e.call("GET", "/v1/artifacts/"+id+"/download", other, nil); r.status != 404 {
		t.Fatalf("cross-tenant download: %d", r.status)
	}
	if r := e.call("GET", "/v1/jobs/job-d1/files", other, nil); r.status != 200 || len(r.json["data"].([]any)) != 0 {
		t.Fatalf("cross-tenant list: %s", r.text)
	}
}

func TestRegisterJobOutputsLimitsAndACL(t *testing.T) {
	e, key := uploadTestEnv(t, nil)
	owner := e.gw.Keys.Authenticate(key).ID
	if _, err := e.gw.registerJobOutputs(owner, "../x", "", "", "", nil); err == nil {
		t.Fatal("bad job id accepted")
	}
	outs := make([]JobOutput, jobOutputMaxCount+2)
	for i := range outs {
		outs[i] = JobOutput{Name: "f" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".txt", Data: []byte("x")}
	}
	res, err := e.gw.registerJobOutputs(owner, "job-d2", "", "", "", outs)
	if err != nil || len(res.Artifacts) != jobOutputMaxCount || len(res.Skipped) != 2 || res.Skipped[0]["code"] != "artifact_limit" {
		t.Fatalf("count cap: %v %d %v", err, len(res.Artifacts), res.Skipped)
	}
	// Project ACL: a key with no access to the project stores nothing.
	other := e.userKey(-1)
	otherID := e.gw.Keys.Authenticate(other).ID
	p, err := e.gw.projects.Create(owner, "p", "")
	if err != nil {
		t.Fatal(err)
	}
	one := []JobOutput{{Name: "o.txt", Data: []byte("o")}}
	if _, err := e.gw.registerJobOutputs(otherID, "job-d3", p.ID, "", "", one); err == nil {
		t.Fatal("outsider stored into a project job")
	}
	if got := e.gw.AttachmentStore.ListArtifacts(otherID, "job-d3"); len(got) != 0 {
		t.Fatalf("stored: %v", got)
	}
	if res, err := e.gw.registerJobOutputs(owner, "job-d3", p.ID, "", "", one); err != nil || len(res.Artifacts) != 1 {
		t.Fatalf("owner: %v %v", err, res)
	}
}
