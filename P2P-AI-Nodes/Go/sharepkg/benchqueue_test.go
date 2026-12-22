// Tests of benchqueue.go against records written by the real Rust `nexus-bench queue` commands.
//
// SECURITY: they assert that Go accepts exactly what Rust signs (CWE-347), that any change to a signed record is
// refused (CWE-345), and that field rules fail closed (CWE-20).
package sharepkg

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type benchQueueVectors struct {
	Jobs []struct {
		Record, CID, Key string
		Hybrid           bool
		PostedAt         int64 `json:"posted_at"`
	}
	Witnesses []struct {
		Record, Key string
		JobCID      string `json:"job_cid"`
		Hybrid      bool
		SeenAt      int64 `json:"seen_at"`
	}
}

func loadBenchQueueVectors(t *testing.T) benchQueueVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/bench-queue-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v benchQueueVectors
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Jobs) != 2 || len(v.Witnesses) != 2 {
		t.Fatalf("vectors: %v", err)
	}
	return v
}

func TestBenchQueueRustVectors(t *testing.T) {
	v := loadBenchQueueVectors(t)
	for i, x := range v.Jobs {
		j, err := VerifyBenchJob([]byte(x.Record), Policy{})
		if err != nil {
			t.Fatalf("job %d refused: %v", i, err)
		}
		if j.CID != x.CID || j.Key != x.Key || j.Hybrid != x.Hybrid || j.PostedAt != x.PostedAt {
			t.Errorf("job %d read as %+v", i, j)
		}
	}
	j, _ := VerifyBenchJob([]byte(v.Jobs[0].Record), Policy{})
	if j.Benchmark != "gsm8k" || j.Tier != "quick" || j.Shards != 2 || j.DiskMB != 2000 || j.RAMMB != 4000 ||
		j.VRAMMB != 0 || j.Modality != "text" || j.VerifyPermille != 200 || j.ListingCID != "" {
		t.Errorf("fields: %+v", j)
	}
	if j2, _ := VerifyBenchJob([]byte(v.Jobs[1].Record), Policy{RequirePQ: true}); j2 == nil || j2.ListingCID == "" || j2.Shards != 256 {
		t.Errorf("hybrid job under the post-quantum rule: %+v", j2)
	}
	if _, err := VerifyBenchJob([]byte(v.Jobs[0].Record), Policy{RequirePQ: true}); err == nil {
		t.Error("an Ed25519-only job passed the post-quantum rule")
	}
	for i, x := range v.Witnesses {
		w, err := VerifyBenchWitness([]byte(x.Record), Policy{})
		if err != nil {
			t.Fatalf("witness %d refused: %v", i, err)
		}
		if w.Key != x.Key || w.JobCID != x.JobCID || w.Hybrid != x.Hybrid || w.SeenAt != x.SeenAt || w.CID != CIDOf([]byte(x.Record)) {
			t.Errorf("witness %d read as %+v", i, w)
		}
	}
	// one kind is never read as the other
	if _, err := VerifyBenchJob([]byte(v.Witnesses[0].Record), Policy{}); err == nil {
		t.Error("a witness was read as a job")
	}
	if _, err := VerifyBenchWitness([]byte(v.Jobs[0].Record), Policy{}); err == nil {
		t.Error("a job was read as a witness")
	}
}

func TestBenchQueueTamper(t *testing.T) {
	v := loadBenchQueueVectors(t)
	job, wit := v.Jobs[0].Record, v.Witnesses[1].Record
	for name, c := range map[string][2]string{
		"more shards":     {`"shards":2`, `"shards":3`},
		"another tier":    {`"tier":"quick"`, `"tier":"full"`},
		"less verify":     {`"verify_permille":200`, `"verify_permille":0`},
		"earlier posting": {`"posted_at":"2026-12-22T08:00:00Z"`, `"posted_at":"2026-12-21T08:00:00Z"`},
		"another model":   {`"model_cid":"bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"`, `"model_cid":"bafkreig447kwxkavdfeoeoxzk6p5qqokhn4iuckhydiqonaukb3j2jk5ry"`},
		"less disk":       {`"disk_mb":2000`, `"disk_mb":1`},
	} {
		changed := strings.Replace(job, c[0], c[1], 1)
		if changed == job {
			t.Fatalf("%s: the vector has no %s", name, c[0])
		}
		if _, err := VerifyBenchJob([]byte(changed), Policy{}); err == nil || err.Error() != "bad_signature" {
			t.Errorf("%s: %v, want bad_signature", name, err)
		}
	}
	changed := strings.Replace(wit, `"seen_at":"2026-12-22T08:00:03Z"`, `"seen_at":"2026-12-22T07:00:03Z"`, 1)
	if _, err := VerifyBenchWitness([]byte(changed), Policy{}); changed == wit || err == nil || err.Error() != "bad_signature" {
		t.Errorf("an earlier witness time: %v", err)
	}
	// field rules fail closed before the signature is looked at
	for name, c := range map[string][3]string{
		"shards 0":        {`"shards":2`, `"shards":0`, "bad_shards"},
		"shards 257":      {`"shards":2`, `"shards":257`, "bad_shards"},
		"tier":            {`"tier":"quick"`, `"tier":"huge"`, "bad_tier"},
		"modality":        {`"modality":"text"`, `"modality":"smell"`, "bad_needs"},
		"negative ram":    {`"ram_mb":4000`, `"ram_mb":-1`, "bad_needs"},
		"permille":        {`"verify_permille":200`, `"verify_permille":1001`, "bad_verify_permille"},
		"30 February":     {`"posted_at":"2026-12-22T08:00:00Z"`, `"posted_at":"2026-02-30T08:00:00Z"`, "bad_posted_at"},
		"benchmark":       {`"benchmark":"gsm8k"`, `"benchmark":"GSM8K"`, "bad_benchmark"},
		"pack":            {`"pack_cid":"bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"`, `"pack_cid":"x"`, "bad_pack_cid"},
		"float":           {`"shards":2`, `"shards":2.0`, ""},
		"format":          {`"format":"nexus-bench-job-v1"`, `"format":"nexus-bench-job-v2"`, "bad_format"},
		"unknown field":   {`"verify_permille":200`, `"verify_permille":200,"zz":1`, "unknown_field"},
		"spaces":          {`"shards":2`, `"shards": 2`, "not_canonical"},
		"duplicate field": {`"shards":2`, `"shards":2,"shards":2`, ""},
	} {
		changed := strings.Replace(job, c[0], c[1], 1)
		_, err := VerifyBenchJob([]byte(changed), Policy{})
		if err == nil || (c[2] != "" && err.Error() != c[2]) {
			t.Errorf("%s: %v, want %s", name, err, c[2])
		}
	}
	if _, err := VerifyBenchJob([]byte(strings.Repeat(" ", MaxBenchQueueRecord+1)), Policy{}); err == nil || err.Error() != "too_big" {
		t.Errorf("too long: %v", err)
	}
	unsigned := job[:strings.Index(job, `,"sig":`)] + job[strings.LastIndex(job, "}"):]
	if _, err := VerifyBenchJob([]byte(unsigned), Policy{}); err == nil {
		t.Error("an unsigned job was accepted")
	}
}

func TestBenchWitnessSign(t *testing.T) {
	v := loadBenchQueueVectors(t)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	key := ed25519.NewKeyFromSeed(seed)
	obj := map[string]any{"format": BenchWitnessFormat, "job_cid": v.Jobs[0].CID, "seen_at": "2026-12-22T08:00:09Z"}
	raw, err := SignRecord(obj, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	w, err := VerifyBenchWitness(raw, Policy{})
	if err != nil || w.Key != hex.EncodeToString(key.Public().(ed25519.PublicKey)) || w.JobCID != v.Jobs[0].CID || w.SeenAt != 1797926409 {
		t.Fatalf("own witness: %+v %v", w, err)
	}
	if _, has := obj["sig"]; has {
		t.Error("SignRecord changed the caller's object")
	}
	for name, bad := range map[string]map[string]any{
		"not a CID":  {"format": BenchWitnessFormat, "job_cid": "x", "seen_at": "2026-12-22T08:00:09Z"},
		"bad time":   {"format": BenchWitnessFormat, "job_cid": v.Jobs[0].CID, "seen_at": "yesterday"},
		"extra":      {"format": BenchWitnessFormat, "job_cid": v.Jobs[0].CID, "seen_at": "2026-12-22T08:00:09Z", "note": "x"},
		"job format": {"format": BenchJobFormat, "job_cid": v.Jobs[0].CID, "seen_at": "2026-12-22T08:00:09Z"},
	} {
		if _, err := SignRecord(bad, key, 0); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}
