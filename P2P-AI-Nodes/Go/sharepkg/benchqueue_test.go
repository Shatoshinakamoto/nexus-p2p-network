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

// ---- claims (NBS-36) ----

type benchClaimVectors struct {
	JobCID string `json:"job_cid"`
	Claims []struct {
		Name, Record, Role string
		// The signer's public key. The field is not called "key": secret scanners flag that word beside a long
		// hex value, and a public key is not a secret.
		Key    string `json:"signer"`
		Shard  int64
		Hybrid bool
	}
	Ranks map[string]string
	Cases []struct {
		Note, Role, Now string
		Shard           int64
		Admitted        []string
		Exclude         []string
		ResultCID       *string `json:"result_cid"`
		Winner, Rank    *string
	}
}

// TestBenchClaimRustVectors: Go reads the claims Rust signed, computes the same ranks and names the same winner as
// the real `nexus-bench queue winner` in all 14 cases.
func TestBenchClaimRustVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/bench-claim-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v benchClaimVectors
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Claims) != 9 || len(v.Cases) != 14 || len(v.Ranks) != 5 {
		t.Fatalf("vectors: %v", err)
	}
	var claims []*BenchClaim
	for _, x := range v.Claims {
		c, err := VerifyBenchClaim([]byte(x.Record), Policy{})
		if err != nil {
			t.Fatalf("claim %s refused: %v", x.Name, err)
		}
		if c.Key != x.Key || c.Shard != x.Shard || c.Role != x.Role || c.Hybrid != x.Hybrid || c.JobCID != v.JobCID {
			t.Errorf("claim %s read as %+v", x.Name, c)
		}
		// SECURITY: only the vector "c-d-for-a" names another key than its signer (CWE-347).
		if (c.Key != c.NodeKey) != (x.Name == "c-d-for-a") {
			t.Errorf("claim %s: signer %s, node key %s", x.Name, c.Key, c.NodeKey)
		}
		claims = append(claims, c)
	}
	for key, rank := range v.Ranks {
		if got := BenchClaimRank(v.JobCID, 0, "primary", key); got != rank {
			t.Errorf("rank of %s: %s, Rust says %s", key, got, rank)
		}
	}
	for _, k := range v.Cases {
		now, ok := benchUnix(k.Now)
		if !ok {
			t.Fatalf("case %q: bad time", k.Note)
		}
		q := BenchClaimQuery{JobCID: v.JobCID, Shard: k.Shard, Role: k.Role, Now: now, Exclude: k.Exclude, Admitted: k.Admitted}
		if k.ResultCID != nil {
			q.ResultCID = *k.ResultCID
		}
		w := BenchClaimWinner(claims, q)
		switch {
		case k.Winner == nil && w != nil:
			t.Errorf("case %q: Go names %s, Rust names nobody", k.Note, w.NodeKey)
		case k.Winner != nil && (w == nil || w.NodeKey != *k.Winner):
			t.Errorf("case %q: Rust names %s, Go %+v", k.Note, *k.Winner, w)
		case w != nil && BenchClaimRank(v.JobCID, k.Shard, k.Role, w.NodeKey) != *k.Rank:
			t.Errorf("case %q: rank differs", k.Note)
		}
	}
	// the order of the claims never matters
	rev := make([]*BenchClaim, len(claims))
	for i, c := range claims {
		rev[len(claims)-1-i] = c
	}
	now, _ := benchUnix("2026-12-22T12:10:00Z")
	q := BenchClaimQuery{JobCID: v.JobCID, Role: "primary", Now: now}
	if a, b := BenchClaimWinner(claims, q), BenchClaimWinner(rev, q); a == nil || b == nil || a.CID != b.CID {
		t.Error("the winner depends on the order of the claims")
	}
	// SECURITY: without a claim for the role and the result under check, nobody wins (benchpart_test.go tests draws).
	q.Role = "verify"
	if BenchClaimWinner(claims, q) != nil {
		t.Error("a verify role had a winner")
	}
	if _, err := VerifyBenchJob([]byte(v.Claims[0].Record), Policy{}); err == nil {
		t.Error("a claim was read as a job")
	}
	if _, err := VerifyBenchClaim([]byte(v.Claims[0].Record), Policy{RequirePQ: true}); err == nil {
		t.Error("an Ed25519-only claim passed the post-quantum rule")
	}
}

// TestBenchClaimSignAndRules: SignRecord writes a claim Go verifies, and each field rule fails closed.
func TestBenchClaimSignAndRules(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	key := ed25519.NewKeyFromSeed(seed)
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	job := "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
	base := func() map[string]any {
		return map[string]any{"format": BenchClaimFormat, "job_cid": job, "shard": int64(3), "role": "primary",
			"node_key": pub, "claimed_at": "2026-12-22T12:00:00Z", "expires_at": "2026-12-22T12:20:00Z"}
	}
	b, err := SignRecord(base(), key, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err := VerifyBenchClaim(b, Policy{})
	if err != nil || c.Key != pub || c.NodeKey != pub || c.Shard != 3 || c.ExpiresAt-c.ClaimedAt != 1200 {
		t.Fatalf("own claim: %+v %v", c, err)
	}
	if _, err := VerifyBenchClaim([]byte(strings.Replace(string(b), `"shard":3`, `"shard":4`, 1)), Policy{}); err == nil {
		t.Error("a changed claim verified")
	}
	bad := map[string]func(m map[string]any){
		"bad_shard":      func(m map[string]any) { m["shard"] = int64(256) },
		"bad_role":       func(m map[string]any) { m["role"] = "owner" },
		"bad_node_key":   func(m map[string]any) { m["node_key"] = strings.ToUpper(pub) },
		"bad_time":       func(m map[string]any) { m["claimed_at"] = "2026-02-30T00:00:00Z" },
		"bad_expiry":     func(m map[string]any) { m["expires_at"] = "2026-12-22T13:00:01Z" },
		"bad_job_cid":    func(m map[string]any) { m["job_cid"] = "x" },
		"bad_result_cid": func(m map[string]any) { m["result_cid"] = job },
		"bad_ticket":     func(m map[string]any) { m["ticket"] = strings.Repeat("a", 128) },
	}
	for want, change := range bad {
		m := base()
		change(m)
		if _, err := SignRecord(m, key, 0); err == nil || err.Error() != want {
			t.Errorf("%s: got %v", want, err)
		}
	}
	m := base()
	m["expires_at"] = "2026-12-22T12:00:00Z" // not after the start
	if _, err := SignRecord(m, key, 0); err == nil || err.Error() != "bad_expiry" {
		t.Errorf("empty life: %v", err)
	}
	m = base()
	m["role"], m["result_cid"] = "tiebreak", job
	if _, err := SignRecord(m, key, 0); err != nil {
		t.Errorf("tiebreak claim refused: %v", err)
	}
}
