package gateway

// bench_uncertainty_test.go -- tests of value(se) (OMS-N3): known standard errors, rounding, sizes that overflow
// int64, too few values, which re-runs count as repeats, and the fields in the API answer.
// Security: CWE-190, CWE-369, CWE-345, CWE-79 (NIST SI-10, SI-11).

import (
	"math"
	"math/big"
	"math/rand/v2"
	"strings"
	"testing"
)

func seOf(values []int64) (int64, bool) {
	sum, sq := new(big.Int), new(big.Int)
	for _, v := range values {
		b := big.NewInt(v)
		sum.Add(sum, b)
		sq.Add(sq, new(big.Int).Mul(b, b))
	}
	return seMicro(int64(len(values)), sum, sq)
}

func TestSEMicro(t *testing.T) {
	// Two values a apart have the standard error a/2; equal values have 0; one value has none.
	if se, ok := seOf([]int64{0, 1_000_000}); !ok || se != 500_000 {
		t.Fatalf("two values: %d %v", se, ok)
	}
	if se, ok := seOf([]int64{7, 7, 7}); !ok || se != 0 {
		t.Fatalf("equal: %d %v", se, ok)
	}
	for _, v := range [][]int64{nil, {5}} {
		if _, ok := seOf(v); ok {
			t.Fatalf("%v has a standard error", v)
		}
	}
	// Against the textbook formula in floating point, to within the last digit.
	r := rand.New(rand.NewPCG(1, 2)) // fixed seed: a test input, not a secret
	for range 200 {
		n := 2 + r.IntN(300)
		vs, mean := make([]int64, n), 0.0
		for i := range vs {
			vs[i] = r.Int64N(1_000_001)
			mean += float64(vs[i]) / float64(n)
		}
		var ss float64
		for _, v := range vs {
			ss += (float64(v) - mean) * (float64(v) - mean)
		}
		want := math.Sqrt(ss / float64(n-1) / float64(n))
		if se, ok := seOf(vs); !ok || math.Abs(float64(se)-want) > 0.51 {
			t.Fatalf("n=%d: %d, want %.2f", n, se, want)
		}
	}
	// SECURITY: 256 full shards of 10^7 items: squares go past int64 and stay exact (CWE-190).
	n := int64(2_560_000_000)
	half := big.NewInt(n / 2)
	sum := new(big.Int).Mul(half, big.NewInt(1_000_000))
	if se, ok := seMicro(n, sum, new(big.Int).Mul(sum, big.NewInt(1_000_000))); !ok || se != 10 {
		t.Fatalf("huge: %d %v", se, ok)
	}
	if _, ok := seMicro(3, big.NewInt(100), big.NewInt(1)); ok {
		t.Fatal("impossible sums gave an error bar")
	}
}

func TestValueSE(t *testing.T) {
	for _, c := range []struct {
		v, se int64
		has   bool
		want  string
	}{
		{510000, 5012, true, "0.5100(50)"}, {723456, 45210, true, "0.723(45)"}, {500000, 500000, true, "0.50(50)"},
		{510000, 0, false, "0.51"}, {1000000, 0, false, "1.0"}, {1000000, 0, true, "1.0(0)"}, {0, 0, false, "0.0"},
		{123456, 7, true, "0.123456(7)"}, {123456, 996, true, "0.1235(10)"}, {-250000, 12000, true, "-0.250(12)"},
		{12_345_678, 2_300_000, true, "12.3(23)"}, {999_999, 9_960, true, "1.000(10)"},
	} {
		got := valueSE(c.v, c.se, c.has)
		if got != c.want {
			t.Errorf("valueSE(%d, %d, %v) = %q, want %q", c.v, c.se, c.has, got, c.want)
		}
		if strings.Trim(got, "0123456789.()-") != "" { // SECURITY: safe in HTML and a terminal (CWE-79, CWE-150)
			t.Errorf("unexpected characters in %q", got)
		}
	}
}

func TestBenchRepeatsOf(t *testing.T) {
	sh := func(role string, of int, state, rec, verdict string) *benchShard {
		return &benchShard{Role: role, Of: of, State: state, Result: rec, Verdict: verdict}
	}
	for name, c := range map[string]struct {
		shards []*benchShard
		want   string
	}{
		"none":       {[]*benchShard{sh("", 0, "submitted", "a", "unsampled"), sh("", 0, "submitted", "x", "")}, ""},
		"verified":   {[]*benchShard{sh("", 0, "submitted", "a", "verified"), sh("verify", 0, "submitted", "b", "")}, "b"},
		"unfinished": {[]*benchShard{sh("", 0, "submitted", "a", "pending"), sh("verify", 0, "leased", "", "")}, ""},
		// SECURITY: a refuted run is not spread (CWE-345).
		"tie for first": {[]*benchShard{sh("", 0, "submitted", "a", "verified"), sh("verify", 0, "submitted", "b", ""), sh("tiebreak", 0, "submitted", "c", "")}, "c"},
		"corrected":     {[]*benchShard{sh("", 0, "submitted", "a", "corrected"), sh("verify", 0, "submitted", "b", ""), sh("tiebreak", 0, "submitted", "c", "")}, "b,c"},
		"other shard":   {[]*benchShard{sh("", 0, "submitted", "a", "verified"), sh("verify", 5, "submitted", "b", "")}, ""},
	} {
		if got := strings.Join(benchRepeatsOf(&benchJob{Shards: c.shards}, 0), ","); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The answer carries se_micro, text and, with a matching re-run, repeats; a re-run of other items is not a repeat.
func TestBenchHFScoreShowsUncertainty(t *testing.T) {
	const cid = "bafkreiaaaaaaaaaaaaaaaaaaaaaa"
	cache := benchHFScores{m: map[string]*benchHFScore{}}
	add := func(seed byte, items []int64, change ...func(map[string]any)) string {
		raw := hfRecord(t, cid, "gsm8k", seed, items, change...)
		s, why := benchHFReadScore(raw, cid, "gsm8k")
		if why != "" {
			t.Fatal(why)
		}
		cache.m[sha256Hex(raw)] = s
		return sha256Hex(raw)
	}
	first := add(1, []int64{1e6, 0})
	same := add(2, []int64{1e6, 1e6})
	other := add(3, []int64{0, 0}, func(o map[string]any) { o["data_sha256"] = strings.Repeat("e", 64) })
	run := func(verdict string, repeats ...string) (Map, Map) {
		res := Map{}
		out := Map{"shards": Map{"total": 1}, "score": nil}
		(&benchBook{}).hfFillScores(&cache, out, []benchHFTodo{{res: res, digest: first, model: cid, suite: "gsm8k", verdict: verdict, repeats: repeats}})
		return res, out
	}
	res, out := run("verified", same, other, first)
	if s := res["score"].(Map); s["se_micro"] != int64(500000) || s["text"] != "0.50(50)" {
		t.Fatalf("shard score: %v", s)
	}
	if s := out["score"].(Map); s["se_micro"] != int64(500000) || s["text"] != "0.50(50)" {
		t.Fatalf("combined: %v", s)
	}
	// Runs of 0.5 and 1.0: mean 0.75, standard error 0.25. The other item set and the record itself do not count.
	if r, _ := res["repeats"].(Map); r["runs"] != int64(2) || r["mean_micro"] != int64(750000) || r["text"] != "0.75(25)" {
		t.Fatalf("repeats: %v", res["repeats"])
	}
	for _, v := range []string{"pending", "disputed", "needs_attention", "calibration_failed"} {
		if res, _ := run(v, same); res["repeats"] != nil {
			t.Fatalf("%s: a shard in doubt shows repeats", v)
		}
	}
	if res, _ := run("verified"); res["repeats"] != nil {
		t.Fatal("repeats without a re-run")
	}
}
