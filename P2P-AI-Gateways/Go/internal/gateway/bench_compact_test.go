package gateway

// bench_compact_test.go — tests for bench_compact.go (queue log compaction; NIST AU-9/AU-10/AU-11, CWE-345,
// CWE-636): a compaction keeps every job, shard, lease, verdict, strike and verified-shard tally across a restart,
// keeps the old file as an archive whose chain the new file continues, is full-admin only, answers 410 for log pages
// before the new file, refuses a second run with nothing new, and a checkpoint without its end line refuses to load.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestBenchCompactKeepsStateAndChain(t *testing.T) {
	dir := t.TempDir()
	e := setup(t, benchVerifyCfg(dir, 1000, 1))
	sub, a, bk, c := e.userKey(-1), e.userKey(-1), e.userKey(-1), e.userKey(-1)
	// Job 1 verified (A and B agree); job 2: B lies, C breaks the tie, B gets a strike; job 3: one shard leased.
	j1 := benchSubmit(t, e, sub, "gsm8k", 1)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
	submitRec(t, e, bk, benchClaim(t, e, bk), honest, 200)
	j2 := benchSubmit(t, e, sub, "bbh", 1)
	submitRec(t, e, a, benchClaim(t, e, a), honest, 200)
	submitRec(t, e, bk, benchClaim(t, e, bk), liar, 200)
	submitRec(t, e, c, benchClaim(t, e, c), honest, 200)
	j3 := benchSubmit(t, e, sub, "mmlu-pro", 2)
	held := benchClaim(t, e, a)
	cancelled := benchSubmit(t, e, sub, "ifeval", 1)
	if r := e.call("DELETE", "/v1/bench/jobs/"+cancelled["id"].(string), sub, nil); r.status != 200 {
		t.Fatalf("cancel: %d", r.status)
	}
	ids := []string{j1["id"].(string), j2["id"].(string), j3["id"].(string), cancelled["id"].(string)}
	views := func() []any {
		out := []any{}
		for _, id := range ids {
			v := jobView(t, e, sub, id)
			delete(v, "eta_s")
			out = append(out, v)
		}
		for _, k := range []string{a, bk, c} {
			out = append(out, standing(e, k))
		}
		return out
	}
	before := views()
	path := filepath.Join(dir, "bench-queue.jsonl")
	old, _ := os.ReadFile(path)

	if r := e.call("POST", "/v1/bench/compact", sub, nil); r.status != 403 {
		t.Fatalf("a user key compacted: %d", r.status)
	}
	r := e.call("POST", "/v1/bench/compact", adminKey, nil)
	if r.status != 200 {
		t.Fatalf("compact: %d %s", r.status, r.text)
	}
	first := int64(r.json["first_line"].(float64))
	archive := filepath.Join(dir, r.json["archived"].(string))
	if kept, _ := os.ReadFile(archive); !bytes.Equal(kept, old) {
		t.Fatalf("the archive must be the old file byte for byte")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 && !isWindows() {
		t.Fatalf("compacted file mode %v", st.Mode().Perm())
	}
	if r := e.call("POST", "/v1/bench/compact", adminKey, nil); r.status != 409 {
		t.Fatalf("second compaction with nothing new: %d", r.status)
	}

	// The archive plus the new file form one unbroken chain.
	all := strings.Split(strings.TrimSpace(string(old)), "\n")
	newRaw, _ := os.ReadFile(path)
	all = append(all, strings.Split(strings.TrimSpace(string(newRaw)), "\n")...)
	prev := zeroHash64
	for i, line := range all {
		var le benchLogEntry
		if json.Unmarshal([]byte(line), &le) != nil || le.N != int64(i+1) || le.Prev != prev {
			t.Fatalf("chain broken at line %d: %s", i+1, line)
		}
		h := sha256.Sum256([]byte(line))
		prev = hex.EncodeToString(h[:])
	}

	// Restart from the compacted file: same jobs, verdicts, strikes and tallies.
	restartBench(e)
	if after := views(); !reflect.DeepEqual(before, after) {
		t.Fatalf("state changed by compaction:\nbefore %v\nafter  %v", before, after)
	}
	// The lease taken before compaction still works.
	submitRec(t, e, a, held, honest, 200)
	if v := jobView(t, e, sub, j3["id"].(string)); v["state"] != "running" {
		t.Fatalf("job 3 after the held lease: %v", v)
	}

	// The log route: lines before the new file are gone (410); from the first line the checkpoint follows.
	if r := e.call("GET", "/v1/bench/log?from=1", adminKey, nil); r.status != 410 {
		t.Fatalf("log before the compacted file: %d", r.status)
	}
	page := e.call("GET", "/v1/bench/log?from="+strconv.FormatInt(first, 10), adminKey, nil)
	lines := page.json["lines"].([]any)
	if page.status != 200 || len(lines) == 0 || !strings.Contains(lines[0].(string), `"op":"checkpoint"`) {
		t.Fatalf("log from the checkpoint: %d %v", page.status, page.text)
	}

	// A checkpoint cut off before checkpoint_end refuses to load (fail closed).
	restartBench(e)
	raw, _ := os.ReadFile(path)
	cut := []string{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.Contains(l, `"op":"checkpoint_end"`) {
			break
		}
		cut = append(cut, l)
	}
	os.WriteFile(path, []byte(strings.Join(cut, "\n")+"\n"), 0o600)
	if r := e.call("GET", "/v1/bench/queue", sub, nil); r.status != 503 {
		t.Fatalf("a cut-off checkpoint loaded: %d", r.status)
	}
}
