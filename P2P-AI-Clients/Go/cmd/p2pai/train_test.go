package main

// train_test.go: `p2pai train` against an httptest board that keeps records and files like the gateway but judges
// nothing (the gateway's own rules are tested in P2P-AI-Gateways/Go/internal/gateway/train_board_test.go; both together
// with the engine programs in scripts/real/train_board_e2e.sh).
//
// Covers: the claim folder layout, new files only (CWE-59), changed bytes refused (CWE-345), names that are no content
// ids (CWE-22), plain data never sent (CWE-200), ledger push and pull, the provider's loop: offer, jobs, claim, data,
// result, clean-up, refusals, a lost offer, the inbox limit (CWE-770); and the requester's loop for NEXUS Desktop.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRecord struct {
	raw  []byte
	view map[string]any
}

// fakeBoard is a board for one account, on which other people's records are put directly.
type fakeBoard struct {
	*testing.T
	mu     sync.Mutex
	url    string
	recs   map[string]*fakeRecord
	order  []string
	files  map[string][]byte
	refuse map[string]string // kind -> error code
}

func newFakeBoard(t *testing.T) *fakeBoard {
	b := &fakeBoard{T: t, recs: map[string]*fakeRecord{}, files: map[string][]byte{}, refuse: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(b.serve))
	t.Cleanup(srv.Close)
	b.url = srv.URL
	return b
}

func (b *fakeBoard) serve(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fail := func(status int, code string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"error":{"message":"no","code":%q}}`, code)
	}
	if r.Header.Get("Authorization") != "Bearer "+key {
		fail(401, "unauthenticated")
		return
	}
	id := filepath.Base(r.URL.Path)
	switch {
	case r.URL.Path == "/v1/training":
		w.Write([]byte(`{"board":"b0","account":"me","max_file_bytes":1048576}`))
	case r.URL.Path == "/v1/training/records" && r.Method == "POST":
		raw, _ := io.ReadAll(r.Body)
		var rec struct {
			Format string `json:"format"`
		}
		json.Unmarshal(raw, &rec)
		if code := b.refuse[rec.Format]; code != "" {
			fail(409, code)
			return
		}
		json.NewEncoder(w).Encode(b.put(raw, map[string]any{"mine": true, "claim": r.URL.Query().Get("claim")}))
	case r.URL.Path == "/v1/training/records":
		data := []any{}
		for _, cid := range b.order {
			v := b.recs[cid].view
			q := r.URL.Query()
			if (q.Get("kind") == "" || q.Get("kind") == v["kind"]) && (q.Get("job") == "" || q.Get("job") == v["job"]) {
				data = append(data, v)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"data": data, "next": len(data), "more": false})
	case strings.HasPrefix(r.URL.Path, "/v1/training/records/"):
		rec := b.recs[id]
		if rec == nil {
			fail(404, "not_found")
		} else if r.Method == "DELETE" {
			b.drop(id)
			w.Write([]byte(`{}`))
		} else {
			w.Write(rec.raw)
		}
	case strings.HasPrefix(r.URL.Path, "/v1/training/files/"):
		if r.Method == "PUT" && b.recs[id] != nil && b.files[id] != nil {
			fail(409, "conflict") // the data of a claim is sent once
		} else if r.Method == "PUT" {
			b.files[id], _ = io.ReadAll(r.Body)
			w.Write([]byte(`{}`))
		} else if f := b.files[id]; f != nil {
			w.Write(f)
		} else {
			fail(404, "not_found")
		}
	default:
		fail(404, "not_found")
	}
}

// put keeps a record; the summary holds what the gateway takes out of the body, plus more.
func (b *fakeBoard) put(raw []byte, more map[string]any) map[string]any {
	cid := contentIDOf(raw)
	if r := b.recs[cid]; r != nil {
		return r.view
	}
	var rec struct {
		Format string         `json:"format"`
		Body   map[string]any `json:"body"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		b.Fatal(err)
	}
	v := map[string]any{"cid": cid, "kind": rec.Format, "seq": len(b.order) + 1}
	for to, from := range map[string]string{"job": "job_cid", "adapter": "adapter_cid", "receipt": "receipt_cid",
		"kept": "kept", "expires_at": "valid_until", "base": "base_cid", "result": "result_cid"} {
		if x, has := rec.Body[from]; has {
			v[to] = x
		}
	}
	for k, x := range more {
		if x != "" {
			v[k] = x
		}
	}
	if c := b.recs[str(v["claim"])]; c != nil {
		v["job"] = c.view["job"]
	}
	b.recs[cid], b.order = &fakeRecord{raw, v}, append(b.order, cid)
	return v
}

func (b *fakeBoard) drop(cid string) {
	delete(b.recs, cid)
	for i, x := range b.order {
		if x == cid {
			b.order = append(b.order[:i:i], b.order[i+1:]...)
			return
		}
	}
}

func (b *fakeBoard) run(args ...string) (int, string, string) {
	b.Helper()
	r := runCLI(b.T, map[string]string{"P2P_AI_URL": b.url, "P2P_AI_KEY": key}, "", append([]string{"train"}, args...)...)
	return r.code, r.out, r.err
}

func (b *fakeBoard) ok(args ...string) string {
	b.Helper()
	code, out, errs := b.run(args...)
	if code != 0 {
		b.Fatalf("train %v: exit %d: %s", args, code, errs)
	}
	return out
}

// doc is a record as far as the client reads it; signatures are the engine's business.
func doc(kind string, body map[string]any) []byte {
	raw, _ := json.Marshal(map[string]any{"format": trainKinds[kind], "body": body})
	return raw
}

func soon() string { return time.Now().Add(time.Hour).UTC().Format(time.RFC3339) }

func write(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestTrainRequesterCommands(t *testing.T) {
	b, dir := newFakeBoard(t), t.TempDir()
	job := doc("job", map[string]any{"base_cid": "x"})
	write(t, dir+"/job.json", job)
	jobID := strings.TrimSpace(b.ok("post", dir+"/job.json"))
	if jobID != contentIDOf(job) {
		t.Fatalf("posted id %q", jobID)
	}
	if out := b.ok("fetch", jobID, "--out", dir+"/got"); out != "" {
		t.Fatalf("nobody claimed, got %q", out)
	}

	// A provider claims, with its data key and a benchmark card.
	claim := doc("claim", map[string]any{"job_cid": jobID, "valid_until": soon()})
	claimID := contentIDOf(claim)
	key1, card := []byte(`{"format":"nexus-lora-datakey-v1"}`), []byte(`{"format":"nexus-bench-host-v1"}`)
	b.put(claim, nil)
	b.put(key1, map[string]any{"claim": claimID})
	b.put(card, map[string]any{"claim": claimID})
	folder := filepath.Join(dir, "got", claimID)
	if out := b.ok("fetch", jobID, "--out", dir+"/got"); strings.TrimSpace(out) != folder {
		t.Fatalf("folders %q", out)
	}
	if read(t, folder+"/claim.json") != string(claim) || read(t, folder+"/data-key.json") != string(key1) ||
		read(t, filepath.Join(folder, contentIDOf(card)+".json")) != string(card) {
		t.Fatal("a claim folder is wrong")
	}

	// Plain rows are not sent, a sealed package is.
	write(t, dir+"/data.jsonl", []byte(`{"prompt":"secret","answer":"secret"}`))
	if code, _, errs := b.run("send", claimID, dir+"/data.jsonl"); code != 2 || !strings.Contains(errs, "not a sealed package") {
		t.Fatalf("plain data: %d %s", code, errs)
	}
	if len(b.files) != 0 {
		t.Fatal("plain data left this machine")
	}
	write(t, dir+"/data.nxl", []byte(sealedMagic+"rest"))
	b.ok("send", claimID, dir+"/data.nxl")
	if string(b.files[claimID]) != sealedMagic+"rest" {
		t.Fatal("the package did not arrive")
	}

	// The result with its files; a changed adapter leaves nothing behind, and existing files are not written again.
	adapter, receipt := []byte("adapter"), []byte("receipt")
	result := doc("result", map[string]any{"job_cid": jobID, "claim_cid": claimID, "kept": true,
		"adapter_cid": contentIDOf(adapter), "receipt_cid": contentIDOf(receipt)})
	b.put(result, nil)
	b.files[contentIDOf(adapter)], b.files[contentIDOf(receipt)] = []byte("other"), receipt
	if code, _, errs := b.run("fetch", jobID, "--out", dir+"/got"); code != 1 || !strings.Contains(errs, "does not match") {
		t.Fatalf("changed adapter: %d %s", code, errs)
	}
	if left, _ := filepath.Glob(folder + "/adapter.nxu*"); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	b.files[contentIDOf(adapter)] = adapter
	b.ok("fetch", jobID, "--out", dir+"/got")
	b.ok("fetch", jobID, "--out", dir+"/got")
	if read(t, folder+"/adapter.nxu") != "adapter" || read(t, folder+"/adapter.nxr") != "receipt" ||
		read(t, folder+"/result.json") != string(result) {
		t.Fatal("the result folder is wrong")
	}

	// One record as a file, never over an existing one; ids that are no content ids do not get into a path.
	b.ok("get", jobID, "-o", dir+"/one.json")
	if code, _, _ := b.run("get", jobID, "-o", dir+"/one.json"); code != 1 {
		t.Fatal("an existing file was replaced")
	}
	for _, bad := range [][]string{{"get", "../../x", "-o", dir + "/x"}, {"fetch", "..", "--out", dir}, {"withdraw", jobID + "/x"},
		{"send", "x", dir + "/data.nxl"}, {"list", "--kind", "all"}, {"post"}, {"what"}, {}} {
		if code, _, _ := b.run(bad...); code != 2 {
			t.Fatalf("%v: exit %d", bad, code)
		}
	}
	b.put([]byte(`{"format":"nexus-bench-host-v1","body":{"n":1}}`), map[string]any{"claim": "../../evil", "job": jobID})
	if code, _, errs := b.run("fetch", jobID, "--out", dir+"/got"); code != 1 || !strings.Contains(errs, "bad id") {
		t.Fatalf("a bad folder name: %d %s", code, errs)
	}
	b.ok("withdraw", jobID)
	if b.recs[jobID] != nil {
		t.Fatal("not withdrawn")
	}
}

func TestTrainLedgerPushAndPull(t *testing.T) {
	b, dir := newFakeBoard(t), t.TempDir()
	put := func(raw []byte) { write(t, filepath.Join(dir, "ledger [1]", contentIDOf(raw)+".json"), raw) }
	put(doc("plan", map[string]any{"n": 1}))
	put(doc("lesson", map[string]any{"n": 2}))
	put(doc("job", map[string]any{"n": 3})) // concerns two people: stays here
	put(doc("repeat", map[string]any{"n": 5}))
	put(doc("effect", map[string]any{"n": 6}))
	write(t, filepath.Join(dir, "ledger [1]", "notes.json"), []byte(`{}`))
	b.put(doc("check", map[string]any{"n": 4}), nil)
	if out := b.ok("push", "--ledger", filepath.Join(dir, "ledger [1]")); out != "posted 3, refused 0, already there 0\n" {
		t.Fatalf("push: %s", out)
	}
	if len(b.recs) != 4 {
		t.Fatalf("the board holds %d records", len(b.recs))
	}
	if out := b.ok("push", "--ledger", filepath.Join(dir, "ledger [1]")); out != "posted 0, refused 0, already there 3\n" {
		t.Fatalf("second push: %s", out)
	}
	for _, want := range []string{"fetched 4 of 4\n", "fetched 0 of 4\n"} {
		if out := b.ok("pull", "--out", dir+"/all"); out != want {
			t.Fatalf("pull: %q", out)
		}
	}
	files, _ := filepath.Glob(dir + "/all/*.json")
	if len(files) != 4 {
		t.Fatalf("pulled %v", files)
	}
	b.put(doc("repeat", nil), map[string]any{"agrees": true, "distance_micro": 3_100, "second": "x\x1b[2J"})
	if out := b.ok("list", "--kind", "repeat"); !strings.Contains(out, "agrees true, 0.31 % apart") || strings.Contains(out, "\x1b") {
		t.Fatalf("list: %q", out)
	}
}

func TestTrainProvideCarriesAJobThrough(t *testing.T) {
	b, dir := newFakeBoard(t), t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	round := func() string { t.Helper(); return b.ok("provide", "--inbox", in, "--outbox", out, "--once") }
	openJob := map[string]any{"state": "open", "expires_at": soon(), "price_cap": 5}

	// Without an offer nothing is brought.
	job := doc("job", map[string]any{"base_cid": "base-1", "n": 1})
	id := contentIDOf(job)
	b.put(job, map[string]any{"state": "open", "expires_at": soon(), "price_cap": 5, "job": id})
	round()
	if exists(in) {
		t.Fatal("jobs came without an offer")
	}

	// An offer for another board is not posted, and the message says what to set.
	offer := func(board string, n int) []byte {
		return doc("offer", map[string]any{"board": board, "account": "me", "bases": []string{"base-1"}, "price": 5, "n": n})
	}
	write(t, out+"/offer.json", offer("other", 0))
	if code, _, errs := b.run("provide", "--inbox", in, "--outbox", out, "--once"); code != 1 || !strings.Contains(errs, `"id": "b0"`) {
		t.Fatalf("other board: %d %s", code, errs)
	}
	write(t, out+"/offer.json", offer("b0", 1))
	b.put(doc("job", map[string]any{"base_cid": "base-2"}), openJob)
	b.put(doc("job", map[string]any{"base_cid": "base-1", "n": 2}), map[string]any{"state": "open", "expires_at": soon(), "price_cap": 4})
	b.put(doc("job", map[string]any{"base_cid": "base-1", "n": 3}), map[string]any{"state": "done", "expires_at": soon(), "price_cap": 5})
	b.put(doc("job", map[string]any{"base_cid": "base-1", "n": 4}), map[string]any{"state": "open", "expires_at": "2026-01-01T00:00:00Z", "price_cap": 5})
	round()
	if files, _ := filepath.Glob(in + "/*"); len(files) != 1 || read(t, filepath.Join(in, id+".json")) != string(job) {
		t.Fatalf("inbox: %v", files)
	}

	// The provider program claims; the board gets the claim first, then what belongs to it.
	claim := doc("claim", map[string]any{"job_cid": id, "valid_until": soon()})
	claimID, box := contentIDOf(claim), filepath.Join(out, id)
	card := []byte(`{"format":"nexus-bench-host-v1"}`)
	write(t, box+"/claim.json", claim)
	write(t, box+"/data-key.json", []byte(`{"format":"nexus-lora-datakey-v1"}`))
	write(t, filepath.Join(box, contentIDOf(card)+".json"), card)
	write(t, box+"/private-notes.json", []byte(`{"format":"x"}`))
	round()
	if b.recs[claimID] == nil || b.recs[contentIDOf(card)].view["claim"] != claimID || len(b.recs) != 9 {
		t.Fatalf("after the claim the board holds %d records", len(b.recs))
	}

	// The sealed data arrives, the result goes back.
	b.recs[claimID].view["data_sent"], b.recs[claimID].view["data_here"] = true, true
	b.files[claimID] = []byte(sealedMagic + "x")
	round()
	if read(t, filepath.Join(in, id+".nxl")) != sealedMagic+"x" {
		t.Fatal("the data did not arrive")
	}
	result := doc("result", map[string]any{"job_cid": id, "claim_cid": claimID, "kept": true,
		"adapter_cid": contentIDOf([]byte("A")), "receipt_cid": contentIDOf([]byte("R"))})
	write(t, box+"/result.json", result)
	if code, _, errs := b.run("provide", "--inbox", in, "--outbox", out, "--once"); code != 1 || !strings.Contains(errs, "adapter.nxu is missing") {
		t.Fatalf("missing adapter: %d %s", code, errs)
	}
	write(t, box+"/adapter.nxu", []byte("A"))
	write(t, box+"/adapter.nxr", []byte("R"))
	round()
	if string(b.files[contentIDOf([]byte("A"))]) != "A" || string(b.files[contentIDOf([]byte("R"))]) != "R" {
		t.Fatal("the adapter did not arrive")
	}
	if !exists(box) {
		t.Fatal("the folder went before the verdict")
	}

	// A verdict on somebody else's result changes nothing; the one on ours ends it.
	b.put(doc("verdict", map[string]any{"result_cid": contentIDOf([]byte("else"))}), map[string]any{"job": id})
	round()
	if !exists(box) {
		t.Fatal("a stranger's verdict removed the folder")
	}
	b.put(doc("verdict", map[string]any{"result_cid": contentIDOf(result)}), map[string]any{"job": id})
	b.recs[id].view["state"] = "done"
	round()
	if exists(box) || exists(filepath.Join(in, id+".json")) || exists(filepath.Join(in, id+".nxl")) {
		t.Fatal("a finished job left files")
	}

	// A renewed offer is posted, a removed one is withdrawn.
	write(t, out+"/offer.json", offer("b0", 2))
	round()
	if b.recs[contentIDOf(offer("b0", 2))] == nil {
		t.Fatal("the new offer was not posted")
	}
	os.Remove(out + "/offer.json")
	round()
	if b.recs[contentIDOf(offer("b0", 2))] != nil {
		t.Fatal("the offer was not withdrawn")
	}
}

func TestTrainProvideRefusalsAndLimits(t *testing.T) {
	b, dir := newFakeBoard(t), t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	provide := []string{"provide", "--inbox", in, "--outbox", out, "--once"}
	offer := doc("offer", map[string]any{"board": "b0", "account": "me", "bases": []string{}, "price": 0})
	write(t, out+"/offer.json", offer)
	ids := []string{}
	for i := range provideMaxJobs + 10 {
		raw := doc("job", map[string]any{"n": i})
		b.put(raw, map[string]any{"state": "open", "expires_at": soon(), "job": contentIDOf(raw)})
		ids = append(ids, contentIDOf(raw))
	}
	b.ok(provide...)
	if files, _ := filepath.Glob(in + "/*.json"); len(files) != provideMaxJobs {
		t.Fatalf("%d jobs in the inbox", len(files))
	}

	// The board lost the offer: it is posted again. Another refusal is final and asked once.
	id := ids[0]
	write(t, filepath.Join(out, id, "claim.json"), doc("claim", map[string]any{"job_cid": id, "valid_until": soon()}))
	b.drop(contentIDOf(offer))
	b.refuse[trainKinds["claim"]] = "no_offer"
	if code, _, _ := b.run(provide...); code != 1 {
		t.Fatal("no error")
	}
	b.refuse[trainKinds["claim"]] = "conflict"
	if code, _, _ := b.run(provide...); code != 1 || b.recs[contentIDOf(offer)] == nil {
		t.Fatal("the offer was not posted again")
	}
	b.ok(provide...)

	// Jobs that are gone leave the inbox; other files there are not touched.
	write(t, in+"/mine.json", []byte("{}"))
	for _, x := range ids[1:] {
		b.recs[x].view["state"] = "done"
	}
	b.ok(provide...)
	if files, _ := filepath.Glob(in + "/*.json"); len(files) != 1 || filepath.Base(files[0]) != "mine.json" {
		t.Fatalf("left in the inbox: %v", files)
	}
	// The refused claim holds no place at the provider program either, and what it handed out stays until the claim ends.
	if !exists(filepath.Join(out, id, "claim.json")) {
		t.Fatal("the folder of a claim that still runs was removed")
	}

	// SECURITY: a changed state file cannot make the loop remove another folder (CWE-22).
	write(t, dir+"/precious/file", []byte("x"))
	write(t, out+"/board-state.json", []byte(`{"jobs":{"../precious":{"done":true}}}`))
	if code, _, errs := b.run(provide...); code != 1 || !strings.Contains(errs, "bad entry") || !exists(dir+"/precious/file") {
		t.Fatalf("bad state: %d %s", code, errs)
	}
	for _, bad := range [][]string{{"provide"}, {"provide", "--inbox", in, "--outbox", out, "--every", "1s"}} {
		if code, _, _ := b.run(bad...); code != 2 {
			t.Fatalf("%v accepted", bad)
		}
	}
}

func TestTrainCarryServesTheExchangeFolder(t *testing.T) {
	b, dir := newFakeBoard(t), filepath.Join(t.TempDir(), "exchange")
	out, in := filepath.Join(dir, "out"), filepath.Join(dir, "in")
	carry := []string{"carry", "--folder", dir, "--once"}
	if code, _, errs := b.run(carry...); code != 2 || !strings.Contains(errs, `no folder "out"`) {
		t.Fatalf("a wrong folder: %d %s", code, errs)
	}

	// A job is posted once; a file under a wrong name is refused and does not stop the others (CWE-345).
	job := doc("job", map[string]any{"n": 1})
	id := contentIDOf(job)
	write(t, filepath.Join(out, id+".json"), job)
	write(t, out+"/notes.json", job)
	other := contentIDOf([]byte("other"))
	write(t, filepath.Join(out, other+".json"), job)
	if code, _, errs := b.run(carry...); code != 1 || !strings.Contains(errs, "does not hold the job of its name") {
		t.Fatalf("a wrong name: %d %s", code, errs)
	}
	if len(b.recs) != 1 || b.recs[id] == nil {
		t.Fatalf("the board holds %d records", len(b.recs))
	}
	os.Remove(filepath.Join(out, other+".json"))

	// Two claims arrive. Nothing is sent before the person released the data.
	var claims []string
	for n := range 2 {
		c := doc("claim", map[string]any{"job_cid": id, "valid_until": soon(), "n": n})
		b.put(c, nil)
		claims = append(claims, contentIDOf(c))
	}
	b.ok(carry...)
	for _, c := range claims {
		if !exists(filepath.Join(in, id, c, "claim.json")) {
			t.Fatal("a claim did not arrive")
		}
	}
	if len(b.files) != 0 {
		t.Fatal("data left before it was released")
	}

	// SECURITY: data goes to a claim of this job only, and never unsealed (CWE-200).
	data, note := filepath.Join(out, id+".nxl"), filepath.Join(out, id+".claim")
	write(t, data, []byte(sealedMagic+"one"))
	for _, bad := range []string{"../../x", other} {
		write(t, note, []byte(bad))
		if code, _, _ := b.run(carry...); code != 1 {
			t.Fatalf("claim %q accepted", bad)
		}
	}
	write(t, note, []byte(claims[0]+"\n"))
	write(t, data, []byte(`{"prompt":"secret"}`))
	if code, _, errs := b.run(carry...); code == 0 || !strings.Contains(errs, "not a sealed package") {
		t.Fatalf("plain rows: %d %s", code, errs)
	}
	if len(b.files) != 0 {
		t.Fatal("refused data left this machine")
	}
	write(t, data, []byte(sealedMagic+"one"))
	b.ok(carry...)
	b.files[claims[0]] = []byte("kept")
	b.ok(carry...)
	if string(b.files[claims[0]]) != "kept" {
		t.Fatal("the data was sent twice")
	}
	// Without its notes the loop asks again, and what the board has already is no error.
	os.Remove(dir + "/carry-state.json")
	b.ok(carry...)

	// The first machine stays silent: the person releases the data to the next one.
	write(t, data, []byte(sealedMagic+"two"))
	write(t, note, []byte(claims[1]))
	b.ok(carry...)
	if string(b.files[claims[1]]) != sealedMagic+"two" {
		t.Fatal("the second machine got nothing")
	}
	result := doc("result", map[string]any{"job_cid": id, "claim_cid": claims[1], "kept": true,
		"adapter_cid": contentIDOf([]byte("A")), "receipt_cid": contentIDOf([]byte("R"))})
	b.put(result, nil)
	b.files[contentIDOf([]byte("A"))], b.files[contentIDOf([]byte("R"))] = []byte("A"), []byte("R")
	b.ok(carry...)
	if read(t, filepath.Join(in, id, claims[1], "adapter.nxu")) != "A" {
		t.Fatal("the adapter did not arrive")
	}

	// The verdict ends it; removing the files afterwards takes nothing back.
	verdict := doc("verdict", map[string]any{"result_cid": contentIDOf(result)})
	write(t, filepath.Join(out, id+".verdict.json"), verdict)
	b.ok(carry...)
	if b.recs[contentIDOf(verdict)] == nil {
		t.Fatal("the verdict was not posted")
	}
	os.RemoveAll(out)
	os.Mkdir(out, 0o700)
	b.ok(carry...)
	if b.recs[id] == nil {
		t.Fatal("a finished job was withdrawn")
	}

	// A job that the person removes before its data went is withdrawn.
	second := doc("job", map[string]any{"n": 2})
	write(t, filepath.Join(out, contentIDOf(second)+".json"), second)
	b.ok(carry...)
	os.Remove(filepath.Join(out, contentIDOf(second)+".json"))
	b.ok(carry...)
	if b.recs[contentIDOf(second)] != nil {
		t.Fatal("a removed job stayed on the board")
	}

	write(t, dir+"/carry-state.json", []byte(`{"jobs":{"../x":{}}}`))
	if code, _, errs := b.run(carry...); code != 1 || !strings.Contains(errs, "bad entry") {
		t.Fatalf("bad state: %d %s", code, errs)
	}
	for _, bad := range [][]string{{"carry"}, {"carry", "--folder", dir, "--every", "1s"}} {
		if code, _, _ := b.run(bad...); code != 2 {
			t.Fatalf("%v accepted", bad)
		}
	}
}

// A state file is replaced many times a minute; nothing may stay beside it, and a link in the place of the unfinished
// file is not followed (CWE-59). On Windows this also covers the rename right after a write.
func TestSaveStateReplacesTheFileAndLeavesNothingBeside(t *testing.T) {
	dir := t.TempDir()
	path, other := filepath.Join(dir, "sub", "state.json"), filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		if i == 1 {
			_ = os.Symlink(other, path+".new") // not every Windows account may make links; then this step tests nothing
		}
		if err := saveState(path, map[string]int{"n": i}); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != fmt.Sprintf(`{"n":%d}`, i) {
			t.Fatalf("round %d: %s, %v", i, raw, err)
		}
	}
	if left, err := os.ReadDir(filepath.Dir(path)); err != nil || len(left) != 1 {
		t.Fatalf("left behind: %v, %v", left, err)
	}
	if raw, _ := os.ReadFile(other); string(raw) != "mine" {
		t.Fatal("a link was written through")
	}
}
