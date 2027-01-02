// main_test.go: p2pwitness (DST-11) against a small receipt log that is written here from RFC 6962, with the ledger
// records the Rust nexus-distil signed (../../sharepkg/testdata). Security exercised: CWE-345 / NIST AU-10 (a rewritten
// or missing record, a damaged proof), CWE-347 (a log key that is not pinned), NIST AU-9 (a log that rewrote its
// history), CWE-319 and CWE-601 (plain http, redirects), CWE-59 (links), CWE-200 (only a digest is sent).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/receiptlog"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// fakeLog answers as master/registry/src/receipt_log.ts does.
type fakeLog struct {
	key    ed25519.PrivateKey
	leaves [][]byte
	bodies []string
	paths  []string
}

func (l *fakeLog) pub() string { return hex.EncodeToString(l.key.Public().(ed25519.PublicKey)) }

func node(a, b []byte) []byte {
	s := sha256.Sum256(append(append([]byte{1}, a...), b...))
	return s[:]
}

func split(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

func mth(d [][]byte) []byte {
	if len(d) == 1 {
		s := sha256.Sum256(append([]byte{0}, d[0]...))
		return s[:]
	}
	k := split(len(d))
	return node(mth(d[:k]), mth(d[k:]))
}

func path(m int, d [][]byte) []string {
	if len(d) <= 1 {
		return []string{}
	}
	if k := split(len(d)); m < k {
		return append(path(m, d[:k]), hex.EncodeToString(mth(d[k:])))
	} else {
		return append(path(m-k, d[k:]), hex.EncodeToString(mth(d[:k])))
	}
}

func subproof(m int, d [][]byte, whole bool) []string {
	if m == len(d) {
		if whole {
			return []string{}
		}
		return []string{hex.EncodeToString(mth(d))}
	}
	if k := split(len(d)); m <= k {
		return append(subproof(m, d[:k], whole), hex.EncodeToString(mth(d[k:])))
	} else {
		return append(subproof(m-k, d[k:], false), hex.EncodeToString(mth(d[:k])))
	}
}

func (l *fakeLog) sth() json.RawMessage {
	body := fmt.Sprintf(`{"kind":"receipt_log_sth","root":"%x","size":%d,"timestamp":%d,"v":1}`, mth(l.leaves), len(l.leaves), 1_798_000_000+len(l.leaves))
	return json.RawMessage(fmt.Sprintf(`{"sth":%s,"sig":"%x","log_key":"%s"}`, body, ed25519.Sign(l.key, []byte(receiptlog.STHPrefix+body)), l.pub()))
}

func (l *fakeLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.paths = append(l.paths, r.URL.Path)
	switch r.URL.Path {
	case "/v1/receipts":
		b, _ := io.ReadAll(r.Body)
		l.bodies = append(l.bodies, string(b))
		var q struct{ Digest string }
		_ = json.Unmarshal(b, &q)
		d, _ := hex.DecodeString(q.Digest)
		at := -1
		for i := range l.leaves {
			if bytes.Equal(l.leaves[i], d) {
				at = i
			}
		}
		if at < 0 {
			l.leaves = append(l.leaves, d)
			at = len(l.leaves) - 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"index": at, "size": len(l.leaves), "sth": l.sth(), "inclusion": path(at, l.leaves)})
	case "/v1/receipts/sth":
		_, _ = w.Write(l.sth())
	case "/v1/receipts/consistency":
		a, _ := strconv.Atoi(r.URL.Query().Get("first"))
		b, _ := strconv.Atoi(r.URL.Query().Get("second"))
		_ = json.NewEncoder(w).Encode(map[string]any{"first": a, "second": b, "proof": subproof(a, l.leaves[:b], true)})
	default:
		w.WriteHeader(404)
	}
}

// bench is a ledger folder, a proof folder and a running log.
type bench struct {
	t           *testing.T
	log         *fakeLog
	url         string
	ledger, dir string
}

func start(t *testing.T) *bench {
	t.Helper()
	l := &fakeLog{key: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), leaves: [][]byte{bytes.Repeat([]byte{1}, 32)}}
	srv := httptest.NewServer(l)
	t.Cleanup(srv.Close)
	return &bench{t: t, log: l, url: srv.URL, ledger: t.TempDir(), dir: filepath.Join(t.TempDir(), "proofs")}
}

// signed is a plan of the test vectors with another time, signed by a key made here.
func signed(t *testing.T, second int) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "sharepkg", "testdata", "distil-plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&rec); err != nil {
		t.Fatal(err)
	}
	delete(rec, "sig")
	rec["chain"].(map[string]any)["created_at"] = fmt.Sprintf("2026-12-22T10:00:%02dZ", second)
	sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	canon := func() []byte {
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	sig := ed25519.Sign(sk, canon())
	rec["sig"] = map[string]any{"public_key": hex.EncodeToString(sk.Public().(ed25519.PublicKey)), "signature": hex.EncodeToString(sig)}
	return canon()
}

// put copies a record of the Rust test vectors into the ledger and returns its content id and signer.
func (b *bench) put(name string) *sharepkg.DistilRecord {
	b.t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "sharepkg", "testdata", name))
	if err != nil {
		b.t.Fatal(err)
	}
	return b.putBytes(bytes.TrimSpace(raw))
}

func (b *bench) putBytes(raw []byte) *sharepkg.DistilRecord {
	b.t.Helper()
	r, err := sharepkg.VerifyDistilRecord(raw, sharepkg.Policy{})
	if err != nil {
		b.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.ledger, r.CID+".json"), raw, 0o600); err != nil {
		b.t.Fatal(err)
	}
	return r
}

// run calls the command; it returns the exit code, the report and what went to stderr.
func (b *bench) run(args ...string) (int, report, string) {
	b.t.Helper()
	var out, errw bytes.Buffer
	all := append([]string{args[0], "--ledger", b.ledger, "--witness", b.dir}, args[1:]...)
	code := run(b.t.Context(), all, &out, &errw)
	var rep report
	_ = json.Unmarshal(out.Bytes(), &rep)
	return code, rep, errw.String()
}

func (b *bench) online(cmd string) (int, report, string) {
	b.t.Helper()
	return b.run(cmd, "--log", b.url, "--allow-http", "--log-key", b.log.pub())
}

func TestHeadsAreWitnessedOnceAndHold(t *testing.T) {
	b := start(t)
	b.put("distil-plan.json")
	if err := os.WriteFile(filepath.Join(b.ledger, "settings.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, rep, e := b.online("post"); code != 0 || rep.Posted != 1 || rep.Chains != 1 || rep.Skipped != 1 {
		t.Fatalf("first post: %d %+v %s", code, rep, e)
	}
	if code, rep, _ := b.online("post"); code != 0 || rep.Posted != 0 || rep.Holding != 1 {
		t.Fatalf("a witnessed head is not sent again: %d %+v", code, rep)
	}
	head := b.put("distil-result.json") // the same signer's next record
	if code, rep, e := b.online("post"); code != 0 || rep.Posted != 1 {
		t.Fatalf("new head: %d %+v %s", code, rep, e)
	}
	// SECURITY: nothing but a digest was sent (CWE-200).
	for _, body := range b.log.bodies {
		if len(body) != len(`{"digest":""}`)+64 || strings.Contains(body, head.Signer) {
			t.Fatalf("sent: %s", body)
		}
	}
	if code, rep, e := b.online("check"); code != 0 || rep.Proofs != 2 || rep.Holding != 2 || rep.OldestUTC == "" {
		t.Fatalf("check with the log: %d %+v %s", code, rep, e)
	}
	before := len(b.log.paths)
	if code, rep, _ := b.run("check", "--log-key", b.log.pub()); code != 0 || rep.Holding != 2 || len(b.log.paths) != before {
		t.Fatalf("check without the log: %d %+v", code, rep)
	}
	files, _ := jsonFiles(b.dir)
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
			t.Fatalf("proof file: %v %v", fi, err)
		}
	}
}

// A signer that writes its chain anew: every record is valid and a peer that has only the new chain sees no fork. Only
// the proof tells.
func TestARewrittenChainIsFound(t *testing.T) {
	b := start(t)
	old := b.putBytes(signed(t, 1))
	if code, _, e := b.online("post"); code != 0 {
		t.Fatal(e)
	}
	again := b.putBytes(signed(t, 2))
	// Both versions in one ledger are a fork, which the ledger finds without a proof; no head of it is witnessed.
	if code, rep, _ := b.run("check", "--log-key", b.log.pub()); code != 1 || !strings.HasPrefix(rep.Problems[0], "forked: "+old.Signer) {
		t.Fatalf("fork: %d %+v", code, rep)
	}
	if err := os.Remove(filepath.Join(b.ledger, old.CID+".json")); err != nil {
		t.Fatal(err)
	}
	code, rep, _ := b.run("check", "--log-key", b.log.pub())
	if code != 1 || len(rep.Problems) != 1 || rep.Problems[0] != "rewritten: record 0 of "+again.Signer {
		t.Fatalf("rewritten: %d %+v", code, rep)
	}
}

func TestAShortenedChainIsFound(t *testing.T) {
	b := start(t)
	first := b.put("distil-plan.json")
	if code, _, e := b.online("post"); code != 0 {
		t.Fatal(e)
	}
	proofs, _ := jsonFiles(b.dir)
	raw, _ := os.ReadFile(proofs[0])
	if err := os.Remove(filepath.Join(b.ledger, first.CID+".json")); err != nil {
		t.Fatal(err)
	}
	if code, rep, _ := b.run("check", "--log-key", b.log.pub()); code != 1 || len(rep.Problems) != 1 || !strings.HasPrefix(rep.Problems[0], "missing: record 0") {
		t.Fatalf("missing record: %d %+v", code, rep)
	}
	// Nothing more is witnessed while a proof does not hold.
	sent := len(b.log.bodies)
	b.put("distil-check.json")
	if code, rep, _ := b.online("post"); code != 1 || rep.Posted != 0 || len(b.log.bodies) != sent {
		t.Fatalf("post over a broken proof: %d %+v", code, rep)
	}
	// A changed proof file is refused as a whole.
	if err := os.WriteFile(proofs[0], bytes.Replace(raw, []byte(`"seq": 0`), []byte(`"seq": 1`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, e := b.run("check", "--log-key", b.log.pub()); code != 1 || !strings.Contains(e, "not_in_log") {
		t.Fatalf("changed proof: %d %s", code, e)
	}
}

func TestTheLogIsNotTrusted(t *testing.T) {
	b := start(t)
	b.put("distil-plan.json")
	other := hex.EncodeToString(bytes.Repeat([]byte{9}, 32))
	if code, _, _ := b.run("post", "--log", b.url, "--allow-http", "--log-key", other); code != 1 {
		t.Fatalf("a key that is not pinned must be refused: %d", code)
	}
	if files, _ := jsonFiles(b.dir); len(files) != 0 {
		t.Fatal("no proof may be kept from an unknown log")
	}
	if code, _, e := b.online("post"); code != 0 {
		t.Fatal(e)
	}
	// The log replaces a leaf and signs the new tree with its real key.
	b.log.leaves[0] = bytes.Repeat([]byte{2}, 32)
	b.log.leaves = append(b.log.leaves, bytes.Repeat([]byte{3}, 32))
	if code, _, e := b.online("check"); code != 1 || !strings.Contains(e, "rewrote its history") {
		t.Fatalf("rewritten log: %d %s", code, e)
	}
	b.log.leaves = b.log.leaves[:1]
	if code, _, e := b.online("check"); code != 1 || !strings.Contains(e, "shorter") {
		t.Fatalf("shortened log: %d %s", code, e)
	}
}

func TestForksLinksAndBadArguments(t *testing.T) {
	b := start(t)
	r := b.put("distil-plan.json")
	good := []string{"--log-key", b.log.pub()}
	for name, args := range map[string][]string{
		"plain http":  append([]string{"post", "--log", b.url}, good...),
		"credentials": append([]string{"post", "--log", "https://a:b@example.org"}, good...),
		"no log":      append([]string{"post"}, good...),
		"bad key":     {"check", "--log-key", "ABC"},
		"bad signer":  append([]string{"post", "--log", b.url, "--allow-http", "--signer", "../x"}, good...),
		"no command":  append([]string{"repair"}, good...),
	} {
		if code, _, _ := b.run(args...); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	// A redirect is no answer (CWE-601).
	away := httptest.NewServer(http.RedirectHandler(b.url+"/v1/receipts", http.StatusTemporaryRedirect))
	defer away.Close()
	if code, _, _ := b.run(append([]string{"post", "--log", away.URL, "--allow-http"}, good...)...); code != 1 || len(b.log.bodies) != 0 {
		t.Fatalf("redirect followed: %d", code)
	}
	// A linked record is not read (CWE-59).
	path := filepath.Join(b.ledger, r.CID+".json")
	if runtime.GOOS != "windows" {
		if err := os.Rename(path, filepath.Join(b.dir, "..", "moved")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(b.dir, "..", "moved"), path); err != nil {
			t.Fatal(err)
		}
		if chains, skipped, err := readLedger(b.ledger); err != nil || len(chains) != 0 || skipped != 1 {
			t.Fatalf("link: %v %d %v", chains, skipped, err)
		}
	}
	// Only the unbroken start of a chain has a head.
	c := &chain{at: map[int64]*sharepkg.DistilRecord{0: {CID: "a"}, 1: {CID: "b", Prev: "a"}, 2: {CID: "c", Prev: "x"}, 4: {CID: "e"}}}
	if h := c.head(); h == nil || h.CID != "b" {
		t.Fatalf("head: %+v", h)
	}
	if h := (&chain{at: map[int64]*sharepkg.DistilRecord{1: {CID: "b"}}}).head(); h != nil {
		t.Fatalf("a chain without its start has no head: %+v", h)
	}
}
