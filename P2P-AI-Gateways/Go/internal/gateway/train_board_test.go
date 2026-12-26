// train_board_test.go -- tests of the training board (train_board.go, train_files.go, train_credits.go,
// train_demand.go; rows DST-10b, DST-10c, LTS-6).
//
// Covers: the switch (404 when off, start-up refuses bad settings); a whole LoRA job from offer to verdict with sealed
// data and adapter; who sees and may post what (CWE-639, CWE-863): copied offers and claims, other people's files, jobs
// for named machines; content checks of files (CWE-345); credits: held, paid once, given back, paid when the requester
// stays silent, never created (CWE-362); limits (CWE-770); the ledger relay for records signed by the Rust writer;
// restart, a changed file on disk (NIST SI-7, CWE-636) and what the sweep removes (NIST SI-12).
package gateway

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
)

// boardTest is a gateway with a board, a movable clock and signing keys.
type boardTest struct {
	*env
	now time.Time
	seq map[byte]int64 // next chain place per signing key
	at  map[byte]string
}

func newBoardTest(t *testing.T, dir string, mod func(*Config)) *boardTest {
	t.Helper()
	b := &boardTest{now: time.Now().Truncate(time.Second), seq: map[byte]int64{}, at: map[byte]string{}}
	b.env = setup(t, func(c *Config) {
		c.Fabric = defaultFabric()
		c.Fabric.TrainBoard, c.Fabric.TrainBoardDir = "on", dir
		c.Fabric.TrainBoardFileMB, c.Fabric.TrainBoardQuotaMB = 1, 2
		c.KeyRateRPS, c.KeyRateBurst = 1000, 1000
		if mod != nil {
			mod(c)
		}
	})
	if b.gw.train == nil {
		t.Fatalf("the board did not open: %v", b.gw.initErr)
	}
	b.gw.train.now = func() time.Time { return b.now }
	if b.gw.Cfg.CreditsHoldDays == 7.5 {
		b.gw.credits = newCreditLedger(7.5, "")
		b.gw.credits.now = func() time.Time { return b.now }
		b.gw.train.ledger = b.gw.credits
	}
	return b
}

// withCredits asks for a contributor ledger. The test opens it itself: the switch GATEWAY_CREDITS needs a node listener,
// which has nothing to do with the board.
func withCredits(c *Config) { c.CreditsHoldDays = 7.5 }

func trainKey(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
}

func trainPub(n byte) string { return hex.EncodeToString(trainKey(n).Public().(ed25519.PublicKey)) }

func cidOf(s string) string { return sharepkg.CIDOf([]byte(s)) }

func (b *boardTest) time(d time.Duration) string { return b.now.Add(d).UTC().Format(time.RFC3339) }

// sign makes a statement (no chain).
func (b *boardTest) sign(key byte, format string, body map[string]any) []byte {
	b.t.Helper()
	return b.seal(key, map[string]any{"format": format, "body": body})
}

// record makes a ledger record at the next place of the key's chain.
func (b *boardTest) record(key byte, format string, body map[string]any) []byte {
	b.t.Helper()
	chain := map[string]any{"seq": b.seq[key], "created_at": b.time(0)}
	if b.seq[key] > 0 {
		chain["prev"] = b.at[key]
	}
	raw := b.seal(key, map[string]any{"format": format, "chain": chain, "body": body})
	b.seq[key], b.at[key] = b.seq[key]+1, sharepkg.CIDOf(raw)
	return raw
}

func (b *boardTest) seal(key byte, doc map[string]any) []byte {
	b.t.Helper()
	payload, err := sharepkg.Canonical(doc)
	if err != nil {
		b.t.Fatal(err)
	}
	doc["sig"] = map[string]any{"public_key": trainPub(key), "signature": hex.EncodeToString(ed25519.Sign(trainKey(key), payload))}
	raw, err := sharepkg.Canonical(doc)
	if err != nil {
		b.t.Fatal(err)
	}
	return raw
}

func (b *boardTest) offer(key byte, account string, edit func(map[string]any)) []byte {
	body := map[string]any{"account": account, "bases": []any{}, "board": b.gw.train.id, "created_at": b.time(0),
		"data_key": cidOf("data key"), "disk_mb": int64(1000), "expires_at": b.time(24 * time.Hour), "max_hours": int64(4),
		"open": true, "price": int64(0), "ram_mb": int64(8000), "vram_mb": int64(0)}
	if edit != nil {
		edit(body)
	}
	return b.sign(key, sharepkg.LoraOfferFormat, body)
}

func (b *boardTest) job(key byte, price int64, providers ...string) []byte {
	names, placement, class := []any{}, "open", "public"
	for _, p := range providers {
		names, placement, class = append(names, p), "trusted", "trusted"
	}
	return b.record(key, sharepkg.LoraJobFormat, map[string]any{"base_cid": cidOf("base"), "data": map[string]any{
		"sha256": strings.Repeat("ab", 32), "bytes": int64(100_000), "rows": int64(40), "class": class, "heldout_rows": int64(4)},
		"placement": placement, "providers": names, "settings": map[string]any{}, "needs": map[string]any{},
		"price_cap": price, "expires_at": b.time(48 * time.Hour)})
}

func (b *boardTest) claim(key byte, job string) []byte {
	return b.claimWith(key, job, cidOf("data key"))
}

func (b *boardTest) claimWith(key byte, job, dataKey string) []byte {
	return b.record(key, sharepkg.LoraClaimFormat, map[string]any{"job_cid": job, "data_key": dataKey,
		"valid_until": b.time(12 * time.Hour)})
}

func (b *boardTest) result(key byte, job, claim string, adapter, receipt []byte) []byte {
	body := map[string]any{"job_cid": job, "claim_cid": claim, "kept": adapter != nil, "reason": "time_limit",
		"data_wiped": true, "hardware": "test cpu", "wall_ms": int64(5)}
	if adapter != nil {
		body["reason"], body["loss"] = "kept", map[string]any{"before_micro": int64(2_000_000), "after_micro": int64(1_500_000)}
		body["adapter_cid"], body["receipt_cid"] = sharepkg.CIDOf(adapter), sharepkg.CIDOf(receipt)
	}
	return b.record(key, sharepkg.LoraResultFormat, body)
}

func (b *boardTest) verdict(key byte, result string, accepted bool) []byte {
	after, reason := int64(1_500_000), "accepted"
	if !accepted {
		after, reason = 2_100_000, "loss_gain_too_small"
	}
	return b.record(key, sharepkg.LoraVerdictFormat, map[string]any{"result_cid": result, "heldout_rows": int64(4),
		"loss": map[string]any{"before_micro": int64(2_000_000), "after_micro": after}, "accepted": accepted, "reason": reason})
}

// sealed is a package with a valid header for the claim and filler in place of ciphertext, which the board cannot read.
func (b *boardTest) sealed(from, to byte, job string, edit func(map[string]any)) []byte {
	body := map[string]any{"suite": sharepkg.LoraSuite, "job_cid": job, "from": trainPub(from), "to": trainPub(to),
		"data_key": cidOf("data key"), "epk": strings.Repeat("cd", 32), "ct": strings.Repeat("ef", 1088),
		"bytes": int64(100_000), "created_at": b.time(0)}
	if edit != nil {
		edit(body)
	}
	head := b.sign(from, sharepkg.LoraDataFormat, body)
	out := append([]byte("NXLORADATA1\n"), binary.BigEndian.AppendUint32(nil, uint32(len(head)))...)
	return append(append(out, head...), make([]byte, 100_000+2*16)...)
}

func (b *boardTest) post(key string, raw []byte, query ...string) resp {
	return b.callRaw("POST", "/v1/training/records"+strings.Join(query, ""), raw, "Authorization", "Bearer "+key)
}

func (b *boardTest) put(key, cid string, raw []byte) resp {
	return b.callRaw("PUT", "/v1/training/files/"+cid, raw, "Authorization", "Bearer "+key)
}

func (b *boardTest) want(r resp, status int, code string) resp {
	b.t.Helper()
	got := ""
	if e, ok := r.json["error"].(map[string]any); ok {
		got, _ = e["code"].(string)
	}
	if r.status != status || got != code {
		b.t.Fatalf("want %d %q, got %d %s", status, code, r.status, r.text)
	}
	return r
}

func (b *boardTest) id(key string) string { return b.gw.Keys.Authenticate(key).ID }

func (b *boardTest) credits(key string) (balance, pending int64) {
	v := b.gw.credits.view(b.id(key))
	if v == nil {
		return 0, 0
	}
	return v["balance"].(int64), v["pending"].(int64)
}

func (b *boardTest) give(key string, tokens int64) { b.gw.credits.refund(b.id(key), tokens) }

func TestTrainBoardOffAndSettings(t *testing.T) {
	e := setup(t, nil)
	for _, p := range []string{"/v1/training", "/v1/training/records", "/v1/training/demand"} {
		if r := e.call("GET", p, e.userKey(-1), nil); r.status != 404 {
			t.Fatalf("off: %s gave %d", p, r.status)
		}
	}
	for name, edit := range map[string]func(*FabricConfig){
		"unknown word":     func(f *FabricConfig) { f.TrainBoard = "yes" },
		"no folder":        func(f *FabricConfig) { f.TrainBoardDir = "" },
		"no file size":     func(f *FabricConfig) { f.TrainBoardFileMB = 0 },
		"quota below file": func(f *FabricConfig) { f.TrainBoardQuotaMB = 100 },
	} {
		f := defaultFabric()
		f.TrainBoard, f.TrainBoardDir, f.TrainBoardFileMB, f.TrainBoardQuotaMB = "on", "/tmp/x", 256, 4096
		if err := f.validate(); err != nil {
			t.Fatalf("good settings refused: %v", err)
		}
		if edit(&f); f.validate() == nil {
			t.Errorf("%s: start-up must refuse it", name)
		}
	}
}

// TestTrainBoardWholeJob runs one paid job from the offer to the verdict, with a second provider and a stranger who try
// what they may not.
func TestTrainBoardWholeJob(t *testing.T) {
	const asker, worker, other = 4, 5, 6 // signing keys
	b := newBoardTest(t, t.TempDir(), withCredits)
	ask, work, second, stranger := b.userKey(-1), b.userKey(-1), b.userKey(-1), b.userKey(-1)
	b.give(ask, 1000)
	b.want(b.callRaw("GET", "/v1/training", nil), 401, "unauthenticated")

	// Offers: only from the key they name, and only for this board.
	good := b.offer(worker, b.id(work), func(m map[string]any) { m["price"] = int64(300) })
	b.want(b.post(stranger, good), 403, "other_account")
	b.want(b.post(work, b.offer(worker, b.id(work), func(m map[string]any) { m["board"] = strings.Repeat("0", 32) })), 409, "other_board")
	b.want(b.post(work, good), 201, "")
	b.want(b.post(second, b.offer(other, b.id(second), nil)), 201, "")
	// An older offer of the same provider cannot come back.
	old := b.offer(worker, b.id(work), func(m map[string]any) { m["created_at"], m["price"] = b.time(-time.Hour), int64(1) })
	b.want(b.post(work, old), 409, "conflict")

	// The job takes its price cap from the balance.
	jobRaw := b.job(asker, 400)
	job := sharepkg.CIDOf(jobRaw)
	b.want(b.post(stranger, jobRaw), 402, "not_enough_credits")
	b.want(b.post(ask, jobRaw), 201, "")
	if bal, _ := b.credits(ask); bal != 600 {
		t.Fatalf("balance after the job: %d", bal)
	}
	b.want(b.post(ask, jobRaw), 200, "") // the same bytes again change nothing
	if bal, _ := b.credits(ask); bal != 600 {
		t.Fatalf("the cap was taken twice: %d", bal)
	}

	// Claims: from the offer's key only.
	claimRaw := b.claim(worker, job)
	claim := sharepkg.CIDOf(claimRaw)
	b.want(b.post(stranger, claimRaw), 403, "no_offer")
	b.want(b.post(work, claimRaw), 201, "")
	b.want(b.post(work, b.claim(worker, job)), 409, "conflict")
	claim2Raw := b.claim(other, job)
	b.want(b.post(second, claim2Raw), 201, "")
	if v := b.call("GET", "/v1/training/records?kind=nexus-lora-job-v1", stranger, nil); !strings.Contains(v.text, `"state":"claimed"`) {
		t.Fatalf("job summary: %s", v.text)
	}
	if v := b.call("GET", "/v1/training/records", stranger, nil); strings.Contains(v.text, b.id(work)) || strings.Contains(v.text, b.id(ask)) {
		t.Fatal("a key id of another key was shown (CWE-359)")
	}

	// The data: sealed by the requester to exactly this claim.
	pkg := b.sealed(asker, worker, job, nil)
	b.want(b.put(stranger, claim, pkg), 404, "not_found")
	b.want(b.put(work, claim, pkg), 404, "not_found")
	b.want(b.put(ask, claim, b.sealed(asker, other, job, nil)), 400, "bad_file")          // sealed to the other provider
	b.want(b.put(ask, claim, b.sealed(other, worker, job, nil)), 400, "bad_file")         // sealed by somebody else
	b.want(b.put(ask, claim, append(bytes.Clone(pkg), "plain text"...)), 400, "bad_file") // something behind the package
	b.want(b.put(ask, claim, pkg[:len(pkg)-1]), 400, "bad_file")
	b.want(b.put(ask, claim, []byte(`{"q":"a plain row"}`)), 400, "bad_file")
	b.want(b.put(ask, claim, pkg), 201, "")
	if r := b.call("GET", "/v1/training/files/"+claim, work, nil); r.status != 200 || r.text != string(pkg) {
		t.Fatalf("the provider cannot fetch its data: %d", r.status)
	}
	for _, k := range []string{second, stranger, adminKey} {
		b.want(b.call("GET", "/v1/training/files/"+claim, k, nil), 404, "not_found")
	}
	b.want(b.call("DELETE", "/v1/training/records/"+job, ask, nil), 409, "conflict") // work has begun

	// The result, the adapter and its receipt.
	adapter, receipt := []byte("adapter bytes"), []byte("receipt bytes")
	resultRaw := b.result(worker, job, claim, adapter, receipt)
	result := sharepkg.CIDOf(resultRaw)
	b.want(b.put(work, sharepkg.CIDOf(adapter), adapter), 404, "not_found") // nothing names it yet
	b.want(b.post(second, resultRaw), 403, "forbidden")
	b.want(b.post(work, resultRaw), 201, "")
	b.want(b.put(work, sharepkg.CIDOf(adapter), receipt), 400, "bad_file")
	b.want(b.put(second, sharepkg.CIDOf(adapter), adapter), 404, "not_found")
	b.want(b.put(work, sharepkg.CIDOf(adapter), adapter), 201, "")
	b.want(b.put(work, sharepkg.CIDOf(receipt), receipt), 201, "")
	b.want(b.call("GET", "/v1/training/files/"+claim, work, nil), 404, "not_found") // sealed data went with the result
	if r := b.call("GET", "/v1/training/files/"+sharepkg.CIDOf(adapter), ask, nil); r.text != string(adapter) {
		t.Fatalf("the requester cannot fetch the adapter: %d", r.status)
	}
	b.want(b.call("GET", "/v1/training/files/"+sharepkg.CIDOf(adapter), stranger, nil), 404, "not_found")

	// The verdict pays the provider its price, ends the other claim and gives the rest back.
	wordRaw := b.verdict(asker, result, true)
	b.want(b.post(work, wordRaw), 403, "forbidden")
	b.want(b.post(ask, wordRaw), 201, "")
	b.want(b.post(ask, b.verdict(asker, result, false)), 409, "conflict")
	paid := func() {
		t.Helper()
		bal, _ := b.credits(ask)
		if _, pending := b.credits(work); bal != 700 || pending != 300 {
			t.Fatalf("after the job: requester %d, provider %d pending", bal, pending)
		}
	}
	paid()
	b.now = b.now.Add(13 * time.Hour) // the other claim would have run out by now: nothing is booked twice
	b.gw.train.sweep()
	b.gw.train.sweep()
	paid()
	if v := b.call("GET", "/v1/training/records?job="+job, stranger, nil); !strings.Contains(v.text, `"state":"done"`) ||
		!strings.Contains(v.text, `"accepted":true`) || len(v.json["data"].([]any)) != 5 {
		t.Fatalf("the finished job: %s", v.text)
	}
	// The served bytes are the signed ones, so the reader needs no trust in the board.
	r := b.call("GET", "/v1/training/records/"+result, stranger, nil)
	if rec, err := sharepkg.VerifyDistilRecord([]byte(r.text), sharepkg.Policy{}); err != nil || rec.Signer != trainPub(worker) {
		t.Fatalf("served record: %v", err)
	}
	b.want(b.call("DELETE", "/v1/training/records/"+result, work, nil), 409, "conflict")
}

func TestTrainBoardCreditsAreMovedNeverMade(t *testing.T) {
	const asker, worker = 4, 5
	adapter, receipt := []byte("adapter"), []byte("receipt")
	run := func(t *testing.T, after func(b *boardTest, ask, work, job, claim string)) (balance, pending int64) {
		b := newBoardTest(t, t.TempDir(), withCredits)
		ask, work := b.userKey(-1), b.userKey(-1)
		b.give(ask, 500)
		b.want(b.post(work, b.offer(worker, b.id(work), func(m map[string]any) {
			m["price"], m["expires_at"] = int64(200), b.time(20*24*time.Hour)
		})), 201, "")
		jobRaw := b.job(asker, 250)
		job := sharepkg.CIDOf(jobRaw)
		b.want(b.post(ask, jobRaw), 201, "")
		claimRaw := b.claim(worker, job)
		b.want(b.post(work, claimRaw), 201, "")
		claim := sharepkg.CIDOf(claimRaw)
		after(b, ask, work, job, claim)
		b.now = b.now.Add(5 * 24 * time.Hour) // past the job's last moment
		b.gw.train.sweep()
		balance, _ = b.credits(ask)
		_, pending = b.credits(work)
		return balance, pending
	}
	send := func(b *boardTest, ask, job, claim string) {
		b.want(b.put(ask, claim, b.sealed(asker, worker, job, nil)), 201, "")
	}
	deliver := func(b *boardTest, ask, work, job, claim string) string {
		send(b, ask, job, claim)
		raw := b.result(worker, job, claim, adapter, receipt)
		b.want(b.post(work, raw), 201, "")
		b.want(b.put(work, sharepkg.CIDOf(adapter), adapter), 201, "")
		b.want(b.put(work, sharepkg.CIDOf(receipt), receipt), 201, "")
		return sharepkg.CIDOf(raw)
	}
	fetch := func(b *boardTest, ask string) {
		if r := b.call("GET", "/v1/training/files/"+sharepkg.CIDOf(adapter), ask, nil); r.status != 200 {
			b.t.Fatal(r.text)
		}
	}
	for _, c := range []struct {
		name             string
		after            func(b *boardTest, ask, work, job, claim string)
		balance, pending int64
	}{
		{"nobody sent the data", func(*boardTest, string, string, string, string) {}, 500, 0},
		{"the provider never answered", func(b *boardTest, ask, _, job, claim string) { send(b, ask, job, claim) }, 500, 0},
		{"the training failed", func(b *boardTest, ask, work, job, claim string) {
			send(b, ask, job, claim)
			b.want(b.post(work, b.result(worker, job, claim, nil, nil)), 201, "")
		}, 500, 0},
		{"rejected after measuring", func(b *boardTest, ask, work, job, claim string) {
			res := deliver(b, ask, work, job, claim)
			fetch(b, ask)
			b.want(b.post(ask, b.verdict(asker, res, false)), 201, "")
		}, 500, 0},
		{"accepted", func(b *boardTest, ask, work, job, claim string) {
			b.want(b.post(ask, b.verdict(asker, deliver(b, ask, work, job, claim), true)), 201, "")
		}, 300, 200},
		{"fetched and silent, within the week", func(b *boardTest, ask, work, job, claim string) {
			deliver(b, ask, work, job, claim)
			fetch(b, ask)
		}, 250, 0},
		{"fetched and silent for a week", func(b *boardTest, ask, work, job, claim string) {
			deliver(b, ask, work, job, claim)
			fetch(b, ask)
			b.now = b.now.Add(3 * 24 * time.Hour)
		}, 300, 200},
		{"withdrawn before anyone got the data", func(b *boardTest, ask, _, job, _ string) {
			b.want(b.call("DELETE", "/v1/training/records/"+job, ask, nil), 200, "")
		}, 500, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			if bal, pend := run(t, c.after); bal != c.balance || pend != c.pending {
				t.Errorf("requester %d (want %d), provider %d (want %d)", bal, c.balance, pend, c.pending)
			}
		})
	}
	// The ledger file follows every booking at once: after a crash nobody has credits that the board holds too.
	file := filepath.Join(t.TempDir(), "credits.json")
	b := newBoardTest(t, t.TempDir(), withCredits)
	b.gw.credits.file = file
	ask := b.userKey(-1)
	b.give(ask, 500)
	onDisk := func(want int64) {
		t.Helper()
		l := newCreditLedger(7.5, file)
		if err := l.load(); err != nil || l.recs[b.id(ask)] == nil || l.recs[b.id(ask)].Balance != want {
			t.Fatalf("the file does not say %d: %v %+v", want, err, l.recs[b.id(ask)])
		}
	}
	raw := b.job(asker, 200)
	b.want(b.post(ask, raw), 201, "")
	onDisk(300)
	b.want(b.call("DELETE", "/v1/training/records/"+sharepkg.CIDOf(raw), ask, nil), 200, "")
	onDisk(500)
	// Without credits a job may not name a price; a free one works.
	b = newBoardTest(t, t.TempDir(), nil)
	ask = b.userKey(-1)
	b.want(b.post(ask, b.job(asker, 1)), 409, "credits_off")
	b.want(b.post(ask, b.job(asker, 0)), 201, "")
}

// A provider signs one data key for a month. Every requester whose job it claims has to find that key with the claim.
func TestTrainBoardOneDataKeyServesManyClaims(t *testing.T) {
	const asker, worker = 4, 5
	dir := t.TempDir()
	b := newBoardTest(t, dir, nil)
	ask, work, other := b.userKey(-1), b.userKey(-1), b.userKey(-1)
	b.want(b.post(work, b.offer(worker, b.id(work), nil)), 201, "")
	keyRaw := b.sign(worker, sharepkg.LoraDataKeyFormat, map[string]any{"suite": sharepkg.LoraSuite, "x25519": strings.Repeat("ab", 32),
		"mlkem768": strings.Repeat("cd", 1184), "created_at": b.time(0), "expires_at": b.time(720 * time.Hour)})
	keyCID := sharepkg.CIDOf(keyRaw)
	var claims, jobs []string
	for range 2 {
		// For this machine only, so the second job also shows who may read the shared record.
		jobRaw := b.job(asker, 0, trainPub(worker))
		b.want(b.post(ask, jobRaw), 201, "")
		claimRaw := b.claimWith(worker, sharepkg.CIDOf(jobRaw), keyCID)
		b.want(b.post(work, claimRaw), 201, "")
		jobs, claims = append(jobs, sharepkg.CIDOf(jobRaw)), append(claims, sharepkg.CIDOf(claimRaw))
		b.want(b.post(work, keyRaw, "?claim="+claims[len(claims)-1]), 201, "")
		b.want(b.post(work, keyRaw, "?claim="+claims[len(claims)-1]), 200, "") // the same again changes nothing
	}
	b.want(b.post(ask, keyRaw, "?claim="+claims[1]), 200, "") // already there, and visible to the requester
	b.want(b.post(other, keyRaw, "?claim="+claims[1]), 409, "conflict")
	found := func(when string, n int) {
		t.Helper()
		for i := range n {
			r := b.call("GET", "/v1/training/records?kind="+sharepkg.LoraDataKeyFormat+"&job="+jobs[i], ask, nil)
			if data := r.json["data"].([]any); len(data) != 1 || data[0].(map[string]any)["claim"] != claims[i] {
				t.Fatalf("%s: job %d has no key for its claim: %s", when, i, r.text)
			}
		}
		if r := b.call("GET", "/v1/training/records/"+keyCID, ask, nil); r.text != string(keyRaw) {
			t.Fatalf("%s: %d", when, r.status)
		}
		b.want(b.call("GET", "/v1/training/records/"+keyCID, other, nil), 404, "not_found")
	}
	found("posted", 2)
	b.want(b.call("DELETE", "/v1/training/records/"+keyCID, work, nil), 409, "conflict")

	again, err := newTrainBoard(dir, 1, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	again.now = b.gw.train.now
	b.gw.train = again
	found("after a restart", 2)

	// The key goes with the last claim that needs it, not with the first.
	file := filepath.Join(dir, "records", keyCID+".json")
	b.want(b.call("DELETE", "/v1/training/records/"+claims[1], work, nil), 200, "")
	found("after one claim went", 1)
	b.want(b.call("DELETE", "/v1/training/records/"+jobs[0], ask, nil), 200, "")
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("the file of a record without a claim stays: %v", err)
	}
	if n := len(again.recs) + len(again.shared); n != 2 { // the offer and the second job
		t.Fatalf("%d entries are left", n)
	}
}

func TestTrainBoardJobsForNamedMachinesStayPrivate(t *testing.T) {
	const asker, worker, other = 4, 5, 6
	b := newBoardTest(t, t.TempDir(), nil)
	ask, work, stranger := b.userKey(-1), b.userKey(-1), b.userKey(-1)
	b.want(b.post(work, b.offer(worker, b.id(work), func(m map[string]any) { m["open"] = false })), 201, "")
	b.want(b.post(stranger, b.offer(other, b.id(stranger), nil)), 201, "")
	jobRaw := b.job(asker, 0, trainPub(worker))
	job := sharepkg.CIDOf(jobRaw)
	b.want(b.post(ask, jobRaw), 201, "")
	// The named machine sees it, a stranger does not, and learns nothing by claiming.
	if r := b.call("GET", "/v1/training/records?job="+job, work, nil); len(r.json["data"].([]any)) != 1 {
		t.Fatalf("named provider: %s", r.text)
	}
	if r := b.call("GET", "/v1/training/records", stranger, nil); strings.Contains(r.text, job) || strings.Contains(r.text, trainPub(worker)) {
		t.Fatalf("a stranger sees the job or the closed offer: %s", r.text)
	}
	b.want(b.call("GET", "/v1/training/records/"+job, stranger, nil), 404, "not_found")
	b.want(b.post(stranger, b.claim(other, job)), 409, "unknown_reference")
	b.want(b.post(stranger, b.claim(other, cidOf("no such job"))), 409, "unknown_reference")
	b.want(b.post(work, b.claim(worker, job)), 201, "")
	// A closed offer does not take jobs of the open network.
	openRaw := b.job(asker, 0)
	b.want(b.post(ask, openRaw), 201, "")
	b.want(b.post(work, b.claim(worker, sharepkg.CIDOf(openRaw))), 409, "offer_not_open")
	// A job whose data may not leave the requester's machine is refused, although it is signed (CWE-200).
	b.want(b.post(ask, b.record(asker, sharepkg.LoraJobFormat, map[string]any{"base_cid": cidOf("base"),
		"data":      map[string]any{"sha256": strings.Repeat("ab", 32), "bytes": int64(10), "rows": int64(2), "class": "private"},
		"placement": "open", "providers": []any{}, "settings": map[string]any{}, "needs": map[string]any{},
		"price_cap": int64(0), "expires_at": b.time(time.Hour)})), 400, "bad_record")
}

// TestTrainBoardComparesTwoTrainings: the same training on two machines, and who may say whether they agree (LTS-7).
func TestTrainBoardComparesTwoTrainings(t *testing.T) {
	const asker, worker, other = 4, 5, 6
	dir := t.TempDir()
	b := newBoardTest(t, dir, nil)
	ask, work, second := b.userKey(-1), b.userKey(-1), b.userKey(-1)
	b.want(b.post(work, b.offer(worker, b.id(work), nil)), 201, "")
	b.want(b.post(second, b.offer(other, b.id(second), nil)), 201, "")
	train := func(poster string, signer byte, provider string, by byte, adapter []byte) (job, result string) {
		t.Helper()
		j := b.job(signer, 0)
		b.want(b.post(poster, j), 201, "")
		c := b.claim(by, sharepkg.CIDOf(j))
		b.want(b.post(provider, c), 201, "")
		r := b.result(by, sharepkg.CIDOf(j), sharepkg.CIDOf(c), adapter, []byte("receipt"))
		b.want(b.post(provider, r), 201, "")
		return sharepkg.CIDOf(j), sharepkg.CIDOf(r)
	}
	compare := func(signer byte, one, two string, distance int64, agrees bool) []byte {
		return b.record(signer, sharepkg.LoraReplayFormat, map[string]any{"result_cid": one, "second_cid": two,
			"same_weights": distance == 0, "distance_micro": distance, "agrees": agrees})
	}
	job, first := train(ask, asker, work, worker, []byte("adapter 1"))
	_, again := train(ask, asker, second, other, []byte("adapter 2"))
	_, failed := train(ask, asker, second, other, nil)
	_, foreign := train(work, worker, second, other, []byte("adapter 3"))

	good := compare(asker, first, again, 3_100, true)
	b.want(b.post(work, good), 403, "forbidden")                                           // a copy by another key
	b.want(b.post(work, compare(worker, first, again, 900_000, false)), 403, "forbidden")  // not the one who asked
	b.want(b.post(ask, compare(asker, first, foreign, 0, true)), 409, "unknown_reference") // somebody else's training
	b.want(b.post(ask, compare(asker, first, cidOf("nothing"), 0, true)), 409, "unknown_reference")
	b.want(b.post(ask, compare(asker, first, job, 0, true)), 409, "unknown_reference") // no result
	b.want(b.post(ask, compare(asker, first, failed, 0, true)), 409, "conflict")       // it has no adapter
	b.want(b.post(ask, compare(asker, first, again, 900_000, true)), 400, "bad_record")
	b.want(b.post(ask, good), 201, "")
	b.want(b.post(ask, compare(asker, first, again, 0, true)), 409, "conflict") // said once
	v := b.call("GET", "/v1/training/records?job="+job+"&kind="+sharepkg.LoraReplayFormat, second, nil)
	for _, want := range []string{`"agrees":true`, `"distance_micro":3100`, `"second":"` + again + `"`} {
		if !strings.Contains(v.text, want) {
			t.Fatalf("summary without %s: %s", want, v.text)
		}
	}
	b.want(b.call("DELETE", "/v1/training/records/"+sharepkg.CIDOf(good), ask, nil), 409, "conflict") // it stays
	if again, err := newTrainBoard(dir, 1, 2, nil); err != nil || again.recs[sharepkg.CIDOf(good)] == nil {
		t.Fatalf("restart: %v", err)
	}
}

// TestTrainBoardCarriesTheLedger posts the records that the Rust writer signed (sharepkg/testdata).
func TestTrainBoardCarriesTheLedger(t *testing.T) {
	dir := t.TempDir()
	b := newBoardTest(t, dir, nil)
	k, reader := b.userKey(-1), b.userKey(-1)
	vec := func(name string) []byte {
		raw, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/sharepkg/testdata/distil-" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	names := []string{"plan", "result", "check", "plan-hybrid", "result-paired", "effect"}
	for _, n := range names {
		b.want(b.post(k, vec(n)), 201, "")
	}
	bad := bytes.Replace(vec("result"), []byte(`"kept":true`), []byte(`"kept":false`), 1)
	b.want(b.post(k, bad), 400, "bad_record")
	b.want(b.post(k, bytes.Repeat([]byte("x"), trainMaxRecord+1)), 413, "too_large")
	b.want(b.post(k, vec("job-heldout")), 409, "not_valid_now") // its time is over
	b.want(b.post(k, vec("claim")), 409, "unknown_reference")
	b.want(b.post(k, vec("replay")), 409, "unknown_reference")
	if v := b.call("GET", "/v1/training/records?kind=nexus-distil-effect-v1", reader, nil); !strings.Contains(v.text, `"improved":true`) ||
		!strings.Contains(v.text, `"axis":"math"`) {
		t.Fatalf("effect summary: %s", v.text)
	}
	// Pages follow the order of arrival.
	seen, after := []string{}, "0"
	for i := 0; i < 10; i++ {
		r := b.call("GET", "/v1/training/records?limit=2&after="+after, reader, nil)
		for _, x := range r.json["data"].([]any) {
			seen = append(seen, x.(map[string]any)["cid"].(string))
		}
		after = fmt.Sprint(int64(r.json["next"].(float64)))
		if r.json["more"] != true {
			break
		}
	}
	if len(seen) != len(names) || seen[0] != sharepkg.CIDOf(vec("plan")) || seen[4] != sharepkg.CIDOf(vec("result-paired")) {
		t.Fatalf("pages: %v", seen)
	}
	for _, q := range []string{"?job=x", "?signer=x", "?after=-1", "?limit=0", "?limit=1000"} {
		b.want(b.call("GET", "/v1/training/records"+q, reader, nil), 400, "invalid_request")
	}
	// Only the key that posted a record, or an admin, takes it back.
	b.want(b.call("DELETE", "/v1/training/records/"+seen[2], reader, nil), 404, "not_found")
	b.want(b.call("DELETE", "/v1/training/records/"+seen[2], k, nil), 200, "")
	b.want(b.call("GET", "/v1/training/records/"+seen[2], reader, nil), 404, "not_found")

	// A restart keeps the board, its id and the order, and removes what a crash left behind.
	stray := filepath.Join(dir, "files", "upload.1.tmp")
	if err := os.WriteFile(stray, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := newTrainBoard(dir, 1, 2, nil)
	if err != nil || again.id != b.gw.train.id || len(again.recs) != 5 || again.next != b.gw.train.next {
		t.Fatalf("restart: %v", err)
	}
	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Fatal("a half upload stayed")
	}
	// SECURITY: a record changed on disk stops start-up (NIST SI-7, CWE-636).
	p := filepath.Join(dir, "records", seen[0]+".json")
	if err := os.WriteFile(p, append(vec("plan"), ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newTrainBoard(dir, 1, 2, nil); err == nil {
		t.Fatal("a changed record was accepted")
	}
}

func TestTrainBoardLimits(t *testing.T) {
	const asker, worker = 4, 5
	b := newBoardTest(t, t.TempDir(), nil)
	ask, work := b.userKey(-1), b.userKey(-1)
	b.want(b.post(work, b.offer(worker, b.id(work), nil)), 201, "")
	jobs := []string{}
	for i := 0; i < trainMaxOpenJobs; i++ {
		raw := b.job(asker, 0)
		b.want(b.post(ask, raw), 201, "")
		jobs = append(jobs, sharepkg.CIDOf(raw))
	}
	b.want(b.post(ask, b.job(asker, 0)), 409, "limit_reached")
	// Two files of 1 MiB do not fit into the quota of 2 MiB beside the package of a third job.
	claims := []string{}
	for i := 0; i < 3; i++ {
		raw := b.claim(worker, jobs[i])
		b.want(b.post(work, raw), 201, "")
		claims = append(claims, sharepkg.CIDOf(raw))
		b.want(b.put(ask, claims[i], b.sealed(asker, worker, jobs[i], nil)), 201, "")
	}
	big := make([]byte, 1<<20)
	res := b.result(worker, jobs[0], claims[0], big, []byte("receipt"))
	b.want(b.post(work, res), 201, "")
	b.want(b.put(work, sharepkg.CIDOf(big), append(big, 1)), 413, "too_large")
	b.want(b.put(work, sharepkg.CIDOf(big), big), 201, "")
	big2 := bytes.Repeat([]byte{1}, 1<<20)
	b.want(b.post(work, b.result(worker, jobs[1], claims[1], big2, []byte("receipt two"))), 201, "")
	b.want(b.put(work, sharepkg.CIDOf(big2), big2), 507, "storage_full")
	b.now = b.now.Add(trainKeepFiles + time.Hour)
	b.gw.train.sweep()
	if b.gw.train.stored != 0 || len(b.gw.train.files) != 0 || b.gw.train.incoming != 0 {
		t.Fatalf("files after thirty days: %d bytes, %d files", b.gw.train.stored, len(b.gw.train.files))
	}
	b.now = b.now.Add(trainKeepJobs)
	b.gw.train.sweep()
	if len(b.gw.train.recs) != 0 || len(b.gw.train.threads) != 0 {
		t.Fatalf("records after the jobs are over: %d", len(b.gw.train.recs))
	}
	if list, _ := os.ReadDir(b.gw.train.path("records")); len(list) != 0 {
		t.Fatalf("%d record files stayed", len(list))
	}
}

// TestTrainBoardFileErrorsNameNoPaths: what the disk or the connection says stays in the gateway (CWE-209).
func TestTrainBoardFileErrorsNameNoPaths(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		text   string
	}{
		{&fs.PathError{Op: "write", Path: "/srv/board/files/x.tmp", Err: syscall.ENOSPC}, 507, "the file could not be stored"},
		{errors.New("read tcp 10.0.0.1:8080->10.0.0.2:5555: i/o timeout"), 400, "the file was refused (unreadable)"},
		{errors.New("other_claim"), 400, "the file was refused (other_claim)"},
	} {
		if e := refusedFile(c.err, trainPackage, "key"); e.status != c.status || e.msg != c.text {
			t.Errorf("%v: %d %q", c.err, e.status, e.msg)
		}
	}
}

func TestTrainDemand(t *testing.T) {
	climbBestMu.Lock()
	saved := climbBestStats
	climbBestStats = map[string]map[string]*rungCount{
		"code": {"small": {pass: 30, fail: 45}, "large": {pass: 24, fail: 1}},
		"docs": {"small": {pass: 200, fail: 100}},
		"test": {"small": {pass: 10, fail: 39}},
	}
	climbBestMu.Unlock()
	t.Cleanup(func() { climbBestMu.Lock(); climbBestStats = saved; climbBestMu.Unlock() })
	d := trainDemand()["data"].([]Map)
	// "test" has 49 results, one too few; "large" has too few of its own.
	if len(d) != 2 || d[0]["task_class"] != "code" || d[0]["share"] != 0.25 || d[1]["share"] != 0.75 {
		t.Fatalf("classes: %v", d)
	}
	if tiers := d[0]["tiers"].([]Map); len(tiers) != 1 || tiers[0]["tier"] != "small" || tiers[0]["pass"] != 0.4 {
		t.Fatalf("tiers: %v", d[0])
	}
}
