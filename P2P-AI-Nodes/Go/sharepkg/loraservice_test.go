// File: P2P-AI-Nodes/Go/sharepkg/loraservice_test.go
// Purpose: cross-language checks of the statements around a LoRA job (loraservice.go, row LTS-6): an offer, a data key
// and a sealed package written by the Rust nexus-distil (testdata/lora-*, its test `statements_for_the_go_reader`)
// verify here with the same content ids, and edited, swapped or rule-breaking ones are refused.
// Security exercised: CWE-347 (tampering, one statement passed as another), CWE-757 (require-PQ, unknown suite), CWE-345
// (exact package size), CWE-613 (validity), CWE-400 (size caps). The keys behind the vectors are throwaway test keys and
// are not in this repository.
package sharepkg

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// packageFront returns the readable front of the sealed package vector and the whole file.
func packageFront(t *testing.T) (front, file []byte) {
	t.Helper()
	file = vec(t, "lora-package.nxl")
	n, err := LoraPackageHead(file[:16])
	if err != nil {
		t.Fatal(err)
	}
	return file[:n], file
}

func TestRustLoraStatementsVerify(t *testing.T) {
	job, err := VerifyDistilRecord(vec(t, "lora-sealed-job.json"), Policy{})
	if err != nil || job.Placement != "trusted" || len(job.Providers) != 2 {
		t.Fatalf("job: %v %+v", err, job)
	}
	o, err := VerifyLoraOffer(vec(t, "lora-offer.json"), Policy{})
	if err != nil || o.Hybrid || !o.Open || o.Price != 40 || o.MaxHours != 4 || o.RAMMB != 8192 || o.VRAMMB != 0 ||
		o.DiskMB != 20000 || len(o.Bases) != 2 || o.Board != "0123456789abcdef0123456789abcdef" ||
		o.Account != "key_provider-1" || !ValidCID(o.HostCard) || o.ExpiresAt != "2026-12-29T12:00:00Z" ||
		o.CID != CIDOf(vec(t, "lora-offer.json")) {
		t.Fatalf("offer: %v %+v", err, o)
	}
	if _, err := VerifyLoraOffer(vec(t, "lora-offer.json"), Policy{RequirePQ: true}); err != ErrPQRequired {
		t.Fatalf("require-pq must refuse an Ed25519-only offer: %v", err)
	}
	h, err := VerifyLoraOffer(vec(t, "lora-offer-hybrid.json"), Policy{RequirePQ: true})
	if err != nil || !h.Hybrid || h.Board != o.Board {
		t.Fatalf("hybrid offer: %v %+v", err, h)
	}
	k, err := VerifyLoraDataKey(vec(t, "lora-datakey.json"), Policy{})
	if err != nil || k.Signer != o.Signer {
		t.Fatalf("data key: %v %+v", err, k)
	}
	front, file := packageFront(t)
	p, err := VerifyLoraPackage(front, Policy{})
	// The package is what the four other files say: this job, from its signer, to this provider's key.
	if err != nil || p.JobCID != job.CID || p.Signer != job.Signer || p.To != k.Signer || p.DataKey != k.CID ||
		p.Bytes != 65636 || p.Size != int64(len(file)) {
		t.Fatalf("package: %v %+v, file %d", err, p, len(file))
	}
}

func TestLoraStatementsEditedOrSwappedRefused(t *testing.T) {
	front, _ := packageFront(t)
	offer, key := vec(t, "lora-offer.json"), vec(t, "lora-datakey.json")
	readers := map[string]func([]byte) error{
		"offer":   func(b []byte) error { _, err := VerifyLoraOffer(b, Policy{}); return err },
		"datakey": func(b []byte) error { _, err := VerifyLoraDataKey(b, Policy{}); return err },
		"package": func(b []byte) error { _, err := VerifyLoraPackage(b, Policy{}); return err },
	}
	files := map[string][]byte{"offer": offer, "datakey": key, "package": front}
	for name, good := range files {
		for i := range good {
			b := bytes.Clone(good)
			b[i] ^= 1
			if readers[name](b) == nil {
				t.Fatalf("%s: edited byte %d accepted", name, i)
			}
		}
		// SECURITY: a signature over one kind of statement is worth nothing for another (CWE-347).
		for other, read := range readers {
			if (read(good) == nil) != (other == name) {
				t.Errorf("%s read as %s", name, other)
			}
		}
		if readers[name](append(bytes.Clone(good), ' ')) == nil || readers[name](good[:len(good)-1]) == nil {
			t.Errorf("%s: a longer or shorter file was accepted", name)
		}
	}
	if err := readers["offer"](bytes.Repeat([]byte(" "), MaxLoraStatement+1)); errText(err) != "too_big" {
		t.Errorf("size cap: %v", err)
	}
	stripped := bytes.Replace(vec(t, "lora-offer-hybrid.json"), []byte(`"pq_alg":"ml-dsa-65",`), nil, 1)
	if readers["offer"](stripped) == nil {
		t.Error("an offer with half of its post-quantum part was accepted")
	}
	// The announced header length is capped before anything is read for it (CWE-789).
	for _, n := range []uint32{0, 1, MaxLoraStatement + 1, 1<<32 - 1} {
		head := bytes.Clone(front[:16])
		binary.BigEndian.PutUint32(head[12:], n)
		if _, err := LoraPackageHead(head); err == nil {
			t.Errorf("header length %d accepted", n)
		}
	}
	if _, err := LoraPackageHead(front[:15]); err == nil {
		t.Error("a front of 15 bytes was accepted")
	}
}

// TestLoraRulesHoldForSignedStatements signs rule-breaking statements with a valid key, so only the rule refuses them.
func TestLoraRulesHoldForSignedStatements(t *testing.T) {
	sk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, ed25519.SeedSize))
	own := hex.EncodeToString(sk.Public().(ed25519.PublicKey))
	type m = map[string]any
	cid := func(s string) string { return CIDOf([]byte(s)) }
	many := []any{}
	for range loraMaxBases + 1 {
		many = append(many, cid("x"))
	}
	for _, c := range []struct {
		name, file, code string
		edit             func(body m)
	}{
		{"unchanged offer", "lora-offer.json", "", func(m) {}},
		{"an offer without a card", "lora-offer.json", "", func(b m) { delete(b, "host_card") }},
		{"an offer that names no model", "lora-offer.json", "", func(b m) { b["bases"] = []any{} }},
		{"thirty days", "lora-offer.json", "", func(b m) { b["expires_at"] = "2027-01-21T12:00:00Z" }},
		{"a second longer", "lora-offer.json", "bad_validity", func(b m) { b["expires_at"] = "2027-01-21T12:00:01Z" }},
		{"ends before it starts", "lora-offer.json", "bad_validity", func(b m) { b["expires_at"] = b["created_at"] }},
		{"another time zone", "lora-offer.json", "bad_validity", func(b m) { b["expires_at"] = "2026-12-29T12:00:00+01:00" }},
		{"unknown field", "lora-offer.json", "unknown_field", func(b m) { b["note"] = "hello" }},
		{"no board", "lora-offer.json", "bad_board", func(b m) { delete(b, "board") }},
		{"a board that is no id", "lora-offer.json", "bad_board", func(b m) { b["board"] = "https://example.org" }},
		{"an account that is no id", "lora-offer.json", "bad_account", func(b m) { b["account"] = "a b" }},
		{"negative price", "lora-offer.json", "bad_price", func(b m) { b["price"] = int64(-1) }},
		{"price as text", "lora-offer.json", "bad_price", func(b m) { b["price"] = "40" }},
		{"no hours", "lora-offer.json", "bad_max_hours", func(b m) { b["max_hours"] = int64(0) }},
		{"25 hours", "lora-offer.json", "bad_max_hours", func(b m) { b["max_hours"] = int64(25) }},
		{"open as a number", "lora-offer.json", "bad_open", func(b m) { b["open"] = int64(1) }},
		{"card that is no id", "lora-offer.json", "bad_host_card", func(b m) { b["host_card"] = "../card" }},
		{"model twice", "lora-offer.json", "bad_bases", func(b m) { b["bases"] = []any{cid("a"), cid("a")} }},
		{"too many models", "lora-offer.json", "bad_bases", func(b m) { b["bases"] = many }},
		{"unchanged data key", "lora-datakey.json", "", func(m) {}},
		{"weaker suite", "lora-datakey.json", "bad_suite", func(b m) { b["suite"] = "x25519-only" }},
		{"short x25519 key", "lora-datakey.json", "bad_x25519", func(b m) { b["x25519"] = "00" }},
		{"no post-quantum key", "lora-datakey.json", "bad_mlkem768", func(b m) { b["mlkem768"] = "" }},
		{"unchanged package", "package", "bad_from", func(m) {}}, // another key cannot sign for the requester
		{"own package", "package", "", func(b m) { b["from"] = own }},
		{"no data", "package", "bad_bytes", func(b m) { b["from"], b["bytes"] = own, int64(0) }},
		{"too much data", "package", "bad_bytes", func(b m) { b["from"], b["bytes"] = own, maxLoraData+1 }},
		{"job that is no id", "package", "bad_job_cid", func(b m) { b["from"], b["job_cid"] = own, "job" }},
		{"package with a weaker suite", "package", "bad_suite", func(b m) { b["from"], b["suite"] = own, "none" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			var raw []byte
			if c.file == "package" {
				front, _ := packageFront(t)
				raw = front[16:]
			} else {
				raw = vec(t, c.file)
			}
			obj, err := canonicalObject(raw)
			if err != nil {
				t.Fatal(err)
			}
			body := obj["body"].(m)
			delete(obj, "sig")
			c.edit(body)
			signed := signDistil(t, obj, sk)
			switch {
			case c.file == "package":
				front := binary.BigEndian.AppendUint32([]byte(loraMagic), uint32(len(signed)))
				_, err = VerifyLoraPackage(append(front, signed...), Policy{})
			case c.file == "lora-datakey.json":
				_, err = VerifyLoraDataKey(signed, Policy{})
			default:
				_, err = VerifyLoraOffer(signed, Policy{})
			}
			if errText(err) != c.code {
				t.Errorf("got %q, want %q", errText(err), c.code)
			}
		})
	}
}
