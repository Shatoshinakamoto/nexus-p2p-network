package fleet

// vector_test.go — the shared fleet log vector (SHP-N1): testdata/fleet-log-vector.json holds signed ops with their
// exact signed bytes, hashes, the state each log must show and ops that must be refused with their code. This test
// builds the file again from fixed test seeds and compares it byte for byte; the node module's
// internal/fleet/vector_test.go reads the same file. A change of the format, a rule or a bound on either side fails.
//
// Regenerate after an intended format change (and copy fleet.go to the node module):
//
//	FLEET_VECTOR_WRITE=1 go test ./internal/fleet -run TestFleetSharedVector
//
// Security: the seeds are public test values (one repeated byte), never real keys (CWE-798). Ed25519 is deterministic
// (RFC 8032), so the signatures are pinned too (NIST SI-7).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"
)

const vectorFile = "testdata/fleet-log-vector.json"

type vecKey struct {
	SeedHex  string `json:"seed_hex"`
	Public   string `json:"public"`
	DeviceID string `json:"device_id"`
}
type vecOp struct {
	By        string `json:"by"` // name of the signing key
	Op        Op     `json:"op"`
	SignedHex string `json:"signed_hex"`
	Hash      string `json:"hash"`
}
type vecCase struct {
	Name  string  `json:"name"`
	Ops   []vecOp `json:"ops"`
	State State   `json:"state"`
}
type vecReject struct {
	Name  string `json:"name"`
	After string `json:"after"` // name of the case whose log the op is offered to
	Op    Op     `json:"op"`
	Code  string `json:"code"`
}
type fleetVector struct {
	About    string            `json:"about"`
	Domain   string            `json:"domain"`
	Version  int               `json:"version"`
	Now      int64             `json:"now"`
	Labels   []string          `json:"labels"`
	Bounds   map[string]int    `json:"bounds"`
	Keys     map[string]vecKey `json:"keys"`
	Cases    []vecCase         `json:"cases"`
	Rejected []vecReject       `json:"rejected"`
}

func buildVector(t *testing.T) fleetVector {
	t.Helper()
	v := fleetVector{About: "SHP-N1 fleet log test vector; seeds are public test values. Built by P2P-AI-Gateways/Go/internal/fleet/vector_test.go",
		Domain: Domain, Version: Version, Now: 1_800_000_000, Labels: Labels, Keys: map[string]vecKey{},
		Bounds: map[string]int{"max_ops": MaxOps, "remove_reserve": RemoveReserve, "max_members": MaxMembers,
			"max_tips": MaxTips, "max_batch": MaxBatch, "max_clock_skew_s": int(MaxClockSkew / time.Second), "min_issued_at": minIssued}}
	at := time.Unix(v.Now, 0)
	priv := map[string]ed25519.PrivateKey{}
	for i, n := range []string{"phone", "laptop", "server", "stranger"} {
		k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		priv[n] = k
		pub := hex.EncodeToString(k.Public().(ed25519.PublicKey))
		v.Keys[n] = vecKey{hex.EncodeToString(k.Seed()), pub, DeviceID(pub)}
	}
	mk := func(by string, parent *Op, kind, dev, label string) Op {
		o := Op{V: Version, Kind: kind, Device: v.Keys[dev].Public, Label: label, IssuedAt: v.Now, Prev: zeroHash}
		if parent != nil {
			o.Seq, o.Prev = parent.Seq+1, parent.Hash()
		}
		return Sign(o, priv[by])
	}
	add := func(name string, by []string, ops ...Op) {
		l, c := New(), vecCase{Name: name}
		for i, o := range ops {
			if _, err := l.Add(o, at); err != nil {
				t.Fatalf("%s op %d: %v", name, i, err)
			}
			c.Ops = append(c.Ops, vecOp{by[i], o, hex.EncodeToString(o.SignedBytes()), o.Hash()})
		}
		c.State = l.State()
		v.Cases = append(v.Cases, c)
	}
	g := mk("phone", nil, KindAdd, "phone", "mobile")
	al := mk("phone", &g, KindAdd, "laptop", "work")
	as := mk("laptop", &al, KindAdd, "server", "")
	ls := mk("phone", &as, KindLabel, "server", "home")
	p := "phone"
	add("chain", []string{p, p, "laptop", p}, g, al, as, ls)
	// The stolen laptop keeps signing while the phone, which has not seen that, removes it: the server never joined.
	rl := mk("phone", &al, KindRemove, "laptop", "")
	add("removal-wins", []string{p, p, "laptop", p, p}, g, al, as, ls, rl)
	// The phone saw the server join before it removed the laptop: the server stays.
	add("removal-keeps-seen", []string{p, p, "laptop", p}, g, al, as, mk("phone", &as, KindRemove, "laptop", ""))
	add("locked", []string{p, p, p, "laptop"}, g, al, rl, mk("laptop", &al, KindRemove, "phone", ""))

	rej := func(name, after, code string, o Op) { v.Rejected = append(v.Rejected, vecReject{name, after, o, code}) }
	forged := mk("stranger", &ls, KindAdd, "stranger", "")
	rej("stranger-signs", "chain", "not_member", forged)
	forged.Signer = v.Keys["phone"].Public
	rej("forged-signer", "chain", "bad_signature", forged)
	relabel := mk("phone", &ls, KindLabel, "server", "lab")
	relabel.Label = "work"
	rej("label-changed-after-signing", "chain", "bad_signature", relabel)
	rej("removed-key-returns", "removal-keeps-seen", "removed_device", mk("phone", &v.Cases[2].Ops[3].Op, KindAdd, "laptop", ""))
	bad := Op{V: Version, Seq: 4, Prev: ls.Hash(), Kind: KindLabel, Device: v.Keys["server"].Public, Label: "Work", IssuedAt: v.Now}
	rej("label-not-listed", "chain", "bad_label", Sign(bad, priv[p]))
	bad.Label, bad.IssuedAt = "work", v.Now+3600
	rej("from-the-future", "chain", "bad_time", Sign(bad, priv[p]))
	bad.IssuedAt, bad.Seq = v.Now, 5
	rej("seq-gap", "chain", "bad_seq", Sign(bad, priv[p]))
	rej("other-genesis", "chain", "other_fleet", mk("stranger", nil, KindAdd, "stranger", ""))
	return v
}

func TestFleetSharedVector(t *testing.T) {
	v := buildVector(t)
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if os.Getenv("FLEET_VECTOR_WRITE") == "1" {
		if err := os.WriteFile(vectorFile, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(vectorFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Fatal("the fleet format or rules no longer match " + vectorFile + " (see the header of this file)")
	}
	logs := map[string]*Log{}
	at := time.Unix(v.Now, 0)
	for _, c := range v.Cases {
		l := New()
		for _, o := range c.Ops {
			if _, err := l.Add(o.Op, at); err != nil {
				t.Fatal(err)
			}
		}
		logs[c.Name] = l
	}
	for _, r := range v.Rejected {
		if _, err := logs[r.After].Add(r.Op, at); ErrCode(err) != r.Code {
			t.Errorf("%s: %v, want %s", r.Name, err, r.Code)
		}
	}
	// CheckUnsigned agrees with Add on the rules, needs no signature and stores nothing.
	l := logs["chain"]
	n, o := l.Len(), v.Rejected[2].Op
	o.Sig = ""
	if err := l.CheckUnsigned(o, at); err != nil || l.Len() != n {
		t.Errorf("CheckUnsigned: %v, %d ops", err, l.Len())
	}
	if err := l.CheckUnsigned(v.Rejected[0].Op, at); ErrCode(err) != "not_member" {
		t.Errorf("CheckUnsigned let a stranger sign: %v", err)
	}
}
