package fleet

// fleet_test.go -- the node's copy of the fleet rules (SHP-N1): byte-identical to the gateway's file, the same shared
// vector, and this module's own reading and writing of log files (file.go).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const gwFleet = "../../../../P2P-AI-Gateways/Go/internal/fleet/"

// readGateway reads a file of the gateway module; a lone node checkout skips (as internal/guardrail/copy_test.go).
func readGateway(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(gwFleet + name)
	if os.IsNotExist(err) {
		if _, derr := os.Stat(gwFleet); derr != nil {
			t.Skip("gateway tree not present")
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNodeCopyIsIdentical(t *testing.T) {
	for _, name := range []string{"fleet.go", "ask.go"} { // ask.go: this module signs what the gateway checks (SHP-N6)
		ours, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ours, readGateway(t, name)) {
			t.Fatalf("%s differs from P2P-AI-Gateways/Go/internal/fleet/%s: copy it again", name, name)
		}
	}
}

type vector struct {
	Domain  string         `json:"domain"`
	Version int            `json:"version"`
	Now     int64          `json:"now"`
	Labels  []string       `json:"labels"`
	Bounds  map[string]int `json:"bounds"`
	Keys    map[string]struct {
		SeedHex  string `json:"seed_hex"`
		Public   string `json:"public"`
		DeviceID string `json:"device_id"`
	} `json:"keys"`
	Cases []struct {
		Name string `json:"name"`
		Ops  []struct {
			By        string `json:"by"`
			Op        Op     `json:"op"`
			SignedHex string `json:"signed_hex"`
			Hash      string `json:"hash"`
		} `json:"ops"`
		State State `json:"state"`
	} `json:"cases"`
	Rejected []struct {
		Name, After, Code string
		Op                Op
	} `json:"rejected"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	var v vector
	if err := json.Unmarshal(readGateway(t, "testdata/fleet-log-vector.json"), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 4 || len(v.Rejected) < 8 {
		t.Fatalf("vector too small: %d cases, %d refusals", len(v.Cases), len(v.Rejected))
	}
	return v
}

// ops returns a case's ops as a carrier's JSON.
func (v vector) ops(t *testing.T, i int) []byte {
	t.Helper()
	var ops []Op
	for _, o := range v.Cases[i].Ops {
		ops = append(ops, o.Op)
	}
	b, _ := json.Marshal(map[string]any{"object": "fleet.log", "head": "ignored", "ops": ops, "state": map[string]any{"locked": true}})
	return b
}

func TestSharedVector(t *testing.T) {
	v := loadVector(t)
	at := time.Unix(v.Now, 0)
	bounds := map[string]int{"max_ops": MaxOps, "remove_reserve": RemoveReserve, "max_members": MaxMembers,
		"max_tips": MaxTips, "max_batch": MaxBatch, "max_clock_skew_s": int(MaxClockSkew / time.Second), "min_issued_at": minIssued}
	if v.Domain != Domain || v.Version != Version || !reflect.DeepEqual(v.Labels, Labels) || !reflect.DeepEqual(v.Bounds, bounds) {
		t.Fatal("domain, version, labels or bounds differ from the vector")
	}
	logs := map[string]*Log{}
	for i, c := range v.Cases {
		for _, o := range c.Ops {
			k := v.Keys[o.By]
			seed, _ := hex.DecodeString(k.SeedHex)
			unsigned := o.Op
			unsigned.Signer, unsigned.Sig = "", ""
			// This module, signing the same fields with the same key, makes exactly the gateway's bytes.
			if got := Sign(unsigned, ed25519.NewKeyFromSeed(seed)); got != o.Op || got.Hash() != o.Hash ||
				hex.EncodeToString(got.SignedBytes()) != o.SignedHex || DeviceID(k.Public) != k.DeviceID {
				t.Fatalf("%s: signing seq %d gives other bytes", c.Name, o.Op.Seq)
			}
		}
		l, err := Parse(v.ops(t, i), at)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if st := l.State(); !reflect.DeepEqual(st, c.State) {
			t.Fatalf("%s: state %+v, want %+v", c.Name, st, c.State)
		}
		logs[c.Name] = l
	}
	for _, r := range v.Rejected {
		if _, err := logs[r.After].Add(r.Op, at); ErrCode(err) != r.Code {
			t.Errorf("%s: %v, want %s", r.Name, err, r.Code)
		}
	}
}

func TestParseRefusesWhatDoesNotVerify(t *testing.T) {
	v := loadVector(t)
	at := time.Unix(v.Now, 0)
	good := string(v.ops(t, 0))
	for name, in := range map[string]string{
		"not json": "x", "no ops": `{"fleet_id":""}`, "ops not a list": `{"ops":{}}`,
		"unknown op field": strings.Replace(good, `"op":"add"`, `"op":"add","admin":true`, 1),
		"tampered label":   strings.Replace(good, `"label":"work"`, `"label":"home"`, 1),
		"cut from the middle": func() string {
			var m map[string]any
			_ = json.Unmarshal([]byte(good), &m)
			ops := m["ops"].([]any)
			b, _ := json.Marshal(map[string]any{"ops": append(ops[:1:1], ops[2:]...)})
			return string(b)
		}(),
		"too large": good + strings.Repeat(" ", MaxLogBytes),
	} {
		if in == good {
			t.Fatalf("%s: the case changed nothing", name)
		}
		if _, err := Parse([]byte(in), at); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if l, err := Parse([]byte(`{"ops":[]}`), at); err != nil || l.Len() != 0 {
		t.Errorf("empty log: %v", err)
	}
}

func TestFileRoundTripAndNoRollback(t *testing.T) {
	v := loadVector(t)
	at := time.Unix(v.Now, 0)
	dir := t.TempDir()
	p := filepath.Join(dir, "fleet.json")
	if _, err := LoadFile(p, at); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	removed, _ := Parse(v.ops(t, 1), at) // removal-wins
	if err := removed.SaveFile(p); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(p, at)
	if err != nil || !reflect.DeepEqual(got.State(), removed.State()) {
		t.Fatalf("round trip: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Fatalf("temporary files left: %v", left)
	}
	// An older copy (the same ops without the remove) changes nothing for a device that has seen the remove.
	older, _ := Parse(v.ops(t, 0), at)
	if err := got.Absorb(older.Ops(), at); err != nil || !reflect.DeepEqual(got.State(), removed.State()) {
		t.Fatalf("an older copy brought a removed device back: %v", err)
	}
	if keys := got.State().PublicKeys(); len(keys) != 1 || keys[0] != v.Keys["phone"].Public {
		t.Fatalf("public keys: %v", keys)
	}
	if _, err := LoadFile(dir, at); err == nil {
		t.Fatal("a folder was read as a log")
	}
}

// TestLoadNearlyFullLog: a log whose reserved slots were used by removes loads again (removes sit before later adds in
// seq order), while a new add to it is still refused.
func TestLoadNearlyFullLog(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	me := hex.EncodeToString(k.Public().(ed25519.PublicKey))
	devs := make([]string, 65)
	for i := range devs {
		devs[i] = hex.EncodeToString(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(100 + i)}, 32)).Public().(ed25519.PublicKey))
	}
	l := New()
	var last Op
	put := func(parent Op, kind, dev string) Op {
		o := Op{V: Version, Kind: kind, Device: dev, IssuedAt: at.Unix(), Prev: zeroHash}
		if l.Len() > 0 {
			o.Seq, o.Prev = parent.Seq+1, parent.Hash()
		}
		o = Sign(o, k)
		if _, err := l.Add(o, at); err != nil {
			t.Fatalf("op %d: %v", l.Len(), err)
		}
		return o
	}
	last = put(last, KindAdd, me)
	for _, d := range devs {
		last = put(last, KindAdd, d)
	}
	fork := last
	for l.Len() < MaxOps-RemoveReserve {
		last = put(last, KindLabel, me)
	}
	for i := 0; i < 20; i++ { // on an early branch: lower seq than the last labels
		fork = put(fork, KindRemove, devs[i])
	}
	b, _ := json.Marshal(map[string]any{"ops": l.Ops()})
	got, err := Parse(b, at)
	if err != nil || got.Len() != l.Len() || !reflect.DeepEqual(got.State(), l.State()) {
		t.Fatalf("a log a carrier may hold does not load: %v", err)
	}
	o := Op{V: Version, Kind: KindLabel, Device: me, IssuedAt: at.Unix(), Seq: last.Seq + 1, Prev: last.Hash()}
	if _, err := got.Add(Sign(o, k), at); ErrCode(err) != "full" {
		t.Fatalf("the remove reserve was given away: %v", err)
	}
}
