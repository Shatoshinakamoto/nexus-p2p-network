package teleport

// fuzz_test.go -- everything that reads bytes from another machine, with random ones. The manifest is fuzzed behind a good
// signature, as a stolen machine of the fleet could send it. What is accepted must keep every rule.
//
//	go test ./internal/teleport -run '^$' -fuzz '^FuzzReadHead$' -fuzztime 30s -fuzzminimizetime=10x
//
// The last flag matters: by default Go spends up to a minute on making each interesting input shorter, and for the
// manifest that eats the whole run (measured: 20 inputs in 15 s without the flag, about 340,000 with it).

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var fuzzKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

func fuzzManifest(now time.Time) Manifest {
	empty := strings.Repeat("0", 64)
	return Manifest{Schema: Schema, PackID: strings.Repeat("a", 32), FleetID: strings.Repeat("b", 64), From: deviceHex(fuzzKey), To: strings.Repeat("c", 64),
		Created: now.UTC().Format(time.RFC3339), Expires: now.Add(time.Hour).UTC().Format(time.RFC3339), Repo: "project", Branch: "main", Remote: "https://example.invalid/x",
		Head: strings.Repeat("1", 40), Base: []string{strings.Repeat("2", 40)}, Commits: 1, Bundle: Blob{Size: 5, SHA256: empty}, Tree: Tree{Files: 1, Bytes: 1, SHA256: empty},
		Files: []File{{Path: "a/b", State: StateNew, Size: 1, SHA256: empty}, {Path: "c", State: StateDeleted}}, LeftOut: []string{"x"}}
}

func FuzzReadHead(f *testing.F) {
	now := time.Now().Truncate(time.Second)
	m := fuzzManifest(now)
	raw, err := json.Marshal(&m)
	if err != nil {
		f.Fatal(err)
	}
	if _, err := ReadHead(bytes.NewReader(sealRaw(fuzzKey, raw)), now, DefaultMaxPack); err != nil {
		f.Fatal("the first example is no good manifest: ", err)
	}
	f.Add(raw, true)
	f.Add(bytes.Replace(raw, []byte("a/b"), []byte("../b"), 1), true)
	f.Add(bytes.Replace(raw, []byte(`"size":1`), []byte(`"size":9223372036854775807`), 1), true)
	f.Add(sealRaw(fuzzKey, raw), false)
	f.Fuzz(func(t *testing.T, b []byte, sign bool) {
		if len(b) > 1<<20 {
			return
		}
		if sign {
			b = sealRaw(fuzzKey, b)
		}
		const limit = 1 << 20
		h, err := ReadHead(bytes.NewReader(b), now, limit)
		if err != nil {
			if Word(err) == "" || strings.ContainsAny(err.Error(), "\x00\x1b\r") {
				t.Fatalf("refusal: %q", err)
			}
			return
		}
		m := &h.Manifest
		if n := m.bodySize(); n < 0 || n > limit {
			t.Fatalf("a body of %d bytes", n)
		}
		for _, x := range m.Files {
			if CheckPath(x.Path) != nil {
				t.Fatalf("path %q", x.Path)
			}
		}
		if checkComponent(m.Repo) != nil || checkBranch(m.Branch) != nil || m.From == m.To || len(h.Digest) != 64 {
			t.Fatalf("manifest %+v", m)
		}
		if text := m.Describe("", true); strings.ContainsAny(text, "\x00\x1b\r") {
			t.Fatalf("text for the person: %q", text)
		}
	})
}

func FuzzBundleHeader(f *testing.F) {
	id := strings.Repeat("ab", 20)
	f.Add([]byte(bundleMagic + "-" + id + " x\n" + id + " HEAD\n\nPACK"))
	f.Add([]byte(bundleMagic + id + " HEAD\n" + id + " refs/heads/x\n\nPACK"))
	f.Add([]byte("# v3 git bundle\n@object-format=sha256\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bufio.NewReader(bytes.NewReader(b))
		head, base, err := bundleHeader(r)
		if err != nil {
			if Word(err) != RefusedBundle {
				t.Fatal(err)
			}
			return
		}
		// What was read is exactly one HEAD and the bases, and the reader stands right behind the empty line.
		lines := strings.Split(string(b[:len(b)-r.Buffered()]), "\n")
		if len(b) <= 4096 && (len(lines) != len(base)+4 || lines[len(lines)-2] != "" || lines[len(lines)-3] != head+" HEAD") {
			t.Fatalf("%q was read as %s %q", b, head, base)
		}
		for _, x := range append(base, head) {
			if !isHex(x, 40) {
				t.Fatalf("id %q", x)
			}
		}
	})
}

func FuzzReceiptAndMessage(f *testing.F) {
	m := fuzzManifest(time.Now())
	key := fuzzKey
	m.From, m.To = m.To, m.From
	r := signReceipt(key, &m, strings.Repeat("0", 64), "project", time.Now())
	raw, _ := json.Marshal(r)
	f.Add(raw)
	line, _ := json.Marshal(message{T: "done", Receipt: &r})
	f.Add(append(line, '\n'))
	f.Add([]byte(`{"t":"refused","word":"cut"}` + "\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := ParseReceipt(b); err == nil {
			pub, _ := hex.DecodeString(r.To)
			sig, _ := hex.DecodeString(r.Sig)
			if !ed25519.Verify(pub, r.signed(), sig) || checkComponent(r.Folder) != nil {
				t.Fatalf("receipt %+v", r)
			}
		}
		if _, err := next(bufio.NewReaderSize(bytes.NewReader(b), maxMessage)); err != nil && strings.ContainsAny(err.Error(), "\x00\x1b\r\n") {
			t.Fatalf("%q", err)
		}
	})
}
