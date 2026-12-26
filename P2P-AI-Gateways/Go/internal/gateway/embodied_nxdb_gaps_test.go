// embodied_nxdb_gaps_test.go — the gap board (embodied_gaps.go) and the one of NXDB's own server
// (`nxdb serve --embodied`, NXDB-68) must agree, so that a node's reports mean the same on both.
//
// Input: P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-gaps-vector.json, written by nexus-database
// crates/nxdb/tests/embodied_network.rs (test keys only). It holds
//   - single report bodies and whether a board takes them (CWE-20): the whole intent menu, limits, null, fractions,
//     text, repeated keys, text after the object;
//   - 360 reports of 14 reporters, and the exact lists they lead to: k-anonymity for rows and, on its own, for the
//     reachability median (CWE-359), one entry per reporter (CWE-294), medians, rounding and order;
//   - one signed report. This gateway knows a reporter by their API key and takes the bare body; `nxdb serve` gives
//     one token to many machines, so there the report is signed. The test checks the signed message as a program that
//     reports to `nxdb serve` has to build it (CWE-347).
package gateway

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"reflect"
	"testing"
)

type gapVector struct {
	MinReporters int `json:"min_reporters"`
	Taken        Map `json:"taken"`
	Signed       struct {
		Report   string `json:"report"`
		Signer   string `json:"signer"` // the field node_key of the request
		SignedAt int64  `json:"signed_at"`
		Sig      string `json:"sig"`
	} `json:"signed"`
	Bodies []struct {
		Why  string `json:"why"`
		Text string `json:"text"`
		OK   bool   `json:"ok"`
	} `json:"bodies"`
	Reports [][2]json.RawMessage `json:"reports"`
	Answers []struct {
		Kind   string `json:"kind"`
		App    string `json:"app"`
		Answer Map    `json:"answer"`
	} `json:"answers"`
}

func TestNXDBGapsVector(t *testing.T) {
	raw, err := os.ReadFile("../../../../P2P-AI-Nodes/Go/embodiedpack/testdata/nxdb-gaps-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v gapVector
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Bodies) < 40 || len(v.Reports) < 300 || len(v.Answers) < 5 {
		t.Fatalf("gap vector: %v (%d bodies, %d reports, %d answers)", err, len(v.Bodies), len(v.Reports), len(v.Answers))
	}

	e := commonsEnv(t, "")
	if e.gw.gaps.k != v.MinReporters {
		t.Fatalf("k: gateway %d, vector %d", e.gw.gaps.k, v.MinReporters)
	}
	key := e.userKey(-1)
	for _, b := range v.Bodies {
		r := e.callRaw("POST", "/v1/embodied/gaps", []byte(b.Text), "Authorization", "Bearer "+key)
		if (r.status == 200) != b.OK || (b.OK && !reflect.DeepEqual(r.json, v.Taken)) {
			t.Errorf("%s: want ok=%v, got %d %s", b.Why, b.OK, r.status, r.text)
		}
	}

	e = commonsEnv(t, "")
	keys := map[string]string{}
	for i, rep := range v.Reports {
		by := string(rep[0])
		if keys[by] == "" {
			keys[by] = e.userKey(-1)
		}
		if r := e.callRaw("POST", "/v1/embodied/gaps", rep[1], "Authorization", "Bearer "+keys[by]); r.status != 200 {
			t.Fatalf("report %d: %d %s", i, r.status, r.text)
		}
	}
	for _, a := range v.Answers {
		q := url.Values{"kind": {a.Kind}, "app": {a.App}}.Encode()
		if r := e.call("GET", "/v1/embodied/gaps?"+q, keys["0"], nil); r.status != 200 || !reflect.DeepEqual(r.json, a.Answer) {
			want, _ := json.Marshal(a.Answer)
			t.Errorf("list %s: %d\n got %s\nwant %s", q, r.status, r.text, want)
		}
	}

	pub, err1 := hex.DecodeString(v.Signed.Signer)
	sig, err2 := hex.DecodeString(v.Signed.Sig)
	msg := fmt.Sprintf("NXDB-GAP-REPORT-V1\n%s\n%d\n%s", v.Signed.Signer, v.Signed.SignedAt, v.Signed.Report)
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, []byte(msg), sig) {
		t.Error("the signed report does not verify")
	}
}
