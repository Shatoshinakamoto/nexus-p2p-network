package dht

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

// ---- bencode ----

func TestBencodeRoundTrip(t *testing.T) {
	cases := []any{
		int64(0),
		int64(-1),
		int64(42),
		[]byte("spam"),
		[]byte(""),
		[]any{int64(1), []byte("a"), []any{}},
		map[string]any{"a": int64(1), "b": []byte("x")},
	}
	for _, c := range cases {
		enc, err := Encode(c)
		if err != nil {
			t.Fatalf("encode %v: %v", c, err)
		}
		dec, err := Decode(enc)
		if err != nil {
			t.Fatalf("decode %q: %v", enc, err)
		}
		re, err := Encode(dec)
		if err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if !bytes.Equal(enc, re) {
			t.Fatalf("round-trip mismatch: %q != %q", enc, re)
		}
	}
}

func TestBencodeCanonicalEncodingSortsKeys(t *testing.T) {
	enc, err := Encode(map[string]any{"b": int64(2), "a": int64(1), "ab": int64(3)})
	if err != nil {
		t.Fatal(err)
	}
	// Keys must appear in raw-byte order: "a","ab","b".
	if string(enc) != "d1:ai1e2:abi3e1:bi2ee" {
		t.Fatalf("non-canonical dict encoding: %q", enc)
	}
}

func TestBencodeRejectsHostileInput(t *testing.T) {
	bad := map[string]string{
		"empty":            "",
		"trailing":         "i1ee", // trailing byte after a value
		"leading zero":     "i03e", // non-canonical int
		"negative zero":    "i-0e", // "-0"
		"bare minus":       "i-e",  // "-"
		"unterminated int": "i123", // no 'e'
		"bad str len zero": "01:a", // leading zero in length
		"str len overflow": "99999999999999999999:x",
		"str past end":     "5:ab",         // declared 5, only 2 present
		"unsorted keys":    "d1:b0:1:a0:e", // b before a
		"dup keys":         "d1:a0:1:a0:e",
		"non-str key":      "di1e0:e", // integer key
		"unknown leader":   "x",
		"just e":           "e",
	}
	for name, s := range bad {
		if _, err := Decode([]byte(s)); err == nil {
			t.Fatalf("expected rejection for %s (%q)", name, s)
		}
	}
}

func TestBencodeDepthAndSizeBounds(t *testing.T) {
	// Over-deep nesting must be rejected (CWE-674).
	deep := strings.Repeat("l", MaxBencodeDepth+2) + strings.Repeat("e", MaxBencodeDepth+2)
	if _, err := Decode([]byte(deep)); err == nil {
		t.Fatalf("expected depth rejection")
	}
	// Over-size input must be rejected before parsing (CWE-400).
	big := make([]byte, MaxBencodeBytes+1)
	if _, err := Decode(big); err == nil {
		t.Fatalf("expected size rejection")
	}
}

// ---- node id / distance / compact ----

func TestNodeIDXorAndCloser(t *testing.T) {
	var target, a, b NodeID
	target[0] = 0x00
	a[0] = 0x01 // distance 0x01...
	b[0] = 0x80 // distance 0x80...
	if !target.Closer(a, b) {
		t.Fatalf("a (0x01) should be closer to 0x00 than b (0x80)")
	}
	if target.Closer(b, a) {
		t.Fatalf("b should not be closer than a")
	}
	if target.Closer(a, a) {
		t.Fatalf("equal distance must not be strictly closer")
	}
}

func TestCompactNodesRoundTripAndBounds(t *testing.T) {
	var id NodeID
	id[0] = 0xAB
	cs := []Contact{{ID: id, IP: net.IPv4(1, 2, 3, 4), Port: 6881}}
	enc, err := EncodeCompactNodes(cs)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) != compactNodeLen {
		t.Fatalf("expected %d bytes, got %d", compactNodeLen, len(enc))
	}
	got, err := ParseCompactNodes(enc)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].IP.Equal(net.IPv4(1, 2, 3, 4)) || got[0].Port != 6881 || got[0].ID != id {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	// A non-multiple length must fail closed (CWE-129).
	if _, err := ParseCompactNodes(enc[:len(enc)-1]); err == nil {
		t.Fatalf("expected rejection of truncated compact nodes")
	}
}

func TestParseCompactPeersValidatesLength(t *testing.T) {
	good := [][]byte{{1, 2, 3, 4, 0x1A, 0xE1}} // 6 bytes, port 6881
	ps, err := ParseCompactPeers(good)
	if err != nil || len(ps) != 1 || ps[0].Port != 6881 {
		t.Fatalf("good peer parse failed: %v %+v", err, ps)
	}
	if _, err := ParseCompactPeers([][]byte{{1, 2, 3}}); err == nil {
		t.Fatalf("expected rejection of short peer entry")
	}
}

// ---- routing table ----

func idWithPrefix(firstByte byte) NodeID {
	var id NodeID
	id[0] = firstByte
	id[NodeIDLen-1] = firstByte // make ids distinct even sharing prefix
	return id
}

func TestRoutingTableAddClosestAndSelfExclusion(t *testing.T) {
	self := idWithPrefix(0x00)
	rt := NewRoutingTable(self)

	if rt.Add(Contact{ID: self}) {
		t.Fatalf("table must never store the local node")
	}
	for i := 1; i <= 20; i++ {
		rt.Add(Contact{ID: idWithPrefix(byte(i)), IP: net.IPv4(10, 0, 0, byte(i)), Port: uint16(1000 + i)})
	}
	if rt.Len() == 0 {
		t.Fatalf("expected contacts to be stored")
	}
	target := idWithPrefix(0x01)
	closest := rt.Closest(target, 3)
	if len(closest) == 0 || len(closest) > 3 {
		t.Fatalf("expected 1..3 closest, got %d", len(closest))
	}
	// The exact-match id should be the single closest.
	if closest[0].ID != idWithPrefix(0x01) {
		t.Fatalf("closest to 0x01 should be 0x01 itself, got %x", closest[0].ID[0])
	}
}

func TestRoutingTableBucketIsBounded(t *testing.T) {
	self := NodeID{} // all-zero
	rt := NewRoutingTable(self)
	// Craft many ids that all share the same top bit pattern so they fall in one
	// bucket, then confirm the bucket never exceeds K (CWE-400).
	added := 0
	for i := 0; i < 100; i++ {
		var id NodeID
		id[0] = 0x01 // same bucket index for all (first differing bit at pos 7)
		id[NodeIDLen-1] = byte(i)
		if rt.Add(Contact{ID: id, Port: uint16(i)}) {
			added++
		}
	}
	if added > K {
		t.Fatalf("a single bucket kept %d > K(%d) contacts", added, K)
	}
}

func TestRoutingTableRefreshKnownContact(t *testing.T) {
	self := NodeID{}
	rt := NewRoutingTable(self)
	id := idWithPrefix(0x05)
	rt.Add(Contact{ID: id, Port: 1})
	before := rt.Len()
	if !rt.Add(Contact{ID: id, Port: 2}) { // same id, new port
		t.Fatalf("re-adding a known contact should return true")
	}
	if rt.Len() != before {
		t.Fatalf("re-adding a known contact must not change the count")
	}
}

// ---- KRPC ----

func TestKRPCPingRoundTrip(t *testing.T) {
	self := idWithPrefix(0x11)
	enc, err := BuildPingQuery([]byte("aa"), self)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMessage(enc)
	if err != nil {
		t.Fatal(err)
	}
	if m.Kind != KindQuery || m.Method != MethodPing || m.SenderID != self || string(m.Txn) != "aa" {
		t.Fatalf("ping parse mismatch: %+v", m)
	}
}

func TestKRPCFindNodeAndResponse(t *testing.T) {
	self := idWithPrefix(0x22)
	target := idWithPrefix(0x33)
	q, err := BuildFindNodeQuery([]byte("bb"), self, target)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMessage(q)
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != MethodFindNode || m.Target != target {
		t.Fatalf("find_node parse mismatch: %+v", m)
	}
	// Response with one compact node.
	nodes, _ := EncodeCompactNodes([]Contact{{ID: target, IP: net.IPv4(5, 6, 7, 8), Port: 1234}})
	r, err := BuildFindNodeResponse([]byte("bb"), self, nodes)
	if err != nil {
		t.Fatal(err)
	}
	rm, err := ParseMessage(r)
	if err != nil {
		t.Fatal(err)
	}
	if rm.Kind != KindResponse || rm.SenderID != self {
		t.Fatalf("response parse mismatch: %+v", rm)
	}
	got, err := ParseCompactNodes(rm.Nodes)
	if err != nil || len(got) != 1 || got[0].Port != 1234 {
		t.Fatalf("response nodes mismatch: %v %+v", err, got)
	}
}

func TestKRPCRejectsMalformed(t *testing.T) {
	self := idWithPrefix(0x44)
	// Build a valid ping then corrupt the shape via decode/rebuild.
	bad := [][]byte{
		[]byte("d1:ti1e1:y1:qe"),                        // txn is an int, not a string -> t missing as bytes
		[]byte("d1:t2:aa1:y1:ze"),                       // unknown kind 'z'
		[]byte("d1:t2:aa1:y1:q1:q4:ping1:ad3:id2:xxee"), // id not 20 bytes
		[]byte("d1:t2:aa1:y1:q1:q7:unknownqe"),          // unknown query method (and no 'a')
	}
	for i, b := range bad {
		if _, err := ParseMessage(b); err == nil {
			t.Fatalf("case %d: expected ParseMessage to reject %q", i, b)
		}
	}
	// A well-formed error message must parse.
	e, err := BuildErrorMessage([]byte("aa"), 201, "generic error")
	if err != nil {
		t.Fatal(err)
	}
	em, err := ParseMessage(e)
	if err != nil || em.Kind != KindError || em.ErrorCode != 201 || em.ErrorMsg != "generic error" {
		t.Fatalf("error round-trip mismatch: %v %+v", err, em)
	}
	_ = self
}

func TestKRPCAnnouncePeerValidation(t *testing.T) {
	self := idWithPrefix(0x55)
	ih := idWithPrefix(0x66)
	// Hand-build a valid announce_peer query.
	q, err := Encode(map[string]any{
		"t": []byte("cc"),
		"y": KindQuery,
		"q": MethodAnnouncePeer,
		"a": map[string]any{
			"id":        self[:],
			"info_hash": ih[:],
			"port":      int64(6881),
			"token":     []byte("tok"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMessage(q)
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != MethodAnnouncePeer || m.InfoHash != ih || m.Port != 6881 || string(m.Token) != "tok" {
		t.Fatalf("announce_peer parse mismatch: %+v", m)
	}
	// Out-of-range port must fail closed.
	bad, _ := Encode(map[string]any{
		"t": []byte("cc"), "y": KindQuery, "q": MethodAnnouncePeer,
		"a": map[string]any{"id": self[:], "info_hash": ih[:], "port": int64(70000), "token": []byte("t")},
	})
	if _, err := ParseMessage(bad); err == nil {
		t.Fatalf("expected rejection of out-of-range port")
	}
}
