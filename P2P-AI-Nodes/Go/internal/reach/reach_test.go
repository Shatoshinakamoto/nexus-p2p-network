package reach

// reach_test.go: tests for the STUN codec, the NAT check and the responder (phase 0 of ADR-026).
//
// Security tests: malformed and hostile datagrams (truncated, oversized, wrong cookie, wrong transaction, attribute
// past the end, too many attributes), answers from the wrong source, private-address STUN servers refused by
// default, and the responder's amplification and rate rules. FuzzParse runs the parser on random input.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"
)

// RFC 5769 section 2.2 test vector: a Binding success with XOR-MAPPED-ADDRESS 192.0.2.1:32853, a SOFTWARE
// attribute, MESSAGE-INTEGRITY and FINGERPRINT (the last two are ignored by this codec, but must be walked past).
const rfc5769IPv4 = "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b" +
	"7465737420766563746f7220002000080001a147e112a643" +
	"000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7" +
	"80280004c07d4c96"

// RFC 5769 section 2.3: the IPv6 form, 2001:db8:1234:5678:11:2233:4455:6677 port 32853.
const rfc5769IPv6 = "010100482112a442b7e7a701bc34d686fa87dfae8022000b" +
	"7465737420766563746f7220002000140002a1470113a9fa" +
	"a5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf1" +
	"1784c97c8292c275bfe3ed4180280004c8fb0b4c"

func rfcID(t *testing.T) TransactionID {
	t.Helper()
	var id TransactionID
	b, _ := hex.DecodeString("b7e7a701bc34d686fa87dfae")
	copy(id[:], b)
	return id
}

func TestParseRFC5769Vectors(t *testing.T) {
	for _, tc := range []struct{ msg, want string }{
		{rfc5769IPv4, "192.0.2.1:32853"},
		{rfc5769IPv6, "[2001:db8:1234:5678:11:2233:4455:6677]:32853"},
	} {
		b, _ := hex.DecodeString(tc.msg)
		got, err := ParseBindingResponse(b, rfcID(t))
		if err != nil || got.String() != tc.want {
			t.Fatalf("got %v %v, want %s", got, err, tc.want)
		}
	}
}

func TestBuildAndParseRoundTrip(t *testing.T) {
	id, _ := NewTransactionID()
	for _, s := range []string{"203.0.113.7:4500", "[2001:db8::42]:65535", "198.51.100.1:1"} {
		ap := netip.MustParseAddrPort(s)
		got, err := ParseBindingResponse(BuildBindingSuccess(id, ap), id)
		if err != nil || got != ap {
			t.Fatalf("%s: got %v %v", s, got, err)
		}
	}
	req := BuildBindingRequest(id)
	if gotID, ok := IsBindingRequest(req); !ok || gotID != id || len(req) != 20 {
		t.Fatal("request does not parse back")
	}
}

func TestParseRejectsHostileInput(t *testing.T) {
	id, _ := NewTransactionID()
	good := BuildBindingSuccess(id, netip.MustParseAddrPort("203.0.113.7:4500"))
	other, _ := NewTransactionID()
	mut := func(f func(b []byte) []byte) []byte { c := append([]byte(nil), good...); return f(c) }
	cases := map[string][]byte{
		"empty":           {},
		"short header":    good[:19],
		"truncated body":  good[:len(good)-1],
		"trailing data":   append(append([]byte(nil), good...), 0, 0, 0, 0),
		"bad cookie":      mut(func(b []byte) []byte { b[4] ^= 1; return b }),
		"top bits set":    mut(func(b []byte) []byte { b[0] |= 0x80; return b }),
		"request type":    mut(func(b []byte) []byte { binary.BigEndian.PutUint16(b, bindingRequest); return b }),
		"length not x4":   mut(func(b []byte) []byte { binary.BigEndian.PutUint16(b[2:], 13); return append(b, 0) }),
		"attr past end":   mut(func(b []byte) []byte { binary.BigEndian.PutUint16(b[22:], 200); return b }),
		"oversized":       append(append([]byte(nil), good[:20]...), make([]byte, MaxMessage)...),
		"bad family":      mut(func(b []byte) []byte { b[25] = 9; return b }),
		"bad addr length": mut(func(b []byte) []byte { binary.BigEndian.PutUint16(b[22:], 4); return b }),
	}
	for name, b := range cases {
		if _, err := ParseBindingResponse(b, id); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseBindingResponse(good, other); err == nil {
		t.Error("response for another transaction accepted")
	}
	// Too many attributes: 17 empty unknown attributes.
	many := make([]byte, 20+17*4)
	copy(many, good[:20])
	binary.BigEndian.PutUint16(many[2:], 17*4)
	for i := 0; i < 17; i++ {
		binary.BigEndian.PutUint16(many[20+i*4:], 0x8001)
	}
	if _, err := ParseBindingResponse(many, id); err == nil {
		t.Error("17 attributes accepted")
	}
}

// FuzzParse: the parser must never panic and never accept a message for another transaction.
func FuzzParse(f *testing.F) {
	for _, v := range []string{rfc5769IPv4, rfc5769IPv6} {
		b, _ := hex.DecodeString(v)
		f.Add(b)
	}
	var id TransactionID
	f.Add(BuildBindingSuccess(id, netip.MustParseAddrPort("203.0.113.7:4500")))
	f.Fuzz(func(t *testing.T, b []byte) {
		var want TransactionID
		if len(b) >= 20 {
			copy(want[:], b[8:20])
		}
		_, _ = ParseBindingResponse(b, want)
		_, _ = IsBindingRequest(b)
		want[0] ^= 0xff
		if _, err := ParseBindingResponse(b, want); err == nil {
			t.Fatal("accepted a response for another transaction id")
		}
	})
}

func TestParseServers(t *testing.T) {
	got, err := ParseServers("stun.example.org:3478, 192.0.2.1:19302 [2001:db8::1]:3478")
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "nohost", "a:0", "a:70000", "bad_name:3478", "[fe80::1%eth0]:3478",
		"a:1,b:1,c:1,d:1,e:1,f:1,g:1,h:1,i:1"} {
		if _, err := ParseServers(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAddrAllowed(t *testing.T) {
	for s, want := range map[string]bool{"8.8.8.8": true, "2606:4700::1": true, "10.0.0.1": false, "192.168.1.1": false,
		"127.0.0.1": false, "100.64.0.1": false, "169.254.169.254": false, "fe80::1": false, "224.0.0.1": false, "0.0.0.0": false,
		// The labs' internet (benchmark and documentation ranges).
		"198.18.0.10": true, "2001:db8:f::10": true,
		// SECURITY: IPv4 inside IPv6 is judged as the IPv4 address that is reached (CWE-918).
		"64:ff9b::a00:1": false, "2002:a00:1::1": false, "::ffff:10.0.0.1": false, "64:ff9b::808:808": true} {
		if got := AddrAllowed(netip.MustParseAddr(s), false); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
	if !AddrAllowed(netip.MustParseAddr("127.0.0.1"), true) || AddrAllowed(netip.MustParseAddr("169.254.1.1"), true) ||
		AddrAllowed(netip.MustParseAddr("fd00:ec2::254"), true) || AddrAllowed(netip.MustParseAddr("100.100.100.200"), true) {
		t.Error("allowPrivate rule wrong")
	}
}

// fakeServer answers Binding requests with a chosen mapped address (to simulate what a NAT would show).
func fakeServer(t *testing.T, mapped func(src netip.AddrPort) netip.AddrPort) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if id, ok := IsBindingRequest(buf[:n]); ok {
				_, _ = pc.WriteTo(BuildBindingSuccess(id, mapped(from.(*net.UDPAddr).AddrPort())), from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func runCheck(t *testing.T, servers []string, local []netip.Addr) Report {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if local == nil {
		local = []netip.Addr{netip.MustParseAddr("192.0.2.200")} // "not us", so a NAT is assumed
	}
	rep, err := Check(ctx, pc, CheckOptions{Servers: servers, AllowPrivate: true, LocalAddrs: local})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestCheckClassifies(t *testing.T) {
	same := func(netip.AddrPort) netip.AddrPort { return netip.MustParseAddrPort("203.0.113.9:40000") }
	other := func(netip.AddrPort) netip.AddrPort { return netip.MustParseAddrPort("203.0.113.9:40001") }
	echo := func(src netip.AddrPort) netip.AddrPort { return src }

	if r := runCheck(t, []string{fakeServer(t, same), fakeServer(t, same)}, nil); r.NAT != NATCone || r.Mapped.String() != "203.0.113.9:40000" {
		t.Errorf("cone: %+v", r)
	}
	if r := runCheck(t, []string{fakeServer(t, same), fakeServer(t, other)}, nil); r.NAT != NATSymmetric || r.Mapped.IsValid() {
		t.Errorf("symmetric: %+v", r)
	}
	if r := runCheck(t, []string{fakeServer(t, echo), fakeServer(t, echo)}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}); r.NAT != NATOpen {
		t.Errorf("open: %+v", r)
	}
	// One server silent (a bound socket nobody reads): unknown.
	dead, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer dead.Close()
	if r := runCheck(t, []string{fakeServer(t, same), dead.LocalAddr().String()}, nil); r.NAT != NATUnknown || r.Servers[1].Error == "" {
		t.Errorf("unknown: %+v", r)
	}
	if r := runCheck(t, []string{dead.LocalAddr().String()}, nil); r.NAT != NATNoUDP {
		t.Errorf("no_udp: %+v", r)
	}
}

func TestCheckRefusesPrivateServerByDefault(t *testing.T) {
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	srv := fakeServer(t, func(src netip.AddrPort) netip.AddrPort { return src })
	rep, _ := Check(ctx, pc, CheckOptions{Servers: []string{srv}})
	if rep.NAT != NATNoUDP || rep.Servers[0].Error != "address not allowed" {
		t.Fatalf("private STUN server used: %+v", rep)
	}
}

func TestCheckIgnoresAnswerFromWrongSource(t *testing.T) {
	// A server that never answers, and an attacker who sprays forged answers at the client from another port.
	silent, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer silent.Close()
	attacker, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer attacker.Close()
	client, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer client.Close()
	go func() {
		// The attacker even learns the real transaction id by reading the request at the silent server.
		buf := make([]byte, 1500)
		n, _, err := silent.ReadFrom(buf)
		if err != nil {
			return
		}
		id, _ := IsBindingRequest(buf[:n])
		for i := 0; i < 20; i++ {
			_, _ = attacker.WriteTo(BuildBindingSuccess(id, netip.MustParseAddrPort("198.51.100.66:1")), client.LocalAddr())
			time.Sleep(20 * time.Millisecond)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	rep, _ := Check(ctx, client, CheckOptions{Servers: []string{silent.LocalAddr().String()}, AllowPrivate: true,
		LocalAddrs: []netip.Addr{}})
	if rep.NAT != NATNoUDP {
		t.Fatalf("forged answer from another source accepted: %+v", rep)
	}
}

func TestResponderAnswersAndLimits(t *testing.T) {
	srv, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer srv.Close()
	r := NewResponder(ResponderConfig{PerSourcePerSec: 3})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = r.Serve(ctx, srv) }()

	rep := runCheck(t, []string{srv.LocalAddr().String()}, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	if rep.NAT != NATUnknown && rep.NAT != NATOpen {
		t.Fatalf("responder not usable for the check: %+v", rep)
	}

	c, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer c.Close()
	id, _ := NewTransactionID()
	// A request with an attribute (padding to amplify) is dropped.
	padded := append(BuildBindingRequest(id), 0x80, 0x22, 0x00, 0x04, 'a', 'b', 'c', 'd')
	binary.BigEndian.PutUint16(padded[2:], 8)
	_, _ = c.WriteTo(padded, srv.LocalAddr())
	_, _ = c.WriteTo([]byte("not stun at all, just noise"), srv.LocalAddr())
	// Ten good requests in one burst: at most 3 per second per source are answered (the check above used some).
	for i := 0; i < 10; i++ {
		_, _ = c.WriteTo(BuildBindingRequest(id), srv.LocalAddr())
	}
	got := 0
	buf := make([]byte, 1500)
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	for {
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			break
		}
		if n > 44 {
			t.Fatalf("answer of %d bytes", n)
		}
		got++
	}
	st := r.Stats()
	if got > 3 || st.Dropped < 2 || st.Limited == 0 {
		t.Fatalf("answers %d, stats %+v", got, st)
	}
}
