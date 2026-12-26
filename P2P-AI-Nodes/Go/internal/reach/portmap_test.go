// File: internal/reach/portmap_test.go
// Purpose: tests of portmap.go (ADR-026 phase 4) against a fake PCP / NAT-PMP router on loopback: a PCP mapping is
//
//	made, offered as the first candidate and deleted on stop (R9); a NAT-PMP-only router is used after the PCP
//	"unsupported version" answer; replies with a wrong nonce, size or port are ignored (CWE-345, CWE-20); a granted
//	lifetime longer than asked is clamped; a router with nothing on port 5351 fails closed; the --portmap setting and
//	the /proc/net/route reader accept only private routers (CWE-918).
package reach

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// fakeRouter answers PCP MAP and/or NAT-PMP requests on a loopback UDP port.
type fakeRouter struct {
	c       *net.UDPConn
	pcp     bool   // answer PCP; otherwise answer PCP with NAT-PMP's "unsupported version"
	grant   uint32 // granted lifetime in seconds (0 = echo the request)
	badNonc bool   // first PCP answer carries a wrong nonce (must be ignored)
	swapOp  bool   // NAT-PMP: answer a TCP request with the UDP opcode (must be ignored)
	mu      sync.Mutex
	lives   []uint32 // requested lifetimes, in order (map and delete)
	protos  []byte   // PCP protocol numbers or NAT-PMP opcodes of the mapping requests, in order
}

func newFakeRouter(t *testing.T, pcp bool) *fakeRouter {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRouter{c: c, pcp: pcp}
	t.Cleanup(func() { _ = c.Close() })
	go f.serve()
	return f
}

func (f *fakeRouter) addr() netip.AddrPort { return f.c.LocalAddr().(*net.UDPAddr).AddrPort() }

// set changes the router's behaviour under its lock (the serve goroutine reads it).
func (f *fakeRouter) set(grant uint32, badNonce bool) {
	f.mu.Lock()
	f.grant, f.badNonc = grant, badNonce
	f.mu.Unlock()
}

func (f *fakeRouter) requested() []uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint32(nil), f.lives...)
}

func (f *fakeRouter) serve() {
	buf := make([]byte, 1500)
	ext := [4]byte{203, 0, 113, 7} // TEST-NET-3 (RFC 5737)
	for {
		n, from, err := f.c.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r := buf[:n]
		switch {
		case n == pcpReqLen && r[0] == pcpVersion:
			if !f.pcp {
				_, _ = f.c.WriteToUDP([]byte{0, 128 + pcpOpMap, 0, 1, 0, 0, 0, 0}, from) // RFC 6887 section 9
				continue
			}
			life := binary.BigEndian.Uint32(r[4:8])
			f.mu.Lock()
			f.lives = append(f.lives, life)
			f.protos = append(f.protos, r[36])
			bad, grant := f.badNonc, f.grant
			f.badNonc = false
			f.mu.Unlock()
			if grant != 0 && life != 0 {
				life = grant
			}
			resp := make([]byte, pcpReqLen)
			copy(resp, r)
			resp[1] = 0x80 | pcpOpMap
			resp[2], resp[3] = 0, 0
			binary.BigEndian.PutUint32(resp[4:8], life)
			if bad {
				wrong := append([]byte(nil), resp...)
				wrong[24] ^= 0xff
				_, _ = f.c.WriteToUDP(wrong, from)
				_, _ = f.c.WriteToUDP(resp[:20], from) // short: ignored too
			}
			extPort := uint16(40000)
			if r[36] == pcpProtoTCP {
				extPort = 40003 // TCP gets its own external port, as a real router may give
			}
			binary.BigEndian.PutUint16(resp[42:44], extPort)
			v6 := netip.AddrFrom4(ext).As16()
			copy(resp[44:60], v6[:])
			_, _ = f.c.WriteToUDP(resp, from)
		case n == 2 && r[0] == 0 && r[1] == natpmpOpAddr:
			resp := []byte{0, 128, 0, 0, 0, 0, 0, 1, ext[0], ext[1], ext[2], ext[3]}
			_, _ = f.c.WriteToUDP(resp, from)
		case n == 12 && r[0] == 0 && (r[1] == natpmpOpUDP || r[1] == natpmpOpTCP):
			life := binary.BigEndian.Uint32(r[8:12])
			f.mu.Lock()
			f.lives = append(f.lives, life)
			f.protos = append(f.protos, r[1])
			swap := f.swapOp
			f.mu.Unlock()
			resp := make([]byte, 16)
			resp[1] = 128 + r[1]
			if swap {
				resp[1] = 128 + natpmpOpUDP
			}
			copy(resp[8:10], r[4:6])
			extPort := uint16(40001)
			if r[1] == natpmpOpTCP {
				extPort = 40002
			}
			if life != 0 {
				binary.BigEndian.PutUint16(resp[10:12], extPort)
			}
			binary.BigEndian.PutUint32(resp[12:16], life)
			_, _ = f.c.WriteToUDP(resp, from)
		}
	}
}

func (f *fakeRouter) requestedProtos() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.protos...)
}

// TestPortMapTCP covers phase 4b: the TCP mapping of the agent's own listener uses PCP protocol 6 or NAT-PMP opcode
// 2, is deleted on stop like the UDP one, and a UDP answer never stands for a TCP request (CWE-20).
func TestPortMapTCP(t *testing.T) {
	for _, pcp := range []bool{true, false} {
		f := newFakeRouter(t, pcp)
		ctx, cancel := context.WithCancel(context.Background())
		m := startPortMap(ctx, f.addr(), 5560, true, true, t.Logf)
		want := map[bool]string{true: "203.0.113.7:40003", false: "203.0.113.7:40002"}[pcp]
		if got := waitExt(t, m); got != netip.MustParseAddrPort(want) {
			t.Fatalf("pcp=%t external %v", pcp, got)
		}
		cancel()
		m.wait()
		wantProto := map[bool]byte{true: pcpProtoTCP, false: natpmpOpTCP}[pcp]
		ps := f.requestedProtos()
		if len(ps) != 2 || ps[0] != wantProto || ps[1] != wantProto {
			t.Fatalf("pcp=%t protocols %v", pcp, ps)
		}
		if l := f.requested(); len(l) != 2 || l[1] != 0 {
			t.Fatalf("pcp=%t lifetimes %v (no delete)", pcp, l)
		}
	}
	f := newFakeRouter(t, false)
	f.mu.Lock()
	f.swapOp = true
	f.mu.Unlock()
	m := &portMapper{router: f.addr(), internal: 5561, tcp: true, logf: t.Logf, allowLB: true, proto: "natpmp"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, _, err := m.request(ctx, portMapLifetime); err == nil {
		t.Fatal("a UDP answer was taken for a TCP mapping")
	}
}

func waitExt(t *testing.T, m *portMapper) netip.AddrPort {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ap, ok := m.external(); ok {
			return ap
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no mapping")
	return netip.AddrPort{}
}

func TestPortMapPCPMapsAndDeletes(t *testing.T) {
	f := newFakeRouter(t, true)
	f.set(0, true)
	ctx, cancel := context.WithCancel(context.Background())
	m := startPortMap(ctx, f.addr(), 5555, false, true, t.Logf)
	if got := waitExt(t, m); got != netip.MustParseAddrPort("203.0.113.7:40000") {
		t.Fatalf("external %v", got)
	}
	cancel()
	m.wait()
	if _, ok := m.external(); ok {
		t.Fatal("lease still shown after stop")
	}
	// SECURITY: the mapping is deleted on stop (lifetime 0), so no hole outlives the agent (R9).
	l := f.requested()
	if len(l) != 2 || l[0] != uint32(portMapLifetime/time.Second) || l[1] != 0 {
		t.Fatalf("lifetimes %v", l)
	}
}

func TestPortMapNATPMPFallback(t *testing.T) {
	f := newFakeRouter(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	m := startPortMap(ctx, f.addr(), 5556, false, true, t.Logf)
	if got := waitExt(t, m); got != netip.MustParseAddrPort("203.0.113.7:40001") {
		t.Fatalf("external %v", got)
	}
	m.mu.Lock()
	proto := m.proto
	m.mu.Unlock()
	if proto != "natpmp" {
		t.Fatalf("proto %q", proto)
	}
	cancel()
	m.wait()
	if l := f.requested(); len(l) != 2 || l[1] != 0 {
		t.Fatalf("lifetimes %v", l)
	}
}

func TestPortMapClampsLongGrantAndRefusesShort(t *testing.T) {
	f := newFakeRouter(t, true)
	f.set(86400, false)
	m := &portMapper{router: f.addr(), internal: 5557, logf: t.Logf, allowLB: true, lifetime: portMapLifetime}
	_, life, proto, err := m.request(context.Background(), portMapLifetime)
	if err != nil || proto != "pcp" || life != portMapLifetime {
		t.Fatalf("life %v proto %q err %v", life, proto, err)
	}
	f.set(5, false)
	if _, _, _, err := m.request(context.Background(), portMapLifetime); err == nil {
		t.Fatal("a 5 s lease was accepted")
	}
}

func TestPortMapNoRouterFailsClosed(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ap := c.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = c.Close() // nothing listens there now
	m := &portMapper{router: ap, internal: 5558, logf: t.Logf, allowLB: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, _, err := m.request(ctx, portMapLifetime); !errors.Is(err, ErrPortMapUnsupported) {
		t.Fatalf("err %v", err)
	}
	// SECURITY: without the test switch a loopback (or public) router is refused before anything is sent (CWE-918).
	m.allowLB = false
	if _, _, _, err := m.request(ctx, portMapLifetime); err == nil || errors.Is(err, ErrPortMapUnsupported) {
		t.Fatalf("err %v", err)
	}
}

func TestPortMapCheckExt(t *testing.T) {
	m := &portMapper{}
	for _, s := range []string{"203.0.113.7:0", "0.0.0.0:1", "169.254.1.1:1", "127.0.0.1:1", "192.168.1.2:1", "100.64.0.1:1", "[2001:db8::1]:1"} {
		if m.checkExt(netip.MustParseAddrPort(s)) == nil {
			t.Errorf("%s accepted", s)
		}
	}
	if err := m.checkExt(netip.MustParseAddrPort("203.0.113.7:40000")); err != nil {
		t.Fatal(err)
	}
}

func TestParsePortMap(t *testing.T) {
	for _, s := range []string{"", "off"} {
		if ap, err := ParsePortMap(s); err != nil || ap.IsValid() {
			t.Errorf("%q: %v %v", s, ap, err)
		}
	}
	if ap, err := ParsePortMap("192.168.1.1"); err != nil || ap != netip.MustParseAddrPort("192.168.1.1:5351") {
		t.Fatalf("%v %v", ap, err)
	}
	for _, s := range []string{"8.8.8.8", "127.0.0.1", "192.168.001.1", "fd00::1", "router", "192.168.1.1:5351", "on"} {
		if _, err := ParsePortMap(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestDefaultRouter(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "route")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hdr := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	// 0101A8C0 is 192.168.1.1 in host (little-endian) order.
	p := write(hdr + "eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\neth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")
	if a, err := defaultRouter(p); err != nil || a != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("%v %v", a, err)
	}
	// A public default gateway (a host on a public network) is refused.
	if _, err := defaultRouter(write(hdr + "eth0\t00000000\t08080808\t0003\t0\t0\t0\t00000000\t0\t0\t0\n")); err == nil {
		t.Fatal("public router accepted")
	}
	if _, err := defaultRouter(write(hdr)); err == nil {
		t.Fatal("no default route accepted")
	}
	if _, err := defaultRouter(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestPortMapCandidateFirst(t *testing.T) {
	f := newFakeRouter(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := newUDPPeer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	p.pm = startPortMap(ctx, f.addr(), uint16(p.conn.LocalAddr().(*net.UDPAddr).Port), false, true, t.Logf)
	defer func() {
		cancel()
		p.pm.wait()
	}()
	waitExt(t, p.pm)
	c := p.candidates(ctx, stunList{}, true)
	if len(c) == 0 || c[0] != netip.MustParseAddrPort("203.0.113.7:40000") {
		t.Fatalf("candidates %v", c)
	}
	if _, err := tunnelDefaults(TunnelConfig{RelayAddr: "r:1", RelayName: "r", PortMap: f.addr()}); err == nil {
		t.Fatal("PortMap without Punch accepted")
	}
}
