package reach

// netscope_test.go: AddrScope (netscope.go, PRC-B-38). LAN = private, ULA, link-local, loopback; everything else,
// including carrier-grade NAT space and unreadable addresses, is wan (the safe, less specific label).

import (
	"net"
	"testing"
)

func TestAddrScope(t *testing.T) {
	cases := map[string]string{
		"192.168.1.20:443": ScopeLAN, "10.0.0.7:8443": ScopeLAN, "172.16.5.4:1": ScopeLAN, "127.0.0.1:9": ScopeLAN,
		"[fd00::1]:443": ScopeLAN, "[fe80::1]:443": ScopeLAN, "[::1]:1": ScopeLAN, "[::ffff:192.168.0.2]:5": ScopeLAN,
		"203.0.113.9:443": ScopeWAN, "100.64.1.1:443": ScopeWAN, "[2001:db8::1]:443": ScopeWAN, "8.8.8.8:53": ScopeWAN,
	}
	for in, want := range cases {
		u, _ := net.ResolveUDPAddr("udp", in)
		tc, _ := net.ResolveTCPAddr("tcp", in)
		if got := AddrScope(u); got != want {
			t.Errorf("udp %s: %s, want %s", in, got, want)
		}
		if got := AddrScope(tc); got != want {
			t.Errorf("tcp %s: %s, want %s", in, got, want)
		}
	}
	if AddrScope(nil) != ScopeWAN || AddrScope(&net.UnixAddr{Name: "/x", Net: "unix"}) != ScopeWAN {
		t.Fatal("unreadable address not wan")
	}
	// A TURN path is wan even when the TURN server sits on the LAN.
	if (&quicPath{via: "turn"}).scope() != ScopeWAN {
		t.Fatal("turn path not wan")
	}
}
