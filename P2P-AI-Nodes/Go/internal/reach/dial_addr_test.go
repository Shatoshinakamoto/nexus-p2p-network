// dial_addr_test.go -- the address rule of connections to relays, rendezvous services and STUN servers (serverControl,
// Dialer.PublicOnly). "localhost" stands for a public-looking name that leads to this machine: the text of such a name
// is fine, only the address it resolves to is not (CWE-918, CWE-367).
package reach

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

func TestServerControl(t *testing.T) {
	for addr, want := range map[string][2]bool{ // {the operator's own server, a server from an advert}
		"1.1.1.1": {true, true}, "2606:4700:4700::1111": {true, true}, "198.18.1.5": {true, true}, // a NAT lab's internet
		"127.0.0.1": {true, false}, "10.0.0.1": {true, false}, "100.64.0.1": {true, false}, "::1": {true, false}, "::ffff:10.0.0.1": {true, false},
		"169.254.169.254": {}, "::ffff:169.254.169.254": {}, "fd00:ec2::254": {}, "fe80::1": {}, "0.0.0.0": {}, "100.100.100.200": {},
	} {
		for i, publicOnly := range []bool{false, true} {
			err := serverControl(publicOnly)("tcp", net.JoinHostPort(addr, "443"), nil)
			if (err == nil) != want[i] || err != nil && !errors.Is(err, netguard.ErrAddress) {
				t.Errorf("%s, publicOnly %v: %v", addr, publicOnly, err)
			}
		}
	}
}

func TestDialerPublicOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h, rv := newHarness(t, nil, false), newRVHarness(t, ctx)
	_, port, _ := net.SplitHostPort(h.relayAddr)
	named := RelayEndpoint{Addr: net.JoinHostPort("localhost", port), Name: testRelayName}
	d := h.dialer()
	d.Relays = []RelayEndpoint{named}
	c, err := d.DialGateway(ctx, h.id, h.echoPort) // the operator allowed private relays
	if err != nil {
		t.Fatal(err)
	}
	echoOnce(t, c, "through a relay on this machine")
	p, err := d.udp()
	if err != nil {
		t.Fatal(err)
	}
	var mapped netip.AddrPort
	for i := 0; i < 5 && !mapped.IsValid(); i++ { // on a busy machine an answer can take longer than one question waits
		mapped, err = p.mapped(ctx, stunList{servers: []string{rv.stun}})
	}
	if !mapped.IsValid() {
		t.Fatalf("STUN server on this machine: %v", err)
	}

	// SECURITY: the same servers, named by an advert: no connection and no datagram.
	d.PublicOnly = true
	if _, err := d.DialGateway(ctx, h.id, h.echoPort); !errors.Is(err, netguard.ErrAddress) {
		t.Errorf("relay: %v", err)
	}
	if _, err := d.signal(ctx, named, h.id, controlMsg{T: "offer"}); !errors.Is(err, netguard.ErrAddress) {
		t.Errorf("punch signaling through a relay: %v", err)
	}
	if _, err := d.signalRendezvous(ctx, rv.ep, h.id, controlMsg{}); !errors.Is(err, netguard.ErrAddress) {
		t.Errorf("rendezvous: %v", err)
	}
	_, stunPort, _ := net.SplitHostPort(rv.stun)
	list := stunList{servers: []string{rv.stun, net.JoinHostPort("localhost", stunPort)}, publicOnly: true}
	if _, err := p.mapped(ctx, list); err == nil || !strings.Contains(err.Error(), "no STUN server resolved") {
		t.Errorf("STUN: %v", err)
	}
	if named.PublicOnly || d.Relays[0].PublicOnly {
		t.Error("the dialer changed its relay list")
	}
}
