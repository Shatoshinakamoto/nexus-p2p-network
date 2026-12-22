// netguard_test.go -- tests of the address rule: the shared vector (testdata/address-classes.json, also read by the
// TypeScript gateway's tests), the odd inputs that must fail closed, and the dialer hook on real connections.
package netguard

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassifyVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/address-classes.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases [][3]string `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Cases) < 80 {
		t.Fatalf("vector: %v, %d cases", err, len(v.Cases))
	}
	for _, c := range v.Cases {
		a, err := netip.ParseAddr(c[0])
		if err != nil {
			t.Fatalf("bad test address %q: %v", c[0], err)
		}
		got := Classify(a)
		if got.String() != c[1] {
			t.Errorf("Classify(%s) = %s, want %s (%s)", c[0], got, c[1], c[2])
		}
		// The two helpers follow from the class.
		if IsPublic(a) != (c[1] == "public") || Allowed(a, false) != (c[1] == "public") || Allowed(a, true) != (c[1] != "never") {
			t.Errorf("%s: helpers disagree with class %s", c[0], c[1])
		}
	}
}

// SECURITY: every IPv4 address keeps its class when it is written as IPv4-mapped or NAT64, and no spelling inside IPv6
// is more open than the address itself (CWE-184).
func TestClassifyInnerIPv4(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "8.8.8.8", "10.1.2.3", "100.100.100.200", "127.0.0.1", "168.63.129.16", "169.254.169.254",
		"172.20.0.1", "192.0.0.192", "192.168.1.1", "198.18.0.1", "203.0.113.9", "224.0.0.1", "255.255.255.255"} {
		v4 := netip.MustParseAddr(s)
		b, want := v4.As4(), Classify(v4)
		mapped := netip.AddrFrom16(v4.As16())
		n64 := netip.AddrFrom16([16]byte{0, 0x64, 0xff, 0x9b, 12: b[0], 13: b[1], 14: b[2], 15: b[3]})
		if Classify(mapped) != want || Classify(n64) != want {
			t.Errorf("%s: %s, mapped %s, NAT64 %s", s, want, Classify(mapped), Classify(n64))
		}
		six := netip.AddrFrom16([16]byte{0x20, 0x02, b[0], b[1], b[2], b[3], 15: 1})
		ter := netip.AddrFrom16([16]byte{0x20, 0x01, 0, 0, 8, 8, 8, 8, 12: ^b[0], 13: ^b[1], 14: ^b[2], 15: ^b[3]})
		if got := Classify(six); got > want || got > Private {
			t.Errorf("%s: 6to4 is %s", s, got)
		}
		if got := Classify(ter); got > want || got > Private {
			t.Errorf("%s: Teredo is %s", s, got)
		}
	}
}

func TestClassifyFailsClosed(t *testing.T) {
	for _, a := range []netip.Addr{{}, netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("2606:4700::1%eth0"), netip.MustParseAddr("::1%lo")} {
		if c := Classify(a); c != Never {
			t.Errorf("%v: %s", a, c)
		}
	}
	if Class(9).String() != "never" {
		t.Error("an unknown class must read as never")
	}
}

func TestControlHook(t *testing.T) {
	public := Control(func(ap netip.AddrPort) bool { return IsPublic(ap.Addr()) })
	for addr, ok := range map[string]bool{"8.8.8.8:443": true, "[2606:4700:4700::1111]:443": true, "127.0.0.1:80": false,
		"[::1]:80": false, "[fe80::1%eth0]:80": false, "[::ffff:169.254.169.254]:80": false, "/run/x.sock": false, "": false, "8.8.8.8": false} {
		if err := public("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("%q: %v", addr, err)
		}
	}
}

// The hook on real connections: a refused address gets no request, and the error is found through net/http's wrapping.
func TestControlOnRealConnections(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/again" {
			http.Redirect(w, r, "http://"+r.Host+"/", http.StatusFound)
		}
	}))
	defer srv.Close()
	client := func(allow func(netip.AddrPort) bool) *http.Client {
		d := &net.Dialer{Timeout: 5 * time.Second, Control: Control(allow)}
		return &http.Client{Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}, Timeout: 10 * time.Second}
	}
	get := func(c *http.Client, u string) error {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	// By number and by name: the name resolves, and its address is refused all the same.
	for _, host := range []string{"127.0.0.1", "localhost"} {
		if err := get(client(func(ap netip.AddrPort) bool { return Allowed(ap.Addr(), false) }), "http://"+host+":"+port+"/"); !errors.Is(err, ErrAddress) {
			t.Errorf("%s: %v", host, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a refused address got %d requests", n)
	}
	if err := get(client(func(ap netip.AddrPort) bool { return Allowed(ap.Addr(), true) }), srv.URL+"/"); err != nil || hits.Load() != 1 {
		t.Fatalf("allowed address: %v, %d", err, hits.Load())
	}
	// Each redirect is a connection of its own and is checked again.
	n := 0
	once := func(netip.AddrPort) bool { n++; return n == 1 }
	if err := get(client(once), srv.URL+"/again"); !errors.Is(err, ErrAddress) || n != 2 {
		t.Fatalf("redirect: %v after %d checks", err, n)
	}
}
