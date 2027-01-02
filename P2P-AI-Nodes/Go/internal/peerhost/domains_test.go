package peerhost

// domains_test.go -- own domain names: what proves one, what does not, and that only listed names are looked up (DSV-14).

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOwnDomainNames(t *testing.T) {
	for _, bad := range [][]string{{"Example.org"}, {"localhost"}, {"127.0.0.1"}, {"a.sites.example"}, {"sites.example"},
		{"a.example", "a.example"}, {"example.org"}, {"x.example/y"}, make([]string, maxDomains+1)} {
		if validDomains(bad, "sites.example") && validDomains(bad, "sites.example.org") {
			t.Errorf("accepted %q", bad)
		}
	}
	if !validDomains([]string{"www.example.org", "example.net"}, "sites.example") {
		t.Fatal("refused good names")
	}
}

func TestOwnDomainProof(t *testing.T) {
	// Two site ids: any 32 bytes have one spelling.
	one, two := SiteID(make(ed25519.PublicKey, 32)), SiteID(append(make(ed25519.PublicKey, 31), 1))
	records, now, asked := map[string][]string{}, time.Unix(1000, 0), 0
	d := newOwnDomains([]string{"www.example.org"}, func(_ context.Context, name string) ([]string, error) {
		asked++
		if r, ok := records[name]; ok {
			return r, nil
		}
		return nil, errors.New("no such name")
	}, func() time.Time { return now })
	get := func(host string) string { return d.site(context.Background(), host) }

	if get("other.example.org") != "" || asked != 0 {
		t.Fatal("a name that is not listed was looked up")
	}
	if get("www.example.org") != "" {
		t.Fatal("proved without a record")
	}
	records["_nexus-site.www.example.org."] = []string{"v=spf1 -all", "nexus-site=" + one}
	if get("www.example.org") != "" || asked != 1 {
		t.Fatal("a missing record is not kept for a minute")
	}
	now = now.Add(domainBad)
	if get("www.example.org") != one {
		t.Fatal("the record was not read")
	}
	records["_nexus-site.www.example.org."] = []string{"nexus-site=" + one, "nexus-site=" + two}
	if get("www.example.org") != one {
		t.Fatal("a proof is believed for five minutes")
	}
	now = now.Add(domainGood)
	if get("www.example.org") != "" {
		t.Fatal("two site ids prove nothing")
	}

	records["_nexus-site.www.example.org."] = []string{"nexus-site=" + one}
	now = now.Add(domainBad)
	ask := func(from, domain string, held bool) int {
		r := httptest.NewRequest(http.MethodGet, domainPath+"?domain="+domain, nil)
		r.RemoteAddr = from
		w := httptest.NewRecorder()
		d.ask(w, r, func(id string) bool { return held && id == one })
		return w.Code
	}
	if ask("127.0.0.1:5000", "www.example.org", true) != http.StatusOK {
		t.Fatal("the proxy on this computer was refused")
	}
	r := httptest.NewRequest(http.MethodGet, domainPath+"?domain=www.example.org", nil)
	r.RemoteAddr = "127.0.0.1:5000"
	r.Header.Set("X-Forwarded-For", "192.0.2.7")
	w := httptest.NewRecorder()
	d.ask(w, r, func(string) bool { return true })
	if w.Code != http.StatusNotFound {
		t.Fatal("answered a request that a proxy passed on")
	}
	for _, code := range []int{ask("192.0.2.7:5000", "www.example.org", true), ask("127.0.0.1:5000", "www.example.org", false),
		ask("127.0.0.1:5000", "other.example.org", true)} {
		if code != http.StatusNotFound {
			t.Fatal("answered yes:", code)
		}
	}
}
