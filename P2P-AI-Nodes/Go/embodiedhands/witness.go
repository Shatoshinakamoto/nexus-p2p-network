// witness.go -- the witness side of "witnessed done" (row ENW-5 of docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature
// page docs/features/embodied-trust.md). A provider whose owner opts in (Advert.Witness + Provider.Witness) polls the
// gateway for checks other requesters asked it to make, checks the done-criterion itself (never trusting the first
// node or the gateway), signs a confirmed/rejected statement with its node key (embodiedwitness) and posts it.
//
// Trust boundaries: check requests come from the gateway (untrusted); criterion URLs are requester input (untrusted);
// the fetched pages are untrusted content that is only hashed or searched, never run or rendered.
//
// Security controls: the default HTTPSChecker resolves the host and refuses loopback, private, link-local, CGNAT,
// multicast and unspecified addresses at connect time, for every redirect too (CWE-918, SSRF; DNS rebinding is
// covered because the check runs on the address actually dialled); https only with normal certificate checks (SC-8);
// at most 3 redirects, 8 MiB, 20 s (CWE-400); no cookies or credentials are sent; a check that errors produces no
// verdict rather than a guess (CWE-636); the node key never leaves this process.
package embodiedhands

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedwitness"
)

// Checker decides whether a done-criterion holds. An error means "could not check": no verdict is sent.
type Checker interface {
	Check(ctx context.Context, c embodiedwitness.Criterion) (bool, error)
}

// Witness is the owner's opt-in to witness checks.
type Witness struct {
	// Key is this node's Ed25519 private key; its public half must be Advert.NodeKey.
	Key ed25519.PrivateKey
	// Checker checks criteria; nil = NewHTTPSChecker().
	Checker Checker
}

func (p *Provider) checkWitnessSetup() error {
	if p.Advert.Witness != (p.Witness != nil) {
		return errors.New("Advert.Witness and Provider.Witness must be set together")
	}
	if p.Witness == nil {
		return nil
	}
	if len(p.Witness.Key) != ed25519.PrivateKeySize ||
		hex.EncodeToString(p.Witness.Key.Public().(ed25519.PublicKey)) != p.Advert.NodeKey {
		return errors.New("witness key must be the node key")
	}
	return nil
}

// WitnessOnce answers the pending witness checks once and returns how many verdicts it sent.
func (p *Provider) WitnessOnce(ctx context.Context) (int, error) {
	id := p.ID()
	if id == "" || p.Witness == nil {
		return 0, errors.New("not registered as a witness")
	}
	var out struct {
		Data []struct {
			Task      string                    `json:"task"`
			Receipt   string                    `json:"receipt_digest"`
			Criterion embodiedwitness.Criterion `json:"criterion"`
		} `json:"data"`
	}
	if _, err := p.call(ctx, http.MethodGet, "/v1/embodied/hands/"+id+"/witness", nil, &out); err != nil {
		return 0, err
	}
	chk := p.Witness.Checker
	if chk == nil {
		chk = NewHTTPSChecker()
	}
	n := 0
	for _, it := range out.Data {
		// SECURITY: re-validate everything the gateway sent before acting on it (CWE-20).
		if !taskIDRe.MatchString(it.Task) || !hex64Re.MatchString(it.Receipt) || it.Criterion.Check() != nil {
			continue
		}
		holds, err := chk.Check(ctx, it.Criterion)
		if err != nil {
			continue // could not check: say nothing rather than guess
		}
		v := embodiedwitness.Rejected
		if holds {
			v = embodiedwitness.Confirmed
		}
		sig, err := embodiedwitness.Sign(embodiedwitness.Statement{Task: it.Task, Receipt: it.Receipt, Criterion: it.Criterion, Verdict: v}, p.Witness.Key)
		if err != nil {
			continue
		}
		if _, err := p.call(ctx, http.MethodPost, "/v1/embodied/hands/"+id+"/witness/"+it.Task, map[string]any{"verdict": v, "sig": sig}, nil); err == nil {
			n++
		}
	}
	return n, nil
}

// HTTPSChecker fetches public https pages to check url_sha256 and page_contains criteria.
type HTTPSChecker struct {
	client *http.Client
	// allow, for tests only, lets a dial reach these exact addresses (e.g. a local test server).
	allow map[string]bool
}

// NewHTTPSChecker returns the default checker (SSRF-guarded, 20 s, 8 MiB, 3 redirects).
func NewHTTPSChecker() *HTTPSChecker { return newHTTPSChecker(nil, nil) }

func newHTTPSChecker(allow map[string]bool, tlsTransport *http.Transport) *HTTPSChecker {
	c := &HTTPSChecker{allow: allow}
	d := &net.Dialer{Timeout: 10 * time.Second, Control: c.control}
	tr := tlsTransport
	if tr == nil {
		tr = &http.Transport{}
	}
	tr.Proxy = nil // SECURITY: the guard must see the real destination; a proxy would hide it (CWE-918).
	tr.DialContext = d.DialContext
	tr.TLSHandshakeTimeout = 10 * time.Second
	c.client = &http.Client{Transport: tr, Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" {
				return errors.New("redirect refused")
			}
			return nil
		}}
	return c
}

// control refuses non-public addresses at connect time, after DNS (CWE-918).
func (c *HTTPSChecker) control(_, address string, _ syscall.RawConn) error {
	if c.allow[address] {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || !publicIP(ip) {
		return errors.New("address not public")
	}
	return nil
}

// publicIP reports whether ip is a globally routable unicast address.
func publicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64.0.0/10 CGNAT, 0.0.0.0/8, 192.0.0.0/24, 198.18.0.0/15 benchmarking, 240.0.0.0/4 reserved.
		switch {
		case v4[0] == 100 && v4[1]&0xc0 == 64, v4[0] == 0, v4[0] == 192 && v4[1] == 0 && v4[2] == 0,
			v4[0] == 198 && (v4[1] == 18 || v4[1] == 19), v4[0] >= 240:
			return false
		}
	}
	return true
}

// Check fetches the criterion's URL and tests it.
func (c *HTTPSChecker) Check(ctx context.Context, cr embodiedwitness.Criterion) (bool, error) {
	if err := cr.Check(); err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cr.URL, nil)
	if err != nil {
		return false, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("status %d", resp.StatusCode)
	}
	const max = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(body) > max {
		return false, errors.New("body too large or unreadable")
	}
	switch cr.Kind {
	case embodiedwitness.KindURLSHA256:
		sum := sha256.Sum256(body)
		return hex.EncodeToString(sum[:]) == cr.Value, nil
	case embodiedwitness.KindPageContains:
		return bytes.Contains(body, []byte(cr.Value)), nil
	}
	return false, errors.New("unknown kind")
}
