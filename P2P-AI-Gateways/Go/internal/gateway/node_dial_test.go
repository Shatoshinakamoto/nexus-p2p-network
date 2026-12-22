// node_dial_test.go -- tests of node_dial.go: which addresses a node that registered itself may have.
//
// The tests answer DNS themselves (fakeDNS) and use only servers on this machine's loopback, so nothing leaves the
// machine: a loopback address stands for "an address inside the operator's network".
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

// fakeDNS answers the Go resolver from a table: name -> addresses, changeable during a test.
type fakeDNS struct {
	mu    sync.Mutex
	hosts map[string][]string
}

func (d *fakeDNS) set(name string, addrs ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hosts[name] = addrs
}

// answer builds the reply to one query: the A or AAAA records of the name, or an empty answer.
func (d *fakeDNS) answer(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	labels, i := []string{}, 12
	for i < len(q) && q[i] != 0 {
		n := int(q[i])
		if i+1+n >= len(q) {
			return nil
		}
		labels, i = append(labels, string(q[i+1:i+1+n])), i+1+n
	}
	if i+5 > len(q) {
		return nil
	}
	question, typ := q[12:i+5], binary.BigEndian.Uint16(q[i+1:])
	d.mu.Lock()
	addrs := d.hosts[strings.ToLower(strings.Join(labels, "."))]
	d.mu.Unlock()
	var records []byte
	count := 0
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		if want := map[bool]uint16{true: 1, false: 28}[a.Is4()]; want != typ {
			continue
		}
		raw := a.AsSlice()
		records = append(records, 0xc0, 12, 0, byte(typ), 0, 1, 0, 0, 0, 0, 0, byte(len(raw)))
		records, count = append(records, raw...), count+1
	}
	out := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, byte(count), 0, 0, 0, 0}, question...)
	return append(out, records...)
}

// useFakeDNS makes every name lookup of this process go to the returned table until the test ends.
func useFakeDNS(t *testing.T) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDNS{hosts: map[string][]string{}}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := d.answer(buf[:n]); out != nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = old; _ = pc.Close() })
	return d
}

// portOf returns the port a test server listens on.
func portOf(srv *httptest.Server) string {
	return strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port)
}

func (m *mockNode) hitCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hits
}

// ruleFor is the rule of a gateway with private nodes off and these listed hosts.
func ruleFor(t *testing.T, listed ...string) nodeAddrRule {
	t.Helper()
	if err := validNodePrivateHosts(listed); err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig()
	c.AllowPrivateNodes, c.NodePrivateHosts = false, listed
	return c.nodeRule()
}

// nodeEndpointCases is the test vector both gateways share (conformance/node-endpoints.json).
type nodeEndpointCases struct {
	Refused     []string          `json:"refused"`
	Private     []string          `json:"private"`
	Accepted    map[string]string `json:"accepted"`
	ListedHosts []string          `json:"listed_hosts"`
	Listed      map[string]bool   `json:"listed"`
	BadHosts    []string          `json:"bad_hosts"`
}

func readNodeEndpointCases(t *testing.T) (v nodeEndpointCases) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "node-endpoints.json"))
	if err == nil {
		err = json.Unmarshal(b, &v)
	}
	if err != nil || len(v.Refused) == 0 || len(v.Private) == 0 || len(v.Accepted) == 0 || len(v.Listed) == 0 || len(v.BadHosts) == 0 {
		t.Fatalf("the shared test vector is missing or incomplete: %v", err)
	}
	return v
}

func TestNodeEndpointText(t *testing.T) {
	v := readNodeEndpointCases(t)
	closed, open, listed := ruleFor(t), nodeAddrRule{allowPrivate: true}, ruleFor(t, v.ListedHosts...)
	for _, raw := range append(v.Refused, "http://"+strings.Repeat("a", maxNodeEndpoint), "http://"+strings.Repeat("a", 64)+".example.org",
		"http://"+strings.Repeat("a.", 127)+"org") {
		for name, r := range map[string]nodeAddrRule{"closed": closed, "open": open, "listed": listed} {
			if ep, msg := r.check(raw); msg == "" || ep != "" {
				t.Errorf("%s rule: %q accepted as %q", name, raw, ep)
			} else if len(raw) > 6 && strings.Contains(msg, raw) {
				t.Errorf("the refusal repeats the input: %q", msg) // CWE-209
			}
		}
	}
	for _, raw := range v.Private {
		for name, r := range map[string]nodeAddrRule{"closed": closed, "listed": listed} {
			if _, msg := r.check(raw); msg != "private endpoints disabled" {
				t.Errorf("%s rule: %q: %q", name, raw, msg)
			}
		}
		if _, msg := open.check(raw); msg != "" {
			t.Errorf("open rule: %q refused: %s", raw, msg)
		}
	}
	for raw, want := range v.Accepted {
		for _, text := range []string{raw, want} { // the normal form stays as it is
			if ep, msg := closed.check(text); msg != "" || ep != want {
				t.Errorf("%q = %q %q, want %q", text, ep, msg, want)
			}
		}
	}
	// GATEWAY_NODE_PRIVATE_HOSTS opens exactly one host and port.
	for raw, ok := range v.Listed {
		if _, msg := listed.check(raw); (msg == "") != ok {
			t.Errorf("listed rule: %q: %q", raw, msg)
		}
	}
}

func TestNodePrivateHostsSetting(t *testing.T) {
	env := map[string]string{"GATEWAY_ADMIN_KEY": adminKey, "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_SIGNING_KEY": signKey}
	read := func(v string) (Config, error) {
		env["GATEWAY_NODE_PRIVATE_HOSTS"] = v
		return ConfigFromEnv(func(k string) string { return env[k] })
	}
	c, err := read("")
	if err != nil || len(c.NodePrivateHosts) != 0 || len(c.nodeRule().hosts) != 0 {
		t.Fatalf("not empty by default: %v %v", c.NodePrivateHosts, err)
	}
	c, err = read(" Host.Docker.Internal:11500 , [FD12::7]:443,10.0.0.5:80 ")
	if err != nil {
		t.Fatal(err)
	}
	for _, hp := range [][2]string{{"host.docker.internal", "11500"}, {"fd12::7", "443"}, {"10.0.0.5", "80"}, {"::ffff:10.0.0.5", "80"}} {
		if !c.nodeRule().hosts[nodeHostKey(hp[0], hp[1])] {
			t.Errorf("%v not listed", hp)
		}
	}
	bad := append(readNodeEndpointCases(t).BadHosts, strings.TrimSuffix(strings.Repeat("10.0.0.5:80,", maxNodePrivateHosts+1), ","))
	for _, v := range bad {
		if _, err := read(v); err == nil || !strings.Contains(err.Error(), "GATEWAY_NODE_PRIVATE_HOSTS") {
			t.Errorf("%q: %v", v, err)
		}
	}
	// Entries that never went through Validate open nothing they should not.
	if r := (&Config{NodePrivateHosts: bad}).nodeRule(); len(r.hosts) != 0 {
		t.Errorf("listed without validation: %v", r.hosts)
	}
}

// SECURITY: the rule is applied to the address the connection goes to, after the name lookup (CWE-918, CWE-367).
func TestNodeDialJudgesTheConnectedAddress(t *testing.T) {
	dns := useFakeDNS(t)
	m := newMock(t)
	port := portOf(m.srv)
	for name, addrs := range map[string][]string{
		"loop4.example.org": {"127.0.0.1"}, "loop6.example.org": {"::1"}, "mapped.example.org": {"::ffff:127.0.0.1"},
		"nat64.example.org": {"64:ff9b::7f00:1"}, "many.example.org": {"::1", "10.0.0.1", "127.0.0.1"},
		"metadata.example.org": {"169.254.169.254"}, "metadata6.example.org": {"fd00:ec2::254", "::ffff:169.254.169.254"},
		"listed.example.org": {"127.0.0.1"}, "listed-metadata.example.org": {"169.254.169.254", "fd00:ec2::254"},
		"listed-mixed.example.org": {"169.254.169.254", "127.0.0.1"},
	} {
		dns.set(name, addrs...)
	}
	r := ruleFor(t, "listed.example.org:"+port, "listed-metadata.example.org:"+port, "listed-mixed.example.org:"+port)
	open := nodeAddrRule{allowPrivate: true}
	dial := func(r nodeAddrRule, addr string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := r.dialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	refused := []string{"loop4.example.org", "mapped.example.org", "many.example.org", "metadata.example.org", "metadata6.example.org",
		"listed-metadata.example.org", "127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254"}
	if l, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		_ = l.Close()
		refused = append(refused, "loop6.example.org", "nat64.example.org", "::1")
	} else {
		t.Log("no IPv6 on this machine: the hosts with only an IPv6 address are left out (netguard's own tests judge them)")
	}
	for _, host := range refused {
		if err := dial(r, net.JoinHostPort(host, port)); !errors.Is(err, netguard.ErrAddress) {
			t.Errorf("%s: %v", host, err)
		}
	}
	// A listed host is open on its port only, and never leads to a metadata address, even next to a good one.
	if err := dial(r, "listed.example.org:"+port); err != nil {
		t.Errorf("listed host refused: %v", err)
	}
	if err := dial(r, "LISTED.example.org:"+port); err != nil {
		t.Errorf("listed host refused in upper case: %v", err)
	}
	if err := dial(r, "listed.example.org:9"); !errors.Is(err, netguard.ErrAddress) {
		t.Errorf("listed host, other port: %v", err)
	}
	if err := dial(r, "listed-mixed.example.org:"+port); err != nil {
		t.Errorf("listed host with one good address: %v", err)
	}
	// With private nodes allowed the metadata addresses stay closed.
	if err := dial(open, "loop4.example.org:"+port); err != nil {
		t.Errorf("private nodes allowed: %v", err)
	}
	for _, host := range []string{"metadata.example.org", "metadata6.example.org", "169.254.169.254"} {
		if err := dial(open, net.JoinHostPort(host, port)); !errors.Is(err, netguard.ErrAddress) {
			t.Errorf("open rule, %s: %v", host, err)
		}
	}
	if err := dial(open, "no-port"); !errors.Is(err, netguard.ErrAddress) {
		t.Errorf("address without a port: %v", err)
	}
}

// SECURITY: chat and embeddings, first try and retry, registration and record (CWE-918).
func TestRegisteredNodeCannotAimTheGatewayInside(t *testing.T) {
	dns := useFakeDNS(t)
	inside, good := newMock(t), newMock(t)
	dns.set("inside.example.org", "127.0.0.1")
	dns.set("good.example.org", "127.0.0.1") // stands for a node the operator listed
	var logs syncBuf
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	e := setup(t, func(c *Config) {
		c.AllowPrivateNodes, c.NodePrivateHosts = false, []string{"good.example.org:" + portOf(good.srv)}
	})
	register := func(name, endpoint, model string, vram float64) resp {
		return e.call("POST", "/v1/nodes/register", enroll, Map{"name": name, "kind": "gpu", "vram_gb": vram, "endpoint": endpoint, "models": []string{model}})
	}
	// The text of the name says nothing, so the registration stands, like that of a node that is down.
	eq(t, register("inside", "http://inside.example.org:"+portOf(inside.srv), "m", 80).status, 201, "register by name")
	eq(t, register("inside-embed", "http://inside.example.org:"+portOf(inside.srv), "emb", 80).status, 201, "register by name")
	key := e.userKey(-1)
	r := e.call("POST", "/v1/chat/completions", key, chat("hi", nil))
	eq(t, r.status, 502, "chat to a name that leads inside")
	if !strings.Contains(r.text, "node unreachable") || strings.Contains(r.text, "allowed") {
		t.Errorf("the client learns why: %s", r.text) // CWE-209
	}
	eq(t, e.call("POST", "/v1/embeddings", key, Map{"model": "emb", "input": "x"}).status, 502, "embeddings to a name that leads inside")
	eq(t, inside.hitCount(), 0, "requests that reached the inside service")

	// One line for the operator in a minute: the node and the settings, not the address.
	eq(t, strings.Count(logs.String(), "was not called"), 1, "log lines")
	if s := logs.String(); !strings.Contains(s, "node inside was not called") || !strings.Contains(s, "GATEWAY_NODE_PRIVATE_HOSTS") ||
		strings.Contains(s, "inside.example.org") || strings.Contains(s, "127.0.0.1:"+portOf(inside.srv)) {
		t.Errorf("log: %q", s)
	}

	// The retry goes to a listed node, and only there.
	eq(t, register("good", "http://good.example.org:"+portOf(good.srv)+"/", "m", 24).status, 201, "register a listed host")
	eq(t, e.call("POST", "/v1/chat/completions", key, chat("hi", nil)).status, 200, "chat falls back to the listed node")
	eq(t, good.hitCount(), 1, "requests to the listed node")

	// The name of the listed node now leads to a metadata address: the next connection is judged again.
	dns.set("good.example.org", "169.254.169.254")
	e.gw.nodeClient.CloseIdleConnections()
	eq(t, e.call("POST", "/v1/chat/completions", key, chat("hi", nil)).status, 502, "the listed name changed its address")
	eq(t, good.hitCount()+inside.hitCount(), 1, "requests after the change")

	// Refused at registration.
	for ep, want := range map[string]string{
		"http://127.0.0.1:" + portOf(inside.srv):                "private endpoints disabled",
		"http://good.example.org/api":                           "scheme, host and port",
		"http://169.254.169.254":                                "not allowed",
		"http://localhost:" + portOf(inside.srv):                "private endpoints disabled",
		"http://inside.example.org:" + portOf(inside.srv) + "?": "scheme, host and port",
	} {
		if r := register("bad", ep, "m", 24); r.status != 400 || !strings.Contains(r.text, want) {
			t.Errorf("%q: %d %s", ep, r.status, r.text)
		}
	}
}

// SECURITY: a node's redirect is an answer, not an instruction (CWE-601, CWE-918).
func TestNodeRedirectIsNotFollowed(t *testing.T) {
	target := newMock(t)
	calls := 0
	hop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Redirect(w, r, target.srv.URL+"/api/chat", http.StatusTemporaryRedirect)
	}))
	defer hop.Close()
	e := setup(t, nil) // private nodes allowed: only the redirect rule stands between them
	for _, model := range []string{"m", "emb"} {
		eq(t, e.call("POST", "/v1/nodes/register", enroll, Map{"name": "hop-" + model, "kind": "gpu", "vram_gb": 24, "endpoint": hop.URL,
			"models": []string{model}}).status, 201, "register")
	}
	key := e.userKey(-1)
	eq(t, e.call("POST", "/v1/chat/completions", key, chat("hi", nil)).status, 502, "chat")
	eq(t, e.call("POST", "/v1/embeddings", key, Map{"model": "emb", "input": "x"}).status, 502, "embeddings")
	eq(t, target.hitCount(), 0, "requests that followed the redirect")
	if calls < 2 {
		t.Fatalf("the redirecting node got %d calls", calls)
	}
}

// Nodes stored before the rule got stricter, or written by another program, are judged like new ones.
func TestStoredNodesAreJudgedLikeNewOnes(t *testing.T) {
	mr, a, _ := sharedPair(t, func(c *Config) {
		c.AllowPrivateNodes, c.NodePrivateHosts = false, []string{"nas.example.org:11434", "10.0.0.5:80"}
	})
	endpoints := []string{
		"http://node.example.org:11434", "HTTPS://Node.Example.org/", "http://nas.example.org:11434", "http://10.0.0.5", // kept
		"http://node.example.org/x", "http://node.example.org?", "http://node.example.org/#", "http://u:p@node.example.org",
		"http://127.0.0.1:1", "http://localhost", "http://10.0.0.5:81", "http://169.254.169.254", "http://metadata.goog", "http://127.1",
	}
	for i, ep := range endpoints {
		id := fmt.Sprintf("%016x", i+1)
		rec, _ := json.Marshal(nodeRecord{ID: id, Name: "n" + id, Kind: "gpu", Endpoint: ep, TokenHash: strings.Repeat("a", 64), VRAMGB: 24})
		mr.HSet("test:nodes", id, string(rec))
		mr.ZAdd("test:nodeseen", float64(time.Now().Unix()), id)
	}
	eq(t, a.gw.Reg.Sync(), nil, "sync")
	got := map[string]bool{}
	a.gw.Reg.mu.Lock()
	for _, n := range a.gw.Reg.Nodes {
		got[n.Endpoint] = true
	}
	a.gw.Reg.mu.Unlock()
	want := []string{"http://node.example.org:11434", "https://node.example.org", "http://nas.example.org:11434", "http://10.0.0.5"}
	for _, ep := range want {
		if !got[ep] {
			t.Errorf("%q missing", ep)
		}
	}
	eq(t, len(got), len(want), fmt.Sprintf("nodes in use: %v", got))
}

// The operator's own backend is no claim of a stranger: loopback and a path stay allowed for it.
func TestOwnBackendIsNotJudged(t *testing.T) {
	m := newMock(t)
	e := setup(t, func(c *Config) { c.AllowPrivateNodes, c.OllamaURL, c.LocalVRAMGB = false, m.srv.URL, 24 })
	var static *Node
	e.gw.Reg.mu.Lock()
	for _, n := range e.gw.Reg.Nodes {
		static = n
	}
	e.gw.Reg.mu.Unlock()
	if static == nil || !static.IsStatic {
		t.Fatal("no static node")
	}
	if e.gw.clientFor(static) != e.gw.client || e.gw.clientFor(&Node{Name: "x", Endpoint: m.srv.URL}) != e.gw.nodeClient {
		t.Fatal("wrong client")
	}
	resp, err := e.gw.clientFor(static).Post(m.srv.URL+"/api/chat", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if _, err := e.gw.clientFor(&Node{Name: "x"}).Post(m.srv.URL+"/api/chat", "application/json", strings.NewReader("{}")); !errors.Is(err, netguard.ErrAddress) {
		t.Fatalf("a registered node on loopback: %v", err)
	}
	// Only the operator's configuration makes a node static, never a registration.
	r := e.call("POST", "/v1/nodes/register", enroll, Map{"name": "claims", "kind": "gpu", "vram_gb": 24, "endpoint": "http://node.example.org",
		"models": []string{"m"}, "is_static": true, "IsStatic": true, "static": true})
	eq(t, r.status, 201, "register")
	e.gw.Reg.mu.Lock()
	defer e.gw.Reg.mu.Unlock()
	if n := e.gw.Reg.Nodes[r.json["node_id"].(string)]; n == nil || n.IsStatic {
		t.Fatalf("a registration made its node static: %+v", n)
	}
}

// The node client speaks HTTP/2 to nodes that offer it, verifies certificates, and ignores proxies of the environment.
func TestNodeClientTransport(t *testing.T) {
	c := newNodeClient(nodeAddrRule{allowPrivate: true}, time.Second)
	tr := c.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("a proxy would hide the node's address from the check")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Proto) }))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	if resp, err := c.Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("unknown certificate accepted") // CWE-295
	} else if ue := new(url.Error); !errors.As(err, &ue) || errors.Is(err, netguard.ErrAddress) {
		t.Fatalf("error: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr2 := newNodeClient(nodeAddrRule{allowPrivate: true}, time.Second).Transport.(*http.Transport)
	tr2.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	resp, err := (&http.Client{Transport: tr2}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	eq(t, resp.ProtoMajor, 2, "HTTP version")
}
