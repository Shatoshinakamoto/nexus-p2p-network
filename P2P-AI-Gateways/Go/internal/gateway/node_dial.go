// node_dial.go -- where the gateway may connect when it calls a node that registered itself with an address
// (POST /v1/nodes/register; docs/features/node-endpoint-guard.md).
//
// Purpose: such a node says "send my work to this address", and the gateway then sends it signed requests from inside
// the operator's network. The address is the node's claim, so the gateway decides which claims it follows. One rule
// (nodeAddrRule) is applied twice:
//   - check: the text of the endpoint, when a node registers and again for every node record read from shared state, so
//     a record written before an update or by another program is judged like a new one;
//   - dialContext: the address the connection is really made to, for every connection: first call, retry, and each
//     address of a name that has several. Redirects are not followed at all. The text cannot decide this alone, because
//     a name resolves to whatever its owner says, and to something else the next time.
//
// The operator's own backend (GATEWAY_OLLAMA_URL, the static node) is not a claim and keeps its own client.
//
// Inputs / trust boundaries: endpoint texts from nodes and from Redis, and DNS answers (all untrusted); the two
// settings GATEWAY_ALLOW_PRIVATE_NODES and GATEWAY_NODE_PRIVATE_HOSTS (operator, trusted after validation).
// Outputs: a connection, or netguard.ErrAddress; a normalised endpoint, or a fixed text for the caller.
//
// Security controls: server-side request forgery (CWE-918, OWASP API7:2023, NIST SC-7, AC-4) with the check on the
// connected address (DNS rebinding, CWE-350, CWE-367); an endpoint is scheme, host and port only, so a node cannot
// choose the path, query or credentials of the gateway's request (CWE-20, CWE-441); private addresses are opened per
// host:port, never as a whole, unless the operator says so (least privilege, NIST AC-6, CM-7); refusals are logged for
// the operator without the address (NIST AU-2, CWE-532) and look like an unreachable node to clients (CWE-209).
//
// Dependencies: Go standard library, and netguard of this repository's Go node module (the shared address rule).
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/netguard"
)

const (
	maxNodeEndpoint     = 512              // characters of a registered endpoint
	maxNodePrivateHosts = 32               // entries of GATEWAY_NODE_PRIVATE_HOSTS
	nodeDialTimeout     = 10 * time.Second // name lookup and connection to a node
	nodeRefusedLogEvery = time.Minute      // at most one log line about refused node addresses in this time (CWE-779)
)

// nodeHostRe is the grammar of a node's host name: labels of letters, digits, hyphen and underscore (container names
// use it), one optional trailing dot. Non-ASCII names are written in their xn-- form.
var nodeHostRe = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.?$`)

// metadataNames are host names that exist only to reach a cloud's metadata service. Their addresses are refused at
// connect time too; the names give an early, clear refusal.
var metadataNames = map[string]bool{"metadata": true, "metadata.google.internal": true, "metadata.goog": true}

// nodeAddrRule says which addresses a node that registered itself may have.
type nodeAddrRule struct {
	allowPrivate bool            // GATEWAY_ALLOW_PRIVATE_NODES: private addresses for every node
	hosts        map[string]bool // GATEWAY_NODE_PRIVATE_HOSTS: private addresses for these host:port pairs (nodeHostKey)
}

// nodeRule returns the node address rule of this configuration. Entries that skipped Validate and do not parse are
// ignored, which leaves their hosts closed.
func (c *Config) nodeRule() nodeAddrRule {
	r := nodeAddrRule{allowPrivate: c.AllowPrivateNodes, hosts: map[string]bool{}}
	for _, e := range c.NodePrivateHosts {
		if key, err := parseNodePrivateHost(e); err == nil {
			r.hosts[key] = true
		}
	}
	return r
}

// nodeHostKey is the one spelling of host:port used for comparing: lower case, an IP address in its short form.
func nodeHostKey(host, port string) string {
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	return net.JoinHostPort(strings.ToLower(host), port)
}

// endsInNumber reports a host whose last label is a number (127.1, 0x7f.1, 2130706433). System resolvers read such
// names as addresses.
func endsInNumber(host string) bool {
	host = strings.TrimSuffix(host, ".")
	last := host[strings.LastIndexByte(host, '.')+1:]
	if strings.Trim(last, "0123456789") == "" {
		return true
	}
	hex, found := strings.CutPrefix(last, "0x")
	return found && strings.Trim(hex, "0123456789abcdef") == ""
}

// parseNodeHost checks a lower-case host name or IP address. It returns the class of an IP address (named is false) or
// named true for a name; ok is false for anything else.
func parseNodeHost(host string) (class netguard.Class, named, ok bool) {
	if a, err := netip.ParseAddr(host); err == nil {
		return netguard.Classify(a), false, true
	}
	// SECURITY: an allow-listed grammar, and no name that a resolver would read as an address in another spelling (CWE-20).
	if len(host) > 253 || !nodeHostRe.MatchString(host) || endsInNumber(host) {
		return netguard.Never, false, false
	}
	return netguard.Never, true, true
}

// parseNodePort accepts 1-65535 in plain digits.
func parseNodePort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

// parseNodePrivateHost reads one entry of GATEWAY_NODE_PRIVATE_HOSTS: a host name or IP address with its port
// (nas.example:11434, 192.168.1.20:11434, [fd12:3456::7]:11434).
//
// Security: the port is required, so an entry opens one service and not a whole machine (NIST CM-7). An address that
// no setting may open (cloud metadata, link-local, multicast) is an error, so a wrong entry stops the start (CM-6).
func parseNodePrivateHost(entry string) (string, error) {
	host, port, err := net.SplitHostPort(strings.ToLower(strings.TrimSpace(entry)))
	if err != nil || !parseNodePort(port) {
		return "", errors.New("must be host:port")
	}
	class, named, ok := parseNodeHost(host)
	switch {
	case !ok:
		return "", errors.New("must be a host name or IP address with its port")
	case named && metadataNames[strings.TrimSuffix(host, ".")], !named && class == netguard.Never:
		return "", errors.New("names an address that is never allowed for a node")
	}
	return nodeHostKey(host, port), nil
}

// validNodePrivateHosts checks GATEWAY_NODE_PRIVATE_HOSTS.
func validNodePrivateHosts(list []string) error {
	if len(list) > maxNodePrivateHosts {
		return fmt.Errorf("GATEWAY_NODE_PRIVATE_HOSTS must list at most %d host:port entries", maxNodePrivateHosts)
	}
	for i, e := range list {
		if _, err := parseNodePrivateHost(e); err != nil {
			return fmt.Errorf("GATEWAY_NODE_PRIVATE_HOSTS entry %d %w", i+1, err)
		}
	}
	return nil
}

// private reports whether private addresses are open for this host:port.
func (r nodeAddrRule) private(host, port string) bool {
	return r.allowPrivate || r.hosts[nodeHostKey(host, port)]
}

// check reads a node's endpoint: http or https, a host, an optional port, and at most a bare "/" after it.
//
// It returns the endpoint in its normal form (scheme://host[:port], lower case, no slash) and "", or "" and the reason
// for the node's operator. The reason never repeats the input.
//
// Security: the gateway adds the path of each call itself. A path, query, fragment or user name in the endpoint would
// let a node choose more of the gateway's request than where it goes, so they are refused (CWE-20, CWE-441). For a name
// this is only the first check; dialContext judges the address it resolves to.
func (r nodeAddrRule) check(raw string) (endpoint, problem string) {
	if raw == "" || len(raw) > maxNodeEndpoint {
		return "", "invalid endpoint"
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", "invalid endpoint"
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return "", "endpoint must be http(s) without credentials"
	}
	// SECURITY: judged on the raw text, because url.Parse drops an empty query or fragment ("http://host?", "http://host#").
	if (u.Path != "" && u.Path != "/") || strings.ContainsAny(raw, "?#") {
		return "", "endpoint must be scheme, host and port only"
	}
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if strings.HasSuffix(u.Host, ":") || port != "" && !parseNodePort(port) {
		return "", "invalid endpoint port"
	}
	dialPort := port // the port net/http dials, which is what GATEWAY_NODE_PRIVATE_HOSTS lists
	if dialPort == "" {
		if dialPort = "80"; u.Scheme == "https" {
			dialPort = "443"
		}
	}
	class, named, ok := parseNodeHost(host)
	switch name := strings.TrimSuffix(host, "."); {
	case !ok:
		return "", "endpoint host must be a name or a full IP address"
	case named && metadataNames[name], !named && class == netguard.Never:
		return "", "endpoint address not allowed"
	case r.private(host, dialPort):
	case named && (name == "localhost" || strings.HasSuffix(name, ".localhost")), !named && class != netguard.Public:
		return "", "private endpoints disabled"
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), ""
}

// dialContext connects to a registered node.
//
// Security: net/http calls it with the host name and port of every new connection. The dialer's Control hook then sees
// each address that name resolved to, right before the connection is made, and refuses it unless it is public, or
// private and open for exactly this host and port. Cloud metadata, link-local, multicast and reserved addresses are
// refused whatever the settings say (CWE-918, CWE-367).
func (r nodeAddrRule) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, netguard.ErrAddress
	}
	private := r.private(host, port)
	d := net.Dialer{Timeout: nodeDialTimeout, Control: netguard.Control(func(ap netip.AddrPort) bool {
		return netguard.Allowed(ap.Addr(), private)
	})}
	return d.DialContext(ctx, network, addr)
}

// newNodeClient is the HTTP client for registered nodes. headerWait is GATEWAY_NODE_TIMEOUT_SEC.
func newNodeClient(r nodeAddrRule, headerWait time.Duration) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil, // SECURITY: never an environment proxy; the address check must see the node itself
			DialContext:           r.dialContext,
			ForceAttemptHTTP2:     true, // net/http turns HTTP/2 off when it gets a dialer, unless it is asked for
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       90 * time.Second,
			ResponseHeaderTimeout: headerWait,
		},
		// SECURITY: a redirect would send the prompt to an address of the node's choice (CWE-601, CWE-918).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// clientFor returns the client for calls to n.
//
// Security: only the operator's own backend (IsStatic, set from GATEWAY_OLLAMA_URL and never from a registration or a
// shared record) is called without the address rule.
func (g *Gateway) clientFor(n *Node) *http.Client {
	if n.IsStatic {
		return g.client
	}
	return g.nodeClient
}

// noteNodeCall tells the operator when a call to n failed because its address is not allowed. Clients see the ordinary
// "node unreachable".
//
// Security: the node's name is allow-listed text and the address is left out (CWE-117, CWE-532); at most one line per
// nodeRefusedLogEvery, so a node that keeps failing cannot fill the log (CWE-779).
func (g *Gateway) noteNodeCall(n *Node, err error) {
	if !errors.Is(err, netguard.ErrAddress) {
		return
	}
	now := time.Now().UnixNano()
	last := g.nodeRefusedAt.Load()
	if last != 0 && now-last < int64(nodeRefusedLogEvery) || !g.nodeRefusedAt.CompareAndSwap(last, now) {
		return
	}
	log.Printf("gateway: node %s was not called: its host leads to an address that nodes may not have here "+
		"(GATEWAY_ALLOW_PRIVATE_NODES, GATEWAY_NODE_PRIVATE_HOSTS)", n.Name)
}
