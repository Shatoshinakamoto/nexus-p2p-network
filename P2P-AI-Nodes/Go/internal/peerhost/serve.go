package peerhost

// serve.go -- runs a provider from one settings file: the peer service, relay tunnels, the web side and the housekeeping.
//
// Purpose: one file says everything a person lends and to whom (docs/configuration/p2phost-provider.md). cmd/p2phost and,
// later, the desktop app's provider page start the same code.
//
// Inputs / trust boundaries: the settings file belongs to the provider (checked strictly, fail closed). Everything that comes in
// through the listeners is untrusted (provider.go, web.go).
//
// Security controls: CWE-1188 / NIST CM-7 (loopback listeners and no relay unless set), CWE-319 (no plain HTTP beyond this
// computer without an explicit switch), CWE-400 (time limits and connection caps), CWE-732 (key file), CWE-20.
//
// Dependencies: Go standard library, internal/reach.

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

// WebSettings are the settings of the public web side; no listen address means there is none.
type WebSettings struct {
	Listen string `json:"listen"`
	Domain string `json:"domain"`
	// Domains are people's own names that may show a site here, each after a DNS proof (domains.go).
	Domains     []string `json:"domains"`
	CertFile    string   `json:"cert_file"`
	KeyFile     string   `json:"key_file"`
	PlainHTTPOK bool     `json:"plain_http_ok"`
	MaxOpen     int      `json:"max_open"`
}

// Settings is the provider's file.
type Settings struct {
	State             string      `json:"state"`
	Listen            string      `json:"listen"`
	Relays            []string    `json:"relays"`
	RelayCAFile       string      `json:"relay_ca_file"`
	HolePunching      *bool       `json:"hole_punching"`
	Folders           []Folder    `json:"folders"`
	KeepFreeBytes     *int64      `json:"keep_free_bytes"`
	UploadPerDayBytes int64       `json:"upload_per_day_bytes"`
	UploadPerSecond   int64       `json:"upload_bytes_per_second"`
	Hours             []string    `json:"hours"`
	Owners            []Owner     `json:"owners"`
	Follow            []Follow    `json:"follow"`
	RefusedSites      []string    `json:"refused_sites"`
	Prices            Prices      `json:"prices"`
	Web               WebSettings `json:"web"`

	Lend *lendlimits.Guard `json:"-"` // the limits of the whole computer (DSV-72), set by the program that starts
}

const defaultKeepFree = int64(5) << 30

// ReadSettings reads and checks a settings file.
func ReadSettings(path string) (*Settings, error) {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 1<<20 {
		return nil, errors.New("the settings file cannot be read")
	}
	var s Settings
	if strictJSON(b, &s) != nil {
		return nil, errors.New("the settings file is not valid: check the names of the settings and the commas")
	}
	if s.Listen == "" {
		s.Listen = "127.0.0.1:7743"
	}
	if s.Web.Domain == "" {
		s.Web.Domain = "localhost"
	}
	if s.Web.MaxOpen == 0 {
		s.Web.MaxOpen = 64
	}
	if s.KeepFreeBytes == nil {
		v := defaultKeepFree
		s.KeepFreeBytes = &v
	}
	switch {
	case !filepath.IsAbs(s.State):
		return nil, errors.New("state must be a full path")
	case s.UploadPerDayBytes < 0 || s.UploadPerSecond < 0 || (s.UploadPerSecond > 0 && s.UploadPerSecond < 16<<10):
		return nil, errors.New("upload limits must be 0 (none) or positive, and a speed at least 16384 bytes per second")
	case !s.Prices.valid():
		return nil, errors.New("prices must be 0-1000000000 millionths of a dollar for one GiB")
	case len(s.Relays) > 4:
		return nil, errors.New("at most 4 relays")
	case s.Web.MaxOpen < 1 || s.Web.MaxOpen > 4096:
		return nil, errors.New("web.max_open must be 1-4096")
	case !reach.ValidHostName(s.Web.Domain) && s.Web.Domain != "localhost":
		return nil, errors.New("web.domain must be a host name")
	case !validDomains(s.Web.Domains, s.Web.Domain):
		return nil, errors.New("web.domains: at most 64 host names in small letters, none twice and none equal to, below or above web.domain")
	case (s.Web.CertFile == "") != (s.Web.KeyFile == ""):
		return nil, errors.New("web.cert_file and web.key_file belong together")
	case s.Web.Listen != "" && s.Web.CertFile == "" && !loopback(s.Web.Listen) && !s.Web.PlainHTTPOK:
		// SECURITY: visitors' traffic must not cross a network in plain text by accident (CWE-319, NIST SC-8).
		return nil, errors.New("web.listen is open to other computers: set cert_file and key_file, or plain_http_ok behind your own HTTPS proxy")
	}
	return &s, nil
}

func loopback(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(h)
	return err == nil && (h == "localhost" || (ip != nil && ip.IsLoopback()))
}

// RelayDialer makes the caller's side of relays from their URLs. No URLs give nil: direct addresses only.
func RelayDialer(urls []string, caFile string, punch bool) (*reach.Dialer, error) {
	if len(urls) == 0 {
		return nil, nil
	}
	eps, roots, err := relays(urls, caFile)
	if err != nil {
		return nil, err
	}
	return &reach.Dialer{Relays: eps, RootCAs: roots, Punch: punch}, nil
}

func relays(urls []string, caFile string) (eps []reach.RelayEndpoint, roots *x509.CertPool, err error) {
	for _, u := range urls {
		// The addresses come from a settings file, a command, or a code of another person (an invite to a shared page, a form),
		// and from the later member lists of such a page. A relay at home is allowed, because people run them there.
		// SECURITY: a cloud metadata address never is (internal/reach). A TCP connection to the address opens before the other
		// side has proved a key; nothing of the person is sent before that, and no answer is shown (CWE-918).
		ep, err := reach.ParseRelayURL(u, true)
		if err != nil {
			return nil, nil, err
		}
		eps = append(eps, ep)
	}
	if caFile != "" {
		if roots, err = reach.LoadCAFile(caFile); err != nil {
			return nil, nil, fmt.Errorf("relay_ca_file: %w", err)
		}
	}
	return eps, roots, nil
}

// Running tells the starter where the provider listens and which key it has.
type Running struct {
	Key  string `json:"provider_key"`
	Peer string `json:"listen"`
	Web  string `json:"web,omitempty"`
}

// ProviderKey reads the provider's key from its state folder, and makes it at the first start.
func ProviderKey(state string) (ed25519.PrivateKey, error) {
	if err := os.MkdirAll(state, 0o700); err != nil {
		return nil, errors.New("the state folder cannot be made")
	}
	k, _, err := reach.LoadOrCreateSeedKey(filepath.Join(state, "provider.key"))
	return k, err
}

// FolderUsage is what one lent folder holds. Free is the free space of its drive, -1 when that cannot be read.
type FolderUsage struct {
	Path     string `json:"path"`
	MaxBytes int64  `json:"max_bytes"`
	Used     int64  `json:"used_bytes"`
	Free     int64  `json:"free_bytes"`
}

// Usage is what a provider stores and has sent, read from its files; a provider that runs saves its count of sent bytes
// every 8 MiB, so SentToday can be that much behind.
type Usage struct {
	Key       string        `json:"provider_key"`
	Folders   []FolderUsage `json:"folders"`
	SentToday int64         `json:"sent_today_bytes"`
	OpenNow   bool          `json:"open_now"` // by the hours and today's limit
	// ClosedBy says which rule of the computer's limits file stops the lending now; empty when none does.
	ClosedBy string `json:"closed_by,omitempty"`
	Prices   Prices `json:"prices"` // what owners are asked
}

// ReadUsage checks every setting the way Serve does, without a listener or a connection, and reads the counts. It makes the
// provider's key and the block folders when they are missing, as the first start would.
func ReadUsage(s *Settings) (Usage, error) {
	key, err := ProviderKey(s.State)
	if err != nil {
		return Usage{}, err
	}
	hours, err := lendlimits.ParseWindows(s.Hours)
	if err != nil {
		return Usage{}, err
	}
	if _, _, err := relays(s.Relays, s.RelayCAFile); err != nil {
		return Usage{}, err
	}
	pool, err := OpenPool(s.Folders, *s.KeepFreeBytes)
	if err != nil {
		return Usage{}, err
	}
	m := NewMeter(filepath.Join(s.State, "sent.json"), s.UploadPerDayBytes, s.UploadPerSecond, hours, nil)
	m.Lend = s.Lend
	p := &Provider{opt: ProviderOptions{Owners: s.Owners, Follows: s.Follow, Refused: s.RefusedSites}, owners: map[string]int64{}, refused: &refusals{fixed: map[string]bool{}}}
	if err := p.people(); err != nil {
		return Usage{}, err
	}
	u := Usage{Key: hex.EncodeToString(key.Public().(ed25519.PublicKey)), OpenNow: m.OpenFor(lendlimits.Storage), SentToday: m.sent,
		ClosedBy: s.Lend.Refuse(lendlimits.Storage), Prices: s.Prices}
	for i, f := range pool.folders {
		u.Folders = append(u.Folders, FolderUsage{s.Folders[i].Path, s.Folders[i].MaxBytes, f.store.Used(), pool.free(f.dir)})
	}
	return u, nil
}

// Serve runs a provider until ctx ends. started is called once everything listens.
func Serve(ctx context.Context, s *Settings, logf func(string, ...any), started func(Running)) error {
	key, err := ProviderKey(s.State)
	if err != nil {
		return err
	}
	hours, err := lendlimits.ParseWindows(s.Hours)
	if err != nil {
		return err
	}
	pool, err := OpenPool(s.Folders, *s.KeepFreeBytes)
	if err != nil {
		return err
	}
	punch := s.HolePunching == nil || *s.HolePunching
	dialer, err := RelayDialer(s.Relays, s.RelayCAFile, punch)
	if err != nil {
		return err
	}
	meter := NewMeter(filepath.Join(s.State, "sent.json"), s.UploadPerDayBytes, s.UploadPerSecond, hours, nil)
	meter.Lend, pool.Lend = s.Lend, s.Lend
	defer s.Lend.Close()
	p, err := NewProvider(ProviderOptions{Dir: s.State, Pool: pool, Meter: meter, Owners: s.Owners, Refused: s.RefusedSites,
		Follows: s.Follow, Prices: s.Prices, Connect: Connector{key, dialer}, Logf: logf})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ln, err := net.Listen("tcp", s.Listen)
	if err != nil {
		return errors.New("the listen address cannot be used")
	}
	defer ln.Close()
	dl, err := listenDevices(ln, key, 64)
	if err != nil {
		return err
	}
	quiet := log.New(io.Discard, "", 0) // net/http's own lines name addresses (CWE-532)
	peerSrv := &http.Server{Handler: p.Handler(), ConnContext: connPeer, ErrorLog: quiet, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 5 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10}
	run := Running{Key: hex.EncodeToString(key.Public().(ed25519.PublicKey)), Peer: ln.Addr().String()}
	fails := make(chan error, 8)
	go func() { fails <- peerSrv.Serve(dl) }()
	defer peerSrv.Close()

	if s.Web.Listen != "" {
		wl, err := net.Listen("tcp", s.Web.Listen)
		if err != nil {
			return errors.New("web.listen cannot be used")
		}
		run.Web = wl.Addr().String()
		webSrv := &http.Server{Handler: p.WebHandler(s.Web.Domain, s.Web.MaxOpen, s.Web.Domains...), ErrorLog: quiet, ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		defer webSrv.Close()
		go func() {
			if s.Web.CertFile != "" {
				fails <- webSrv.ServeTLS(wl, s.Web.CertFile, s.Web.KeyFile)
			} else {
				fails <- webSrv.Serve(wl)
			}
		}()
	}
	if len(s.Relays) > 0 {
		eps, roots, err := relays(s.Relays, s.RelayCAFile)
		if err != nil {
			return err
		}
		for i, ep := range eps {
			// Each relay forwards one named port to our own listener and to nothing else (CWE-441). Only the first one
			// carries hole punching: one direct path is enough.
			cfg := reach.TunnelConfig{RelayAddr: ep.Addr, RelayName: ep.Name, RelayPin: ep.Pin, RootCAs: roots, Key: key,
				Forward: map[int]string{RelayPort: localTarget(ln.Addr())}, Punch: punch && i == 0, Logf: logf}
			go func() {
				if err := reach.RunTunnel(ctx, cfg); err != nil {
					fails <- err
				}
			}()
		}
	}
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	started(run)
	select {
	case <-ctx.Done():
		err = nil
	case err = <-fails:
	}
	cancel()
	<-done // the day's count is saved before the program ends
	return err
}

// localTarget is the address the relay agent uses to reach our own listener.
func localTarget(a net.Addr) string {
	host, port, _ := net.SplitHostPort(a.String())
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		if strings.Contains(host, ":") {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	}
	return net.JoinHostPort(host, port)
}
