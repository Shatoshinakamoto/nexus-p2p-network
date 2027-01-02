// Command p2pshare lets a Go node seed community sharing packages and hold provider leases on them, within the
// operator's caps (row CSH-16 of docs/roadmap/COMMUNITY-SHARING-HUB.md; docs/commands/p2pshare.md). Subcommands:
//
//	p2pshare keygen --key FILE                                   new Ed25519 key (PKCS#8 DER, mode 0600)
//	p2pshare import --store DIR --car FILE [--max-bytes N]       copy a package's content.car into the block store
//	p2pshare check  --store DIR --manifest FILE                  is the package complete? (missing block count)
//	p2pshare lease  --store DIR --key FILE --leases DIR --manifest FILE [--manifest FILE ...]
//	                [--days N] [--max-packages N] [--node HEX] [--gateway URL] [--allow-http]
//	                                                             sign or renew leases for complete packages
//	p2pshare serve  --store DIR [--listen ADDR] [--allow-remote] [--max-inflight N]
//	                                                             answer block requests: POST /v1/share/exchange
//	p2pshare publisher-proof --key FILE --gateway-id ID --challenge C
//	                                                             prove the publisher key for a verified badge (CSH-17)
//
// The store folder has the same layout as nexus-engine's `nexus-share --store` (one file per block, named by CID),
// and the key file is the same PKCS#8 form as its `share-ed25519.pk8`, so one folder and one key can serve both.
//
// Environment (secrets come from files or the environment, never flags):
//
//	P2PSHARE_API_KEY_FILE   file holding the gateway API key (mode 0600), used by `lease --gateway`
//	NEXUS_REQUIRE_PQ        when 1/true, manifests and leases without a post-quantum signature are refused
//
// Exit codes: 0 done; 1 runtime failure; 2 bad usage or configuration. Output is one JSON object on stdout.
//
// Security: runs as an unprivileged user and needs no special rights (CWE-250); `serve` listens on loopback unless
// --allow-remote is given, answers only the fixed binary protocol with bounded bodies, timeouts and an in-flight cap
// (CWE-400, CWE-770); keys and API key files must not be readable by others (CWE-732) and are never printed
// (CWE-532); the gateway URL must be https (http only with --allow-http, INSECURE, DEV ONLY; CWE-319); blocks are
// re-hashed on every read and write (CWE-345).
//
// Dependencies: Go standard library, sharestore and sharepkg (this module).
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/lendlimits"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharepkg"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/sharestore"
)

const (
	defaultStoreBytes = 20_000_000_000 // the app's seeding cap (plan decision CSH-D3)
	maxExchangeBody   = 4 + sharestore.MaxHave*65 + 64
	maxLeaseFiles     = 100000
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "import":
		err = importCmd(os.Args[2:])
	case "check":
		err = check(os.Args[2:])
	case "lease":
		err = lease(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	case "publisher-proof":
		err = publisherProof(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: p2pshare keygen|import|check|lease|serve|publisher-proof [flags] (docs/commands/p2pshare.md)")
	os.Exit(2)
}

func bad(msg string) {
	fmt.Fprintln(os.Stderr, "error:", msg)
	os.Exit(2)
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func parse(fs *flag.FlagSet, args []string) {
	fs.SetOutput(os.Stderr)
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		os.Exit(2)
	}
}

// privateFileOK checks that path is a small regular file that only its owner can read (CWE-59, CWE-732).
func privateFileOK(path string, max int64) error {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > max {
		return errors.New("not a small regular file")
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return errors.New("readable by others; run chmod 600")
	}
	return nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	if err := privateFileOK(path, 4096); err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("key file unreadable")
	}
	k, err := x509.ParsePKCS8PrivateKey(b)
	ek, isEd := k.(ed25519.PrivateKey)
	if err != nil || !isEd {
		return nil, errors.New("key file is not a PKCS#8 Ed25519 key")
	}
	return ek, nil
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	path := fs.String("key", "", "key file to create")
	parse(fs, args)
	if *path == "" {
		bad("--key is required")
	}
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	// SECURITY: O_EXCL so an existing key is never overwritten; owner-only mode (CWE-732).
	f, err := os.OpenFile(*path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("cannot create the key file (it may exist already)")
	}
	_, werr := f.Write(der)
	if cerr := f.Close(); werr != nil || cerr != nil {
		return errors.New("key write failed")
	}
	return printJSON(map[string]any{"provider_key": sharestore.ProviderKey(k)})
}

func openStore(dir string, max int64) *sharestore.Store {
	if dir == "" {
		bad("--store is required")
	}
	if max < 1 {
		bad("--max-bytes must be positive")
	}
	s, err := sharestore.Open(dir, max)
	if err != nil {
		bad("store: " + err.Error())
	}
	return s
}

func importCmd(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	dir := fs.String("store", "", "block store folder")
	car := fs.String("car", "", "content.car of a packed package")
	max := fs.Int64("max-bytes", defaultStoreBytes, "store byte cap")
	parse(fs, args)
	s := openStore(*dir, *max)
	f, err := os.Open(*car)
	if err != nil {
		bad("--car unreadable")
	}
	defer f.Close()
	root, n, err := sharestore.ImportCAR(s, f, sharestore.ReadLimits{MaxTotalBytes: *max, MaxBlocks: 1 << 24})
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"root_cid": root.String(), "blocks": n, "store_bytes": s.Used()})
}

func readManifest(path string) ([]byte, *sharepkg.Listing) {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > sharepkg.MaxManifest {
		bad("manifest unreadable or too large: " + filepath.Base(path))
	}
	l, err := sharepkg.VerifyManifest(b, sharepkg.PolicyFromEnv())
	if err != nil {
		bad("manifest does not verify (" + err.Error() + "): " + filepath.Base(path))
	}
	return b, l
}

func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	dir := fs.String("store", "", "block store folder")
	mpath := fs.String("manifest", "", "signed manifest.json")
	parse(fs, args)
	s := openStore(*dir, defaultStoreBytes)
	_, l := readManifest(*mpath)
	root, err := sharestore.ParseCID(l.RootCID)
	if err != nil {
		return err
	}
	miss, err := sharestore.Missing(s, root, 1<<24)
	if err != nil {
		return err
	}
	return printJSON(map[string]any{"manifest_cid": l.CID, "root_cid": l.RootCID, "complete": len(miss) == 0,
		"missing": len(miss), "pointer_only": l.PointerOnly})
}

// gatewayURL checks the --gateway value (CWE-319: https unless the operator allows plain http for a dev setup).
func gatewayURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("--gateway must be a plain base URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && allowHTTP) {
		return nil, errors.New("--gateway must be https (http only with --allow-http, INSECURE, DEV ONLY)")
	}
	return u, nil
}

func apiKey() (string, error) {
	p := os.Getenv("P2PSHARE_API_KEY_FILE")
	if p == "" {
		return "", errors.New("set P2PSHARE_API_KEY_FILE to post leases to a gateway")
	}
	if err := privateFileOK(p, 4096); err != nil {
		return "", fmt.Errorf("API key file: %w", err)
	}
	b, err := os.ReadFile(p)
	k := strings.TrimSpace(string(b))
	if err != nil || k == "" || strings.ContainsAny(k, " \t\r\n") {
		return "", errors.New("API key file unreadable")
	}
	return k, nil
}

// postLease sends one lease to the gateway's community hub (POST /v1/hub/leases). Returns the HTTP status.
func postLease(ctx context.Context, base *url.URL, key string, lease []byte) (int, error) {
	body, _ := json.Marshal(map[string]string{"lease": string(lease)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String()+"/v1/hub/leases", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	c := &http.Client{Timeout: 30 * time.Second,
		// SECURITY: no redirects, so the API key never goes to another host (CWE-601, CWE-522).
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}

// writeLease writes <cid>.lease.json into dir atomically (owner-only, CWE-367, CWE-732).
func writeLease(dir, cid string, b []byte) error {
	tmp, err := os.CreateTemp(dir, ".lease-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Chmod(tmp.Name(), 0o600) != nil {
		_ = os.Remove(tmp.Name())
		return errors.New("lease write failed")
	}
	// SECURITY: the file name is the verified manifest CID (base32 text), never caller text (CWE-22).
	if err := os.Rename(tmp.Name(), filepath.Join(dir, cid+".lease.json")); err != nil {
		_ = os.Remove(tmp.Name())
		return errors.New("lease write failed")
	}
	return nil
}

func lease(args []string) error {
	fs := flag.NewFlagSet("lease", flag.ExitOnError)
	dir := fs.String("store", "", "block store folder")
	keyPath := fs.String("key", "", "provider key (PKCS#8 Ed25519, mode 0600)")
	leaseDir := fs.String("leases", "", "folder holding this node's leases (<manifest-cid>.lease.json)")
	var manifests multi
	fs.Var(&manifests, "manifest", "signed manifest.json (repeat)")
	days := fs.Int("days", 7, "lease length in days (1-30)")
	maxPk := fs.Int("max-packages", 100, "most packages leased at once (1-100000)")
	node := fs.String("node", "", "swarm node key to dial (64 hex), optional")
	gw := fs.String("gateway", "", "gateway base URL to post new leases to, optional")
	allowHTTP := fs.Bool("allow-http", false, "allow an http gateway URL (INSECURE, DEV ONLY)")
	parse(fs, args)
	if *keyPath == "" || *leaseDir == "" || len(manifests) == 0 {
		bad("--key, --leases and at least one --manifest are required")
	}
	caps := sharestore.Caps{MaxPackages: *maxPk, Days: *days}
	if err := caps.Validate(); err != nil {
		bad(err.Error())
	}
	var base *url.URL
	var key string
	if *gw != "" {
		var err error
		if base, err = gatewayURL(*gw, *allowHTTP); err != nil {
			bad(err.Error())
		}
		if key, err = apiKey(); err != nil {
			bad(err.Error())
		}
	}
	s := openStore(*dir, defaultStoreBytes)
	k, err := loadKey(*keyPath)
	if err != nil {
		bad(err.Error())
	}
	if err := os.MkdirAll(*leaseDir, 0o700); err != nil {
		return errors.New("cannot create the leases folder")
	}
	var ms, current [][]byte
	for _, p := range manifests {
		b, _ := readManifest(p)
		ms = append(ms, b)
	}
	ents, _ := os.ReadDir(*leaseDir)
	for i, e := range ents {
		if i >= maxLeaseFiles {
			break
		}
		if !strings.HasSuffix(e.Name(), ".lease.json") {
			continue
		}
		if fi, err := e.Info(); err != nil || !fi.Mode().IsRegular() || fi.Size() > sharepkg.MaxLease {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(*leaseDir, e.Name())); err == nil {
			current = append(current, b)
		}
	}
	now := time.Now().Unix()
	plan, err := sharestore.PlanLeases(s, ms, current, sharestore.ProviderKey(k), caps, sharepkg.PolicyFromEnv(), now)
	if err != nil {
		return err
	}
	signed, posted := []string{}, map[string]int{}
	for _, l := range plan.Sign {
		b, err := sharestore.SignLease(l, *node, k, *days, now)
		if err != nil {
			return err
		}
		if err := writeLease(*leaseDir, l.CID, b); err != nil {
			return err
		}
		signed = append(signed, l.CID)
		if base != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			st, err := postLease(ctx, base, key, b)
			cancel()
			if err != nil {
				st = 0
			}
			posted[l.CID] = st
		}
	}
	out := map[string]any{"provider_key": sharestore.ProviderKey(k), "signed": signed, "kept": plan.Keep,
		"incomplete": plan.Incomplete, "over_cap": plan.OverCap, "skipped": plan.Skipped, "days": *days}
	if base != nil {
		out["posted"] = posted
	}
	return printJSON(out)
}

// isLoopback reports whether addr listens only on a loopback address.
func isLoopback(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// exchangeHandler answers POST /v1/share/exchange with sharestore.Serve. A full in-flight set answers Busy for GET.
func exchangeHandler(s *sharestore.Store, slots chan struct{}, lend *lendlimits.Guard) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/share/exchange", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// SECURITY: requests are at most one HAVE of 256 CIDs (CWE-400).
		body, err := io.ReadAll(io.LimitReader(r.Body, maxExchangeBody+1))
		if err != nil || len(body) > maxExchangeBody {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		access := sharestore.Allow
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			access = sharestore.Busy // upload budget used up for now (CWE-770)
		}
		if lend.Refuse(lendlimits.Storage) != "" || !lend.UploadLeft() {
			access = sharestore.Busy // the computer's own limits (DSV-72)
		}
		ans := sharestore.Serve(s, body, access)
		if !lend.TakeUpload(int64(len(ans))) {
			http.Error(w, "nothing left to send today", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(ans)
	})
	return mux
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("store", "", "block store folder")
	listen := fs.String("listen", "127.0.0.1:7740", "listen address")
	allowRemote := fs.Bool("allow-remote", false, "listen on a non-loopback address")
	inflight := fs.Int("max-inflight", 8, "most block uploads at once (1-256)")
	parse(fs, args)
	if *inflight < 1 || *inflight > 256 {
		bad("--max-inflight must be 1-256")
	}
	// SECURITY: loopback only unless the operator chooses otherwise (NIST CM-7, deny by default).
	if !isLoopback(*listen) && !*allowRemote {
		bad("--listen is not a loopback address; add --allow-remote to serve other machines")
	}
	lend, err := lendlimits.Open(func(f string, a ...any) { fmt.Fprintf(os.Stderr, "p2pshare: "+f+"\n", a...) })
	if err != nil {
		bad(err.Error())
	}
	defer lend.Close()
	s := openStore(*dir, defaultStoreBytes)
	srv := &http.Server{Addr: *listen, Handler: exchangeHandler(s, make(chan struct{}, *inflight), lend),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	_ = printJSON(map[string]any{"listening": ln.Addr().String(), "store_bytes": s.Used()})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// publisherBindDomain and the message layout must match the gateway (hub_publishers.go pubSigned).
const publisherBindDomain = "NEXUS-SHARE-PUBLISHER-BIND-v1"

var (
	gatewayIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`) // same rule as p2pnode --contributor-proof
	challengeRe = regexp.MustCompile(`^p2pcb1_[A-Za-z0-9_-]{43}$`)
)

// publisherProofMessage is "NEXUS-SHARE-PUBLISHER-BIND-v1" 0x00 gateway_id 0x00 challenge 0x00 publisher_key_hex.
func publisherProofMessage(gatewayID, challenge, publisher string) []byte {
	return []byte(publisherBindDomain + "\x00" + gatewayID + "\x00" + challenge + "\x00" + publisher)
}

// publisherProof signs a gateway's single-use challenge with the publisher key (CSH-17). The output goes to
// POST /v1/contributor/publishers with an account sign-in that has the contribute scope.
//
// SECURITY: the message names the gateway id and the challenge, so a proof works once and only on that gateway
// (CWE-294); inputs are allow-listed (CWE-20); the key is never printed (CWE-532).
func publisherProof(args []string) error {
	fs := flag.NewFlagSet("publisher-proof", flag.ExitOnError)
	keyPath := fs.String("key", "", "publisher key (PKCS#8 Ed25519, mode 0600; nexus-share's share-ed25519.pk8 works)")
	gwID := fs.String("gateway-id", "", "the gateway's id, as POST /v1/contributor/challenge answered")
	ch := fs.String("challenge", "", "the challenge, as POST /v1/contributor/challenge answered")
	parse(fs, args)
	if !gatewayIDRe.MatchString(*gwID) || !challengeRe.MatchString(*ch) {
		bad("--gateway-id and --challenge are required, as the gateway gave them")
	}
	k, err := loadKey(*keyPath)
	if err != nil {
		bad(err.Error())
	}
	pub := sharestore.ProviderKey(k)
	sig := ed25519.Sign(k, publisherProofMessage(*gwID, *ch, pub))
	return printJSON(map[string]string{"challenge": *ch, "publisher_key_hex": pub, "signature_hex": hex.EncodeToString(sig)})
}
