package main

// relaylistcmds.go: the signed relay directory on the command line (plan row SHP-N4, docs/features/relay-directory.md,
// docs/commands/p2preach.md "relays").
//
//	p2preach relays keygen --out FILE                     a publisher key (owner-only file); prints the public key
//	p2preach relays pin --cert FILE                       the spki_sha256 of a relay's PEM certificate
//	p2preach relays sign --key-file FILE --in DRAFT --out FILE [--version N] [--valid 720h] [--allow-private-relay]
//	p2preach relays show --file FILE --publisher KEY [--seen FILE] [--allow-private-relay]
//
// It also holds the --relays-* flags that `serve` and `dial` share (relayListFlags).
//
// Inputs / trust boundaries: every file is untrusted until internal/reach checked it; the publisher's public key comes
// from the person. Outputs: the signed list, public values and fixed error texts.
//
// Security controls: the private key is only ever read from an owner-only file and never printed (CWE-214, CWE-532,
// CWE-732, NIST SC-12); a new key comes from crypto/rand with O_EXCL (CWE-59, CWE-338); sign never replaces a list with
// one of the same or a lower version (CWE-294) and writes through a temporary file and rename (CWE-367); show and the
// flags refuse whatever does not verify (CWE-347, fail closed).
//
// Dependencies: Go standard library and internal/reach.

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/reach"
)

func relaysCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "keygen":
			return relaysKeygen(args[1:], stdout, stderr)
		case "pin":
			return relaysPin(args[1:], stdout, stderr)
		case "sign":
			return relaysSign(args[1:], stdout, stderr)
		case "show":
			return relaysShow(args[1:], stdout, stderr)
		}
	}
	fmt.Fprintln(stderr, "usage: p2preach relays keygen|pin|sign|show [flags] (see docs/commands/p2preach.md)")
	return 2
}

// readCapped reads a regular file of at most limit bytes (CWE-400).
func readCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open file")
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("file too large or unreadable")
	}
	return b, nil
}

// relaysKeygen makes the publisher key. Unlike `keygen` it refuses an existing file, so a key of another purpose is not
// reused by mistake.
func relaysKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("relays keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "new key file (64 hex seed, mode 0600); must not exist")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *out == "" {
		fmt.Fprintln(stderr, "p2preach: relays keygen needs --out FILE")
		return 2
	}
	if _, err := os.Lstat(*out); !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "p2preach: relays keygen: --out must be a new file")
		return 1
	}
	key, _, err := reach.LoadOrCreateSeedKey(*out)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: relays keygen:", err)
		return 1
	}
	// SECURITY: the public half only (CWE-532).
	fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	return 0
}

// leafPin returns the SPKI pin of the first certificate of a PEM file.
func leafPin(path string) (string, error) {
	b, err := readCapped(path, 1<<20)
	if err != nil {
		return "", err
	}
	for block, rest := pem.Decode(b); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", errors.New("the certificate does not parse")
		}
		return reach.SPKIPin(c), nil
	}
	return "", errors.New("no PEM certificate in file")
}

func relaysPin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("relays pin", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cert := fs.String("cert", "", "the relay's PEM certificate (chain); the first certificate counts")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *cert == "" {
		fmt.Fprintln(stderr, "p2preach: relays pin needs --cert FILE")
		return 2
	}
	pin, err := leafPin(*cert)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --cert:", err)
		return 1
	}
	fmt.Fprintln(stdout, pin)
	return 0
}

// relaysSign signs a draft. The version is the one in --out plus one, unless given.
func relaysSign(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("relays sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key-file", "", "the publisher's key (64 hex seed, mode 0600), from relays keygen")
	in := fs.String("in", "", `the draft: {"relays":[{"name":...,"address":...,"spki_sha256":...}]}`)
	out := fs.String("out", "", "the signed list to write; an existing one must be this publisher's")
	ver := fs.Int64("version", 0, "the list's version, above the one in --out; default that one plus 1 (required when --out does not exist)")
	valid := fs.Duration("valid", 30*24*time.Hour, "how long the list may be used, 1h to 8784h (366 days)")
	private := fs.Bool("allow-private-relay", false, "allow relays on private or loopback addresses (LAN, tests)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	if *keyFile == "" || *in == "" || *out == "" || *ver < 0 || *valid < time.Hour || *valid > reach.MaxRelayListLife {
		fmt.Fprintln(stderr, "p2preach: relays sign needs --key-file, --in and --out; --valid 1h to 8784h")
		return 2
	}
	key, err := reach.LoadSeedKey(*keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --key-file:", err)
		return 2
	}
	draft, err := readCapped(*in, reach.MaxRelayListBytes)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --in:", err)
		return 2
	}
	relays, err := reach.ParseRelayDraft(draft)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --in:", err)
		return 2
	}
	if _, err := os.Lstat(*out); err == nil {
		// SECURITY: only this publisher's own list is replaced, and only by a higher version (CWE-294): a lower one
		// would be refused by everyone who saw the present one.
		old, err := readCapped(*out, reach.MaxRelayListBytes)
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: --out:", err)
			return 1
		}
		l, err := reach.ParseOwnRelayList(old, key.Public().(ed25519.PublicKey))
		if err != nil {
			fmt.Fprintln(stderr, "p2preach: --out is not a list of this publisher:", err)
			return 1
		}
		if *ver == 0 {
			*ver = l.Version + 1
		}
		if *ver <= l.Version {
			fmt.Fprintf(stderr, "p2preach: --version must be above %d, the version in --out\n", l.Version)
			return 1
		}
	} else if *ver == 0 {
		fmt.Fprintln(stderr, "p2preach: there is no list in --out yet: give --version (1 for the first list, else above the last one you published)")
		return 2
	}
	b, err := reach.SignRelayList(key, relays, *ver, time.Now(), *valid, *private)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: relays sign:", err)
		return 1
	}
	if err := replaceFile(*out, b); err != nil {
		fmt.Fprintln(stderr, "p2preach: --out:", err)
		return 1
	}
	fmt.Fprintf(stdout, "signed version %d with %d relays, publisher %s\n", *ver, len(relays),
		base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	return 0
}

// replaceFile writes b to path through a temporary file in the same folder and a rename, so a reader never sees half a
// list (CWE-367). The list is public, so it is made readable by all (0644).
func replaceFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".relays-*") // O_EXCL, random name (CWE-377)
	if err != nil {
		return errors.New("cannot write in that folder")
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(f.Name(), 0o644)
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return errors.New("cannot write the file")
	}
	return nil
}

// relaysShow verifies a list and prints it. It changes nothing: a list shown is not a list used.
func relaysShow(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("relays show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "the signed list")
	publisher := fs.String("publisher", "", "the publisher's public key (base64 Ed25519) it must be signed with")
	seen := fs.String("seen", "", "also check against this seen file (what serve and dial keep); it is only read")
	private := fs.Bool("allow-private-relay", false, "allow relays on private or loopback addresses (LAN, tests)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *file == "" || *publisher == "" {
		fmt.Fprintln(stderr, "p2preach: relays show needs --file and --publisher")
		return 2
	}
	pub, err := reach.ParsePublicKey(*publisher)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --publisher:", err)
		return 2
	}
	b, err := readCapped(*file, reach.MaxRelayListBytes)
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: --file:", err)
		return 1
	}
	l, err := reach.VerifyRelayList(b, pub, time.Now(), *private)
	if err == nil && *seen != "" {
		err = reach.CheckRelayListSeen(*seen, l)
	}
	if err != nil {
		fmt.Fprintln(stderr, "p2preach: refused:", err)
		return 1
	}
	// Every value passed the allow-lists of VerifyRelayList, so no control characters reach the terminal (CWE-150).
	fmt.Fprintf(stdout, "signature ok, version %d, issued %s, expires %s\n", l.Version,
		time.Unix(l.IssuedAt, 0).UTC().Format(time.RFC3339), l.Expires().UTC().Format(time.RFC3339))
	for _, r := range l.Relays {
		fmt.Fprintf(stdout, "%s %s spki_sha256=%s\n", r.Name, r.Address, r.SPKI)
	}
	return 0
}

// relayListFlags are the flags `serve` and `dial` share for a signed relay list.
type relayListFlags struct{ file, key, seen *string }

func addRelayListFlags(fs *flag.FlagSet) relayListFlags {
	return relayListFlags{
		file: fs.String("relays-file", "", "signed relay list (relays.json) to use instead of --relay; needs --relays-key; relay path only"),
		key:  fs.String("relays-key", "", "the publisher's public key (base64 Ed25519) the --relays-file must be signed with"),
		seen: fs.String("relays-seen", "", "file that remembers the highest list version seen; default the --relays-file name plus .seen"),
	}
}

// on reports whether a list was asked for; bad is a half-given set of flags.
func (f relayListFlags) on() (on, bad bool) {
	return *f.file != "", (*f.file == "") != (*f.key == "") || (*f.file == "" && *f.seen != "")
}

// book loads the list; only (names, comma separated) narrows it.
func (f relayListFlags) book(only string, allowPrivate bool, logf func(string, ...any)) (*reach.RelayBook, error) {
	pub, err := reach.ParsePublicKey(*f.key)
	if err != nil {
		return nil, fmt.Errorf("--relays-key: %w", err)
	}
	names := strings.FieldsFunc(only, func(r rune) bool { return r == ',' || r == ' ' })
	b, err := reach.NewRelayBook(reach.RelayBookConfig{Path: *f.file, Publisher: pub, SeenPath: *f.seen, Only: names,
		AllowPrivate: allowPrivate, Logf: logf})
	if err != nil {
		return nil, fmt.Errorf("--relays-file: %w", err)
	}
	return b, nil
}

// hupChan sends on every SIGHUP until ctx ends (never, on Windows, which has no SIGHUP: there the 30 s poll is enough).
func hupChan(ctx context.Context) <-chan struct{} {
	out, hup := make(chan struct{}, 1), make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		defer signal.Stop(hup)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out
}
