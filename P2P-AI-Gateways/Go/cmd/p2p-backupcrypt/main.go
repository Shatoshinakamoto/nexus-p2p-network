// Command p2p-backupcrypt seals and opens backups made by scripts/backup.py (AES-256-GCM,
// internal/backupcrypt). Opt-in, offline, no network.
//
//	p2p-backupcrypt seal -in BACKUP_DIR -out FILE.p2pb -key-file KEY -key-id ID
//	p2p-backupcrypt open -in FILE.p2pb -out NEW_DIR   -key-file KEY
//	p2p-backupcrypt genkey -out KEY
//
// The key is 32 random bytes, hex encoded, in a file (0600 enforced on Unix) or in the
// environment variable P2P_BACKUP_KEY_HEX (the file wins). It is never printed or logged.
// Exit codes: 0 success, 1 failure (generic message), 2 usage.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/backupcrypt"
)

func loadKey(file string) ([]byte, error) {
	var s string
	if file != "" {
		st, err := os.Stat(file)
		if err != nil {
			return nil, errors.New("cannot read key file")
		}
		// SECURITY: refuse a group/world accessible key file (NIST IA-5, CWE-732).
		if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("key file must not be accessible by group or others (chmod 600)")
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, errors.New("cannot read key file")
		}
		s = string(b)
	} else {
		s = os.Getenv("P2P_BACKUP_KEY_HEX")
	}
	k, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != backupcrypt.KeySize {
		return nil, errors.New("key must be 64 hex characters (32 bytes); use genkey")
	}
	return k, nil
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: p2p-backupcrypt seal|open|genkey ...")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	in := fs.String("in", "", "input path")
	out := fs.String("out", "", "output path")
	kf := fs.String("key-file", "", "key file (default: env P2P_BACKUP_KEY_HEX)")
	kid := fs.String("key-id", "", "key id label stored in the header (seal)")
	if fs.Parse(args[1:]) != nil || *out == "" {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "error:", err); return 1 }
	switch args[0] {
	case "genkey":
		k := make([]byte, backupcrypt.KeySize)
		if _, err := rand.Read(k); err != nil {
			return fail(err)
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail(errors.New("cannot create key file (it must not exist)"))
		}
		defer f.Close()
		if _, err := f.WriteString(hex.EncodeToString(k) + "\n"); err != nil {
			return fail(err)
		}
	case "seal":
		k, err := loadKey(*kf)
		if err != nil || *in == "" || *kid == "" {
			if err == nil {
				err = errors.New("-in and -key-id are required")
			}
			return fail(err)
		}
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fail(errors.New("cannot create output (it must not exist)"))
		}
		if err = backupcrypt.Seal(f, *in, k, *kid); err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(*out)
			return fail(err)
		}
	case "open":
		k, err := loadKey(*kf)
		if err != nil || *in == "" {
			if err == nil {
				err = errors.New("-in is required")
			}
			return fail(err)
		}
		f, err := os.Open(*in)
		if err != nil {
			return fail(errors.New("cannot read input"))
		}
		defer f.Close()
		if err := backupcrypt.Open(f, *out, k); err != nil {
			return fail(err)
		}
	default:
		return 2
	}
	return 0
}
