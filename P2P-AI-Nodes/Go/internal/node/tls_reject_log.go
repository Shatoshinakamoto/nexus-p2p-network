// tls_reject_log.go - tell the operator why this node refused the gateway's TLS certificate.
//
// Purpose: a PC run on 2026-12-12 (PRC-C-01/PRC-C-04, run 2026-12-12_135031Z_gateway_8768397) found that a node
// refusing the gateway's certificate (wrong CA, no CA file, wrong pin) wrote nothing to its own log; only the gateway
// logged "tls: bad certificate", so the operator could not tell why the node stayed offline.
// Inputs: the error of a failed request and how the client checks the gateway (tlsTrust). Output: one log line.
// Trust boundary: the error text comes partly from the remote certificate (subject names), so it is never logged
// raw; only fixed reason strings, the endpoint host, the served leaf's SHA-256 (public) and a hint are written.
// Security: no key material, file contents, pins or client keys are logged (CWE-532); fields are fixed strings or
// sanitized to printable ASCII (CWE-117); one line per (endpoint, reason) per 5 minutes so a retry loop cannot
// flood the log (CWE-400; NIST AU-3, AU-12).
// Dependencies: Go standard library only.
package node

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"log"
	"net/url"
	"sync"
	"time"
)

// tlsTrust records how a client checks the gateway's certificate. It holds flags only, never paths or pins.
type tlsTrust struct {
	https   bool // the endpoint is https
	caFile  bool // tls.ca_file is set (else the system roots are used)
	pinned  bool // tls.pin_sha256 is set
	pinOnly bool // pin-only trust (ADR-037 P4)
}

// tlsRejectEvery bounds how often the same (endpoint, reason) is logged.
const tlsRejectEvery = 5 * time.Minute

var (
	tlsRejectMu   sync.Mutex
	tlsRejectLast = map[string]time.Time{} // key: host + "|" + reason; bounded by tlsRejectMax
)

const tlsRejectMax = 256 // SECURITY: cap on remembered keys (CWE-400)

// tlsRejectReason classifies err into a fixed reason and an operator hint. ok is false when err is not a
// certificate refusal (timeouts, refused connections and so on are reported elsewhere).
// leafSHA is the hex SHA-256 of the served leaf when the error carries the certificate, else "".
func (t tlsTrust) tlsRejectReason(err error) (reason, hint, leafSHA string, ok bool) {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verr *tls.CertificateVerificationError
	if errors.As(err, &verr) && len(verr.UnverifiedCertificates) > 0 {
		sum := sha256.Sum256(verr.UnverifiedCertificates[0].Raw)
		leafSHA = hex.EncodeToString(sum[:])
	}
	var pinErr *pinMismatchError
	if errors.As(err, &pinErr) && leafSHA == "" {
		leafSHA = pinErr.leafSHA
	}
	switch {
	case errors.Is(err, errPinMismatch):
		if t.pinOnly {
			return "pin_mismatch", "the served certificate's SHA-256 is not one of the pins (pin-only trust); re-join with a fresh advert or update tls.pin_sha256", leafSHA, true
		}
		return "pin_mismatch", "the certificate chain was valid but its SHA-256 is not one of tls.pin_sha256; update the pin (current or backup)", leafSHA, true
	case errors.As(err, &unknown):
		if !t.caFile {
			return "unknown_ca_no_ca_file", "no tls.ca_file is set, so only the system roots are trusted; set tls.ca_file to the CA that signed the gateway certificate", leafSHA, true
		}
		return "unknown_ca", "the gateway certificate was not signed by the CA in tls.ca_file; check that the file holds the gateway's CA", leafSHA, true
	case errors.As(err, &host):
		return "host_name_mismatch", "the gateway certificate does not name the host in the gateway URL; use the name in the certificate or reissue it", leafSHA, true
	case errors.As(err, &invalid):
		switch invalid.Reason {
		case x509.Expired:
			return "expired_or_not_yet_valid", "the gateway certificate is expired or not yet valid; check both clocks and renew the certificate", leafSHA, true
		case x509.NotAuthorizedToSign:
			return "bad_issuer", "the certificate's issuer is not allowed to sign certificates", leafSHA, true
		case x509.IncompatibleUsage:
			return "wrong_key_usage", "the gateway certificate is not valid for server authentication", leafSHA, true
		}
		return "invalid_certificate", "the gateway certificate failed verification", leafSHA, true
	case errors.As(err, &verr):
		return "certificate_verification_failed", "the gateway certificate failed verification", leafSHA, true
	}
	return "", "", "", false
}

// logReject writes one line naming why the gateway's certificate was refused, at most once per tlsRejectEvery
// for the same endpoint and reason. It does nothing for plain-http clients or for errors that are not refusals.
// base is the client's endpoint URL; only its host:port is logged.
func (t tlsTrust) logReject(base string, err error) {
	if !t.https || err == nil {
		return
	}
	reason, hint, leaf, ok := t.tlsRejectReason(err)
	if !ok {
		return
	}
	host := "gateway"
	if u, perr := url.Parse(base); perr == nil && u.Host != "" {
		host = safeASCII(u.Host)
	}
	if !tlsRejectDue(host+"|"+reason, time.Now()) {
		return
	}
	if leaf == "" {
		leaf = "unknown"
	}
	// SECURITY: fixed reason/hint strings, sanitized host, public leaf hash; no pins, paths or keys (CWE-532, CWE-117).
	log.Printf("tls: refused gateway certificate host=%s reason=%s served_leaf_sha256=%s hint=%q", host, reason, leaf, hint)
}

// tlsRejectDue reports whether a refusal line for key (host + "|" + reason) is due now, and remembers it.
// Security: at most one line per key and tlsRejectEvery, so a retry loop cannot flood the log (CWE-400).
func tlsRejectDue(key string, now time.Time) bool {
	tlsRejectMu.Lock()
	defer tlsRejectMu.Unlock()
	if last, seen := tlsRejectLast[key]; seen && now.Sub(last) < tlsRejectEvery {
		return false
	}
	if len(tlsRejectLast) >= tlsRejectMax {
		tlsRejectLast = map[string]time.Time{} // SECURITY: bounded memory; worst case a line is logged again
	}
	tlsRejectLast[key] = now
	return true
}

// safeASCII keeps printable ASCII and caps the length, so a host string cannot inject log lines (CWE-117).
func safeASCII(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < 255; i++ {
		if c := s[i]; c >= 0x21 && c <= 0x7e {
			b = append(b, c)
		}
	}
	return string(b)
}
