package reach

// relayproto.go: the relay protocol shared by the relay (relayserver.go), the gateway side (tunnel.go) and the node
// side (dial.go). Phase 1 of docs/features/nat-traversal-design.md (ADR-026).
//
//	gateway agent --TLS--> relay  "TUNNEL\n"
//	    relay   -> {"t":"challenge","nonce":<64 hex>,"relay":<relay host name>}
//	    gateway -> {"t":"register","gateway_id":<40 hex>,"public_key":<b64 Ed25519>,"sig":<b64>}
//	    relay   -> {"t":"ok"}                      (or {"t":"error","code":...} and close)
//	    relay   -> {"t":"connect","id":<32 hex>,"port":<1-65535>}   one per waiting dialer
//	    gateway -> {"t":"ping"} every 20 s;  relay -> {"t":"pong"}
//	gateway agent --TLS--> relay  "DATA <32 hex id>\n"   then raw bytes (the dialer's inner TLS)
//	node agent    --TLS--> relay  "DIAL <40 hex gateway id> <port>\n"  <- "OK\n" or "ERR <code>\n", then raw bytes
//	node agent    --TLS--> relay  "PUNCH <40 hex gateway id>\n"  offer / answer for a direct QUIC path (punch.go)
//
// Dial allow-list mode (SHP-N2, relayallow.go; relay opt-in, off by default): the challenge carries
// "dial_allow":true, the gateway sends {"t":"allow","keys":[<b64 Ed25519>...]} (at most 64) on its control channel
// whenever its list changes, and dialers use
//
//	node agent    --TLS--> relay  "DIALK <64 hex route> <port>\n"   route = hex SHA-256 of the gateway's public key
//	    relay  -> {"t":"challenge","nonce":<64 hex>,"relay":<relay host name>}
//	    dialer -> {"t":"dial","public_key":<b64 Ed25519>,"sig":<b64>}   (signs nonce, relay, route and port)
//	    relay  -> "OK\n" then raw bytes, or "ERR offline\n" (absent route and key not allowed look the same)
//
// Every connection to the relay is TLS (the relay's own certificate, verified by both agents), so the gateway ids,
// connection ids and ports are not visible on the path. Inside a DIAL/DATA pair the node's own TLS runs end to end
// to the gateway with the node's CA, host name and pin checks: the relay forwards ciphertext only (design R2).
//
// Security controls (design section 5.1):
//   - R1/R5, CWE-290, CWE-441: only the holder of a gateway's Ed25519 key can register its id (signature over a fresh
//     relay nonce and the relay's own name, so a registration cannot be replayed at another relay or later); a relay
//     forwards only to registered gateways and only to ports the gateway agent itself allows. There is no way for a
//     dialer to name another destination.
//   - CWE-330: connection ids are 128-bit crypto/rand values sent only over the authenticated control channel; a
//     DATA line with an unknown id is refused.
//   - CWE-20, CWE-400: first lines are at most maxLine bytes with a deadline; JSON messages are at most maxMsg bytes,
//     strict (unknown fields refused).
//
// Dependencies: Go standard library only.

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

const (
	maxLine         = 256  // first line of every relay connection
	maxMsg          = 2048 // one control message (a punch answer carries a certificate)
	regSigPrefix    = "P2PREACH-REG-V1\n"
	pingEvery       = 20 // seconds between gateway pings
	controlSilenceS = 60 // the relay drops a control channel silent this long
)

var (
	gatewayIDRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	connIDRe    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	nonceRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	regexpCode  = regexp.MustCompile(`^[a-z_]{1,32}$`) // relay error codes; anything else is reported as "unknown"
)

// controlMsg is every control message; unused fields stay empty.
type controlMsg struct {
	T         string `json:"t"`
	Nonce     string `json:"nonce,omitempty"`
	Relay     string `json:"relay,omitempty"`
	GatewayID string `json:"gateway_id,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	Sig       string `json:"sig,omitempty"`
	ID        string `json:"id,omitempty"`
	Port      int    `json:"port,omitempty"`
	Code      string `json:"code,omitempty"`
	// Phase 2 (punch.go): UDP candidates, the candidates the gateway received, its QUIC certificate (DER, base64).
	Cands []string `json:"cands,omitempty"`
	Peer  []string `json:"peer,omitempty"`
	Cert  string   `json:"cert,omitempty"`
	// Phase 7 (turn.go, optional): the dialer's own TURN relayed candidates (offer, punch; echoed in Peer), its
	// request for lent TURN access (offer, punch), and the lent access in the gateway's signed answer.
	TurnCands []string  `json:"turn_cands,omitempty"`
	TurnLend  bool      `json:"turn_lend,omitempty"`
	Turn      *turnLend `json:"turn,omitempty"`
	// SHP-N2 dial allow-list mode (relayallow.go): the relay announces the mode in its challenge, and a gateway sends
	// the public keys of the devices allowed to dial it.
	DialAllow bool     `json:"dial_allow,omitempty"`
	Keys      []string `json:"keys,omitempty"`
}

// GatewayIDOf is the 40-hex id of an Ed25519 public key: the first 20 bytes of its SHA-256, the same rule as the
// discovery advertisement, so an advertised gateway and its relay name share one id.
func GatewayIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:20])
}

// RelayName is the host name nodes dial for a gateway reached through a relay.
func RelayName(gatewayID string) string { return gatewayID + ReachSuffix }

// ReachSuffix ends every relay name (".invalid" never resolves on the internet, RFC 6761).
const ReachSuffix = ".reach.p2p-ai.invalid"

// ParseRelayName returns the gateway id of a relay name, or false.
func ParseRelayName(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	id, ok := strings.CutSuffix(h, ReachSuffix)
	return id, ok && gatewayIDRe.MatchString(id)
}

// regPayload is the signed text of a registration.
func regPayload(nonce, relay, gatewayID string) []byte {
	return []byte(regSigPrefix + nonce + "\n" + relay + "\n" + gatewayID)
}

// signRegistration answers a relay challenge with key.
func signRegistration(key ed25519.PrivateKey, nonce, relay string) controlMsg {
	pub := key.Public().(ed25519.PublicKey)
	id := GatewayIDOf(pub)
	return controlMsg{T: "register", GatewayID: id, PublicKey: base64.StdEncoding.EncodeToString(pub),
		Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(key, regPayload(nonce, relay, id)))}
}

// verifyRegistration checks a registration against the challenge the relay sent.
//
// Security: the id must derive from the key and the signature must cover this relay's nonce and name (CWE-290,
// CWE-294); base64 must be canonical (no second spelling of the same key).
func verifyRegistration(m controlMsg, nonce, relay string) (string, bool) {
	if m.T != "register" || !gatewayIDRe.MatchString(m.GatewayID) {
		return "", false
	}
	pub, err := base64.StdEncoding.DecodeString(m.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(pub) != m.PublicKey {
		return "", false
	}
	sig, err := base64.StdEncoding.DecodeString(m.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", false
	}
	if GatewayIDOf(pub) != m.GatewayID || !ed25519.Verify(pub, regPayload(nonce, relay, m.GatewayID), sig) {
		return "", false
	}
	return m.GatewayID, true
}

// readLine reads one '\n'-terminated line of at most maxLine bytes (the newline is dropped).
//
// Security: bounded (CWE-400); a longer line or one with control characters is an error (CWE-20).
func readLine(r *bufio.Reader) (string, error) {
	var b []byte
	for len(b) <= maxLine {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			s := string(b)
			if strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
				return "", errors.New("reach: control character in line")
			}
			return s, nil
		}
		b = append(b, c)
	}
	return "", errors.New("reach: line too long")
}

// writeMsg writes one control message as a JSON line.
func writeMsg(w io.Writer, m controlMsg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// newLineReader wraps a connection for readLine and readMsg.
func newLineReader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, 4096) }

// readMsg reads one strict JSON control message line of at most maxMsg bytes.
func readMsg(r *bufio.Reader) (controlMsg, error) { return readMsgN(r, maxMsg) }

// readMsgN reads one strict JSON control message line of at most limit bytes (the allow-list message of SHP-N2 is
// the only one allowed to be longer than maxMsg).
//
// Security: bounded before any parsing (CWE-400, CWE-770); strict JSON with unknown fields refused (CWE-20).
func readMsgN(r *bufio.Reader, limit int) (controlMsg, error) {
	var m controlMsg
	var b []byte
	for {
		c, err := r.ReadByte()
		if err != nil {
			return m, err
		}
		if c == '\n' {
			break
		}
		if len(b) >= limit {
			return m, errors.New("reach: control message too long")
		}
		b = append(b, c)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields() // SECURITY: strict messages (CWE-20)
	if err := dec.Decode(&m); err != nil {
		return m, errors.New("reach: bad control message")
	}
	// SECURITY: exactly one JSON value per line; trailing data is refused (CWE-20).
	if _, err := dec.Token(); err != io.EOF {
		return m, errors.New("reach: trailing data in control message")
	}
	return m, nil
}
