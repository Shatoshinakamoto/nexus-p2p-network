package peerhost

// claim.go -- the owner of a site goes before a copy of it.
//
// Purpose: the signed head of a public site can be read by anybody. Somebody who may store at a provider could therefore ask for
// a hold on another person's site first, and the owner of the site could not store there or take it away. A request for a hold
// can carry a proof that its sender has the key of the site; with it the hold changes to the sender.
//
// Inputs / trust boundaries: the proof comes from another computer and is UNTRUSTED. The id of a site or vault is its public key,
// so nothing has to be looked up. Outputs: yes or no.
//
// Security controls:
//   - CWE-639 / CWE-862 / NIST AC-3: only the key that signed the release can move a hold of somebody else.
//   - CWE-294 / CWE-347: the signed text names the provider, the key of the session and the site, and starts with words that no
//     other message of this program has. A proof seen at one provider, or sent by another key, is worth nothing.
//   - The rules for release numbers stay: a proof does not bring an older release back.
//
// Dependencies: Go standard library (Ed25519).

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
)

const claimDomain = "NEXUS-HOLD-CLAIM-v1\x00"

// claimText is what is signed. The three names have a fixed length or alphabet without a zero byte, so the text has one reading.
func claimText(provider, sender, id string) []byte {
	return []byte(claimDomain + provider + "\x00" + sender + "\x00" + id)
}

// signClaim proves to provider that sender has key, the key of the site or vault id. Keys of sessions are small hex.
func signClaim(key ed25519.PrivateKey, provider, sender, id string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, claimText(provider, sender, id)))
}

// claimed says whether proof shows that sender, the proven key of this session, has the key that signed head.
func (p *Provider) claimed(sender string, head Head, proof string) bool {
	pub, err := ParseSiteID(head.ID)
	if err != nil || proof == "" || len(p.opt.Connect.Key) != ed25519.PrivateKeySize {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(proof)
	own := hex.EncodeToString(p.opt.Connect.Key.Public().(ed25519.PublicKey))
	// Verify refuses a signature of the wrong length by itself.
	return err == nil && ed25519.Verify(pub, claimText(own, sender, head.ID), sig)
}
