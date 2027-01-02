package convshare

// carrier.go -- the store that carries the sealed parts: the settings-share relay of a P2P-AI gateway
// (docs/features/settings-shares-relay.md), unchanged. Its rules fit: it keeps ciphertext under an id that says nothing,
// for at most 30 days, counts the reads, ends a part at its last read or its last second, and removes it for whoever has
// the token whose hash was stored.
//
// Inputs / trust boundaries: the carrier is untrusted: its answers are read up to a limit and only their status counts.
// Outputs: requests with an id, an envelope, an expiry, a number of reads and a hash.
//
// Security controls: CWE-319 / CWE-295 (https with the normal certificate check, or a CA the person named), CWE-601 (no
// redirect is followed, so no key and no token goes anywhere else), CWE-400 (time and size limits), CWE-209 / CWE-117
// (fixed sentences; the carrier's text is never shown), CWE-532.
//
// Dependencies: Go standard library.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

// maxEnvelope is the relay's limit for one body.
const maxEnvelope = 256 << 10

// Answers of a carrier that callers tell apart.
var (
	errGone  = errors.New("there is nothing at this place: not yet, not any more, or all reads are used up")
	errTaken = errors.New("the gateway has something at this place already")
	errSlow  = errors.New("the gateway asks to wait: too many shares from this address in the last hour")
)

// Carrier is one gateway.
type Carrier struct {
	Base   string // from CarrierURL
	APIKey string // for a gateway with GATEWAY_SETTINGS_SHARES=keys, else ""
	HTTP   *http.Client
}

// NewCarrier returns the carrier at base. roots is nil for the system's certificate authorities.
func NewCarrier(base, apiKey string, roots *x509.CertPool) (*Carrier, error) {
	base, err := CarrierURL(base)
	if err != nil {
		return nil, err
	}
	return &Carrier{Base: base, APIKey: apiKey, HTTP: &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // SECURITY: CWE-601
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 10 * time.Second, ForceAttemptHTTP2: true,
			IdleConnTimeout: time.Minute, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}}}, nil
}

func (c *Carrier) do(ctx context.Context, method, id string, body []byte, head map[string]string) (int, []byte, error) {
	makeReq := func() (*http.Request, error) {
		var bodyReader io.Reader
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.Base+"/v1/settings-shares/"+id, bodyReader)
		if err != nil {
			return nil, errors.New("the address of the gateway cannot be used")
		}
		for k, v := range head {
			req.Header.Set(k, v)
		}
		req.Header.Set("User-Agent", "p2pnode")
		if c.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.APIKey)
		}
		return req, nil
	}
	req, err := makeReq()
	if err != nil {
		return 0, nil, err
	}
	res, err := c.HTTP.Do(req)
	if err != nil && ctx.Err() == nil && (method == http.MethodDelete || method == http.MethodGet) {
		if res != nil && res.Body != nil {
			_ = res.Body.Close()
		}
		c.HTTP.CloseIdleConnections()
		req, err = makeReq()
		if err != nil {
			return 0, nil, err
		}
		res, err = c.HTTP.Do(req)
	}
	if err != nil {
		return 0, nil, errors.New("the gateway cannot be reached, or its certificate does not check out")
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxEnvelope+1))
	if err != nil {
		return 0, nil, errors.New("the gateway's answer was cut")
	}
	return res.StatusCode, b, nil
}

// refusal is the sentence for an unexpected status.
func refusal(status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return errors.New("the gateway wants an API key for shares (GATEWAY_SETTINGS_SHARES=keys): give --share-api-key-file, or use a gateway with open shares")
	case http.StatusNotFound:
		return errors.New("this gateway carries no shares: its operator has to set GATEWAY_SETTINGS_SHARES to open or keys")
	case http.StatusConflict:
		return errTaken
	case http.StatusTooManyRequests:
		return errSlow
	case http.StatusInsufficientStorage:
		return errors.New("the gateway has no room for more shares")
	}
	return errors.New("the gateway refused (HTTP " + strconv.Itoa(status) + ")")
}

func (c *Carrier) put(ctx context.Context, id string, env []byte, expires int64, views int, token string) error {
	sum := sha256.Sum256([]byte(token))
	status, _, err := c.do(ctx, http.MethodPut, id, env, map[string]string{"Content-Type": "application/octet-stream",
		"X-Share-Expires": strconv.FormatInt(expires, 10), "X-Share-Max-Uses": strconv.Itoa(views), "X-Share-Revoke-Hash": hex.EncodeToString(sum[:])})
	if err == nil && status != http.StatusCreated {
		err = refusal(status)
	}
	return err
}

func (c *Carrier) get(ctx context.Context, id string) ([]byte, error) {
	status, b, err := c.do(ctx, http.MethodGet, id, nil, nil)
	switch {
	case err != nil:
		return nil, err
	case status == http.StatusNotFound:
		return nil, errGone
	case status != http.StatusOK:
		return nil, refusal(status)
	case len(b) > maxEnvelope:
		return nil, errors.New("the gateway sent more than fits")
	}
	return b, nil
}

// remove takes one part away. A part that is not there any more counts as removed.
func (c *Carrier) remove(ctx context.Context, id, token string) error {
	status, _, err := c.do(ctx, http.MethodDelete, id, nil, map[string]string{"X-Share-Revoke-Token": token})
	if err == nil && status != http.StatusNoContent && status != http.StatusNotFound {
		err = refusal(status)
	}
	return err
}
