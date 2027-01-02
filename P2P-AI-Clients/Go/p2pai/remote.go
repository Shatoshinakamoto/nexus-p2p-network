// remote.go — host side of phone remote control (SHP-N9; gateway remote_control.go, docs/features/remote-control.md):
// open a pairing, confirm the number the phone shows, list and revoke.
//
// Inputs: ids and the number typed by the person. Outputs: the gateway's answers (names are phone-chosen text).
// SECURITY: same transport rules as every call (client.go: HTTPS, key in a header only); ids are allow-listed
// (checkID) before they go into a path, so a typed id cannot reach another route (CWE-22).
package p2pai

import (
	"context"
	"net/http"
)

// RemotePairing is a newly opened pairing. Code is shown once.
type RemotePairing struct {
	PairingID string `json:"pairing_id"`
	Code      string `json:"code"`
	ExpiresAt int64  `json:"expires_at"`
	Page      string `json:"page"`
}

// RemoteDevice is a pending pairing (State set) or a paired device.
type RemoteDevice struct {
	ID           string `json:"id"`
	DeviceName   string `json:"device_name"`
	State        string `json:"state,omitempty"`
	AllowPublish bool   `json:"allow_publish,omitempty"`
	CreatedAt    int64  `json:"created_at"`
	ExpiresAt    int64  `json:"expires_at"`
	LastSeenAt   int64  `json:"last_seen_at,omitempty"`
}

// RemotePair opens a pairing and returns its one-time code.
func (c *Client) RemotePair(ctx context.Context) (RemotePairing, error) {
	var out RemotePairing
	err := c.doJSON(ctx, http.MethodPost, "/v1/remote/pairings", nil, map[string]any{}, &out)
	return out, err
}

// RemoteConfirm is the host's half of the approval: check is the number the phone shows; allowPublish lets the
// phone approve every kind of call, including ones that can push code.
func (c *Client) RemoteConfirm(ctx context.Context, pairingID, check string, allowPublish bool) (paired bool, err error) {
	var out struct {
		Paired bool `json:"paired"`
	}
	if err = checkID(pairingID); err != nil {
		return false, err
	}
	err = c.doJSON(ctx, http.MethodPost, "/v1/remote/pairings/"+pairingID+"/confirm", nil,
		map[string]any{"check": check, "allow_publish": allowPublish}, &out)
	return out.Paired, err
}

// RemoteList returns this key's paired devices, or with pending its open pairings.
func (c *Client) RemoteList(ctx context.Context, pending bool) ([]RemoteDevice, error) {
	p := "/v1/remote/devices"
	if pending {
		p = "/v1/remote/pairings"
	}
	var out struct {
		Data []RemoteDevice `json:"data"`
	}
	err := c.doJSON(ctx, http.MethodGet, p, nil, nil, &out)
	return out.Data, err
}

// RemoteRevoke removes a paired device or cancels an open pairing (they share the id).
func (c *Client) RemoteRevoke(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodDelete, "/v1/remote/devices/"+id, nil, nil, nil)
}
