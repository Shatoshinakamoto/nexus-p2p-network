package node

// fleet_sign.go -- the node as a signer of its owner's fleet log (SHP-N1, docs/features/fleet-membership-log.md
// section 4; docs/commands/p2pnode-fleet.md).
//
// Purpose: `p2pnode --fleet-op genesis|add|remove|label` builds one membership op on the head of the log this device
// has verified itself, shows the person exactly what will be signed, signs it with the node identity key and hands it
// to a carrier (POST /v1/fleet/log) or prints it. This file holds the parts without a terminal: prepare, sign, fetch,
// push. The rules are internal/fleet, the same file the gateway runs.
//
// Inputs / trust boundaries: the device key, label and fleet id typed by the person (allow-listed before they are shown
// or signed); the carrier's log (untrusted: verified op by op, its head and state claims ignored); the carrier's
// refusals (codes allow-listed). Outputs: one signed op; the API key goes only into the Authorization header.
//
// Security controls:
//   - Nothing is signed before the op passed every rule on the verified log (CWE-345, CWE-347) and the caller showed
//     Describe's text, which prints the exact signed bytes (what you see is what you sign, NIST AU-10).
//   - A pinned fleet id (or the device's own log file) stops a carrier from swapping in a fleet of its own (CWE-345).
//   - A device removed on any branch signs nothing more (NIST AC-2(3)).
//   - The API key is read from the environment or an owner-only file, never argv (CWE-214, CWE-732), never printed
//     (CWE-532), and sent only over the node's verified TLS, or to loopback (CWE-319, CWE-522).
//   - Bounded answers and batches (CWE-400, CWE-770).
//
// Dependencies: Go standard library, internal/fleet and this package's HTTP client (httpc.go).

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
)

// FleetAPIKeyEnv is the environment variable that may hold the gateway API key for the fleet routes.
const FleetAPIKeyEnv = "P2P_FLEET_API_KEY"

// KindGenesis is the action that starts a fleet; on the wire it is an add at seq 0.
const KindGenesis = "genesis"

const fleetRoute = "/v1/fleet/log"

// fleetGenesisPrev is the prev of a genesis op (64 zeros).
var fleetGenesisPrev = strings.Repeat("0", 64)

// fleetAPIKeyRe: visible ASCII without spaces, so a key cannot break the header (CWE-113). The length is checked apart.
var (
	fleetAPIKeyRe = regexp.MustCompile(`^[\x21-\x7e]+$`)
	fleetCodeRe   = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
)

// FleetRequest is what the person asked for.
type FleetRequest struct {
	Action  string // genesis, add, remove or label
	Device  string // subject public key, 64 lowercase hex; must be empty for genesis (this node)
	Label   string // "" or one of fleet.Labels; must be empty for remove
	FleetID string // optional pin: the log must be this fleet (64 lowercase hex)
}

// CheckFleetID refuses a log that is not the pinned fleet. An empty pin or an empty log passes.
func CheckFleetID(l *fleet.Log, pin string) error {
	if pin == "" {
		return nil
	}
	if !hex64.MatchString(pin) {
		return errors.New("the fleet id must be 64 lowercase hex characters")
	}
	if l.ID() != "" && l.ID() != pin {
		return errors.New("this log belongs to another fleet than the pinned fleet id")
	}
	return nil
}

// PrepareFleetOp returns the op, complete but for its signature, that id would sign on the head of l.
//
// Errors: an input outside its allow-list, a log of another fleet, or a rule the op would break (a *fleet.Error).
// Security: nothing is signed here; the caller shows Describe first.
func PrepareFleetOp(id *Identity, l *fleet.Log, req FleetRequest, now time.Time) (fleet.Op, error) {
	none := fleet.Op{}
	if id == nil {
		return none, errors.New("no identity")
	}
	if err := CheckFleetID(l, req.FleetID); err != nil {
		return none, err
	}
	me := hex.EncodeToString(id.Pub)
	o := fleet.Op{V: fleet.Version, Label: req.Label, IssuedAt: now.Unix(), Signer: me, Kind: req.Action, Device: req.Device}
	switch req.Action {
	case KindGenesis:
		if l.Len() != 0 {
			return none, errors.New("there is a fleet here already; genesis only starts a new one")
		}
		if req.Device != "" || req.FleetID != "" {
			return none, errors.New("genesis takes no device (it adds this node) and no fleet id (it makes one)")
		}
		o.Kind, o.Device, o.Prev = fleet.KindAdd, me, fleetGenesisPrev
	case fleet.KindAdd, fleet.KindRemove, fleet.KindLabel:
		if l.Len() == 0 {
			return none, errors.New("there is no fleet log to sign on; get this fleet's log, or start a fleet with genesis")
		}
		if !hex64.MatchString(req.Device) { // SECURITY: checked before it is shown or signed (CWE-20, CWE-117)
			return none, errors.New("the device must be a public key of 64 lowercase hex characters")
		}
		// SECURITY: a removal on any branch ends this device's right to sign (rule 3), even if the main chain has not
		// seen it.
		if l.IsRemoved(me) {
			return none, &fleet.Error{Code: "signer_removed", Msg: "this node was removed from the fleet"}
		}
		st := l.State()
		o.Seq, o.Prev = st.HeadSeq+1, st.Head
	default:
		return none, errors.New("the action must be genesis, add, remove or label")
	}
	if err := l.CheckUnsigned(o, now); err != nil {
		return none, err
	}
	return o, nil
}

// DescribeFleetOp is the text the person reads before signing: every field in words, the fleet as this device
// verified it, and the exact bytes the key will sign (0x00 separators printed as "|").
//
// Security: o came from PrepareFleetOp, so every field is allow-listed and cannot carry terminal codes (CWE-117, CWE-150).
func DescribeFleetOp(o fleet.Op, l *fleet.Log, pinned bool) string {
	var b strings.Builder
	line := func(k, format string, a ...any) { fmt.Fprintf(&b, "  %-12s %s\n", k, fmt.Sprintf(format, a...)) }
	name := func(pub string) string {
		s := pub + "\n               device id " + fleet.DeviceID(pub)
		if pub == o.Signer {
			s += " (this node)"
		}
		return s
	}
	st := l.State()
	what := map[string]string{fleet.KindAdd: "ADD a device to the fleet", fleet.KindRemove: "REMOVE a device for good (its key can never join again)",
		fleet.KindLabel: "change a device's LABEL"}[o.Kind]
	if o.Seq == 0 {
		what = "START a new fleet with this node as its first device"
	}
	b.WriteString("This node's identity key is about to sign this fleet operation:\n")
	line("operation", "%s", what)
	line("device", "%s", name(o.Device))
	if o.Kind != fleet.KindRemove {
		lab := o.Label
		if lab == "" {
			lab = "(none)"
		}
		line("label", "%s", lab)
	}
	line("signed by", "%s", name(o.Signer))
	if o.Seq == 0 {
		line("fleet", "new; its fleet id is printed after signing")
	} else {
		line("fleet", "%s", st.FleetID)
		if !pinned {
			line("", "NOT PINNED: compare this fleet id with another of your devices")
		}
		line("position", "seq %d, after %s", o.Seq, o.Prev)
		line("fleet now", "%d member(s), %d removed", len(st.Members), len(st.Removed))
		// Listed, not only counted: removing a stolen device keeps what it did before (rule 3), so the person must be
		// able to see a device they do not know.
		for i, m := range st.Members {
			if i == 32 {
				line("", "... and %d more (--fleet-op show lists all)", len(st.Members)-i)
				break
			}
			line("", "%s %s", m.ID, m.Label)
		}
	}
	line("time", "%s", time.Unix(o.IssuedAt, 0).UTC().Format(time.RFC3339))
	if o.Kind == fleet.KindRemove && o.Device == o.Signer {
		line("WARNING", "this removes THIS node from the fleet")
	}
	line("signed text", "%s", strings.ReplaceAll(string(o.SignedBytes()), "\x00", "|"))
	return b.String()
}

// SignFleetOp signs a prepared op and adds it to l, which checks it once more with its signature.
func SignFleetOp(id *Identity, l *fleet.Log, o fleet.Op, now time.Time) (fleet.Op, error) {
	if id == nil || o.Signer != hex.EncodeToString(id.Pub) {
		return fleet.Op{}, errors.New("the op was prepared for another key")
	}
	o = fleet.Sign(o, id.Priv)
	if _, err := l.Add(o, now); err != nil {
		return fleet.Op{}, err
	}
	return o, nil
}

// ReadFleetAPIKey returns the gateway API key from file, or from FleetAPIKeyEnv when file is empty.
//
// Security: never from argv (CWE-214); both sources at once are refused, so it is clear which key is used; the file
// must be a regular, owner-only file (CWE-732; on Windows set an owner-only ACL, there are no POSIX modes to check);
// errors never hold the key (CWE-532).
func ReadFleetAPIKey(file string) (string, error) {
	env := strings.TrimSpace(os.Getenv(FleetAPIKeyEnv))
	if file == "" {
		if env == "" {
			return "", errors.New("the gateway API key is missing: set " + FleetAPIKeyEnv + " or give --fleet-api-key-file")
		}
		return checkFleetAPIKey(env)
	}
	if env != "" {
		return "", errors.New("give the API key in " + FleetAPIKeyEnv + " or in --fleet-api-key-file, not both")
	}
	f, err := os.Open(file)
	if err != nil {
		return "", errors.New("cannot open the API key file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", errors.New("the API key file is not a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", errors.New("the API key file must not be accessible by group or others (chmod 600)")
	}
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(b) > 8192 {
		return "", errors.New("the API key file is unreadable or too large")
	}
	return checkFleetAPIKey(strings.TrimSpace(string(b)))
}

func checkFleetAPIKey(k string) (string, error) {
	if len(k) < 16 || len(k) > 4096 || !fleetAPIKeyRe.MatchString(k) {
		return "", errors.New("the API key must be 16 to 4096 visible characters without spaces")
	}
	return k, nil
}

// FleetCarrier is one gateway that carries the log for the API key's owner.
type FleetCarrier struct {
	gw  *Client
	key string
}

// NewFleetCarrier returns the carrier for cfg's gateway, reached with cfg's own TLS, proxy and reach settings. base,
// when not empty, replaces gateway_url: the fleet routes are on the gateway's API port, and gateway_url usually names
// its node port.
//
// Security: https, or http to a loopback address only, because the request carries the API key (CWE-319, CWE-522).
func NewFleetCarrier(cfg Config, base, apiKey string) (*FleetCarrier, error) {
	if base == "" {
		base = cfg.GatewayURL
	}
	u, err := url.Parse(base)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("the gateway URL must be https://host[:port]")
	}
	if u.Scheme != "https" {
		ip := net.ParseIP(u.Hostname())
		if u.Scheme != "http" || (u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return nil, errors.New("the API key is only sent over https (or to this computer)")
		}
	}
	if _, err := checkFleetAPIKey(apiKey); err != nil {
		return nil, err
	}
	gw, err := NewGatewayClientReach(base, cfg.TLS, 30*time.Second, cfg.GatewayProxy, cfg.Reach)
	if err != nil {
		return nil, err
	}
	return &FleetCarrier{gw: gw, key: apiKey}, nil
}

// call sends one request and returns the bounded answer body; a refusal is a *ContributorError with the status and an
// allow-listed code (the gateway's text is not repeated on the terminal, CWE-150).
func (c *FleetCarrier) call(ctx context.Context, method string, body any) ([]byte, error) {
	return c.callRoute(ctx, method, fleetRoute, body)
}

// callRoute is call for a route this file built itself (fleetRoute, with or without its one fixed query).
func (c *FleetCarrier) callRoute(ctx context.Context, method, route string, body any) ([]byte, error) {
	res, err := c.gw.doCtx(ctx, method, route, body, map[string]string{"Authorization": "Bearer " + c.key})
	if err != nil {
		return nil, errors.New("the gateway did not answer")
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, fleet.MaxLogBytes+1))
	if err != nil {
		return nil, errors.New("the gateway's answer was cut")
	}
	if len(data) > fleet.MaxLogBytes {
		return nil, &FleetAnswerError{Word: fleet.RefusedOversized} // SECURITY: CWE-400; refused, never read further
	}
	if res.StatusCode == 200 {
		return data, nil
	}
	ce := &ContributorError{Status: res.StatusCode, Message: fmt.Sprintf("the gateway refused the request (HTTP %d)", res.StatusCode)}
	var out struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &out) == nil && fleetCodeRe.MatchString(out.Error.Code) {
		ce.Code = out.Error.Code
		ce.Message += ": " + ce.Code
	}
	if res.StatusCode == 404 {
		ce.Message += "; fleet logs are off there (GATEWAY_FLEET_LOG), or this is the node port: give the API address with --fleet-gateway"
	}
	return nil, ce
}

// Fetch returns the carrier's log after verifying every op here. An account with no log gives an empty one.
func (c *FleetCarrier) Fetch(ctx context.Context, now time.Time) (*fleet.Log, error) {
	b, err := c.call(ctx, "GET", nil)
	if err != nil {
		return nil, err
	}
	return fleet.Parse(b, now)
}

// FleetPushResult counts what the carrier said about the ops it was sent.
type FleetPushResult struct {
	Accepted, Duplicate, Rejected int
	// Status is the answer per op hash: accepted, duplicate, or the carrier's reason for rejecting it.
	Status map[string]string
}

// Push offers ops (parents first) in batches of at most fleet.MaxBatch.
//
// Security: the answer is matched by position and its words are allow-listed; an op counts as taken only when the
// carrier names the hash this device computed (CWE-345).
func (c *FleetCarrier) Push(ctx context.Context, ops []fleet.Op) (FleetPushResult, error) {
	out := FleetPushResult{Status: map[string]string{}}
	for len(ops) > 0 {
		batch := ops[:min(len(ops), fleet.MaxBatch)]
		ops = ops[len(batch):]
		b, err := c.call(ctx, "POST", map[string]any{"ops": batch})
		if err != nil {
			return out, err
		}
		var ans struct {
			Results []fleet.Outcome `json:"results"`
		}
		if json.Unmarshal(b, &ans) != nil || len(ans.Results) != len(batch) {
			return out, errors.New("the gateway's answer is not a fleet result")
		}
		for i, o := range batch {
			h, r := o.Hash(), ans.Results[i]
			switch {
			case r.Index == i && r.Hash == h && r.Status == fleet.Accepted:
				out.Accepted++
				out.Status[h] = fleet.Accepted
			case r.Index == i && r.Hash == h && r.Status == fleet.Duplicate:
				out.Duplicate++
				out.Status[h] = fleet.Duplicate
			default:
				out.Rejected++
				out.Status[h] = "rejected"
				if fleetCodeRe.MatchString(r.Reason) {
					out.Status[h] = r.Reason
				}
			}
		}
	}
	return out, nil
}

// FleetMissing returns the ops of have that are not in there, parents first.
func FleetMissing(have, there *fleet.Log) []fleet.Op {
	var out []fleet.Op
	for _, o := range have.Ops() {
		if !there.Has(o.Hash()) {
			out = append(out, o)
		}
	}
	return out
}
