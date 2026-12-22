package main

// fleet_keep_test.go -- `p2pnode --fleet-op devices|sync|keep|serve` (SHP-N1 "every machine keeps the log"): the
// read of the verified device list, the keeper's rounds against a carrier, and two machines exchanging the log with
// no gateway. Keys are real and made in the tests.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/fleet"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/internal/node"
)

// offline signs one op with the device's key into its own log file.
func offline(t *testing.T, d device, a fleetFlags) {
	t.Helper()
	a.key, a.log, a.yes = d.key, d.log, true
	if code, _, text := fleetCall(t, a, "", ""); code != 0 {
		t.Fatalf("%s: %d %s", a.op, code, text)
	}
}

func TestFleetDevicesReadsTheVerifiedList(t *testing.T) {
	phone, laptop, tablet := newDevice(t, "https://unused.example.org"), newDevice(t, "https://unused.example.org"), newDevice(t, "https://unused.example.org")
	offline(t, phone, fleetFlags{op: "genesis", label: "mobile"})
	offline(t, phone, fleetFlags{op: "add", device: laptop.pub, label: "work"})
	offline(t, phone, fleetFlags{op: "add", device: tablet.pub, label: "home"})
	code, out, text := fleetCall(t, fleetFlags{op: "devices", log: phone.log}, "", "")
	if code != 0 || len(out["devices"].([]any)) != 3 || len(out["removed"].([]any)) != 0 || out["locked"] != false || out["head_seq"] != 2.0 {
		t.Fatalf("devices: %d %v %s", code, out, text)
	}
	id := out["fleet_id"].(string)
	// Label filter.
	_, out, _ = fleetCall(t, fleetFlags{op: "devices", log: phone.log, label: "work"}, "", "")
	if d := out["devices"].([]any); len(d) != 1 || d[0].(map[string]any)["device"] != laptop.pub || d[0].(map[string]any)["label"] != "work" {
		t.Fatalf("label filter: %v", out)
	}
	// Removals applied.
	offline(t, phone, fleetFlags{op: "remove", device: laptop.pub})
	_, out, _ = fleetCall(t, fleetFlags{op: "devices", log: phone.log, id: id}, "", "")
	rm := out["removed"].([]any)
	if len(out["devices"].([]any)) != 2 || len(rm) != 1 || rm[0].(map[string]any)["device"] != laptop.pub || rm[0].(map[string]any)["id"] != fleet.DeviceID(laptop.pub) {
		t.Fatalf("after the removal: %v", out)
	}
	// Refused: a label outside the allow-list, another fleet's pin, a network argument, a missing or edited file.
	b, _ := os.ReadFile(phone.log)
	edited := tablet.log
	if err := os.WriteFile(edited, bytes.Replace(b, []byte(`"label": "home"`), []byte(`"label": "work"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]fleetFlags{
		"bad label":    {op: "devices", log: phone.log, label: "Work\n"},
		"other pin":    {op: "devices", log: phone.log, id: strings.Repeat("ab", 32)},
		"with device":  {op: "devices", log: phone.log, device: laptop.pub},
		"with gateway": {op: "devices", log: phone.log, gateway: "https://gw.example.org"},
		"no file":      {op: "devices", log: laptop.log},
		"no log":       {op: "devices"},
		"edited file":  {op: "devices", log: edited},
	} {
		if code, out, _ := fleetCall(t, a, "", ""); code != 2 || len(out) != 0 {
			t.Errorf("%s: exit %d %v", name, code, out)
		}
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(phone.log, 0o644)
		if code, _, text := fleetCall(t, fleetFlags{op: "devices", log: phone.log}, "", ""); code != 2 || !strings.Contains(text, "chmod 600") {
			t.Fatalf("a log file others can read was used: %d %s", code, text)
		}
	}
}

func TestFleetSyncAndKeepAgainstACarrier(t *testing.T) {
	t.Setenv(node.FleetAPIKeyEnv, fleetTestKey)
	c := &fakeCarrier{log: fleet.New()} // answers the whole log to ?removes=1 too, as an older gateway does
	srv := httptest.NewServer(c)
	defer srv.Close()
	phone, laptop, tablet := newDevice(t, srv.URL), newDevice(t, srv.URL), newDevice(t, srv.URL)
	if code, _, _ := fleetCall(t, fleetFlags{op: "genesis", log: phone.log, yes: true}, phone.cfg, ""); code != 0 {
		t.Fatal("genesis")
	}
	id := c.log.ID()
	for _, d := range []device{laptop, tablet} {
		if code, _, _ := fleetCall(t, fleetFlags{op: "add", device: d.pub, log: phone.log, yes: true}, phone.cfg, ""); code != 0 {
			t.Fatal("add")
		}
	}
	// keep is unattended: no pin and no copy means no start; the interval is bounded; a pinned keep runs its round.
	for name, a := range map[string]fleetFlags{
		"keep without a pin":  {op: "keep", log: tablet.log, rounds: 1},
		"keep, short":         {op: "keep", log: tablet.log, id: id, interval: time.Second, rounds: 1},
		"keep, long":          {op: "keep", log: tablet.log, id: id, interval: 25 * time.Hour, rounds: 1},
		"interval with sync":  {op: "sync", log: tablet.log, id: id, interval: time.Minute},
		"listen with sync":    {op: "sync", log: tablet.log, id: id, listen: "127.0.0.1:0"},
		"keep without a file": {op: "keep", id: id, rounds: 1},
	} {
		if code, out, text := fleetCall(t, a, tablet.cfg, ""); code != 2 || len(out) != 0 {
			t.Errorf("%s: exit %d %v %s", name, code, out, text)
		}
	}
	if _, err := os.Stat(tablet.log); !os.IsNotExist(err) {
		t.Fatal("a refused keep left a file")
	}
	code, out, text := fleetCall(t, fleetFlags{op: "keep", log: tablet.log, id: id, rounds: 1}, tablet.cfg, "")
	if code != 0 || out["ok"] != true || out["pulled"] != 3.0 || out["members"] != 3.0 || out["fleet_id"] != id {
		t.Fatalf("keep: %d %v %s", code, out, text)
	}
	if !strings.Contains(text, "fleet audit: fleet="+id[:12]+" synced pulled=3 pushed=0") {
		t.Fatalf("no audit line: %s", text)
	}
	// keep ends when it is stopped.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var so, se bytes.Buffer
	if code := fleetRunCtx(ctx, fleetFlags{op: "keep", log: tablet.log, id: id, interval: time.Hour}, tablet.cfg, strings.NewReader(""), &so, &se); code != 0 {
		t.Fatalf("stopped keep: %d %s", code, se.String())
	}

	// The laptop is stolen while the tablet is offline; the tablet's next sync cuts it off.
	if code, _, _ := fleetCall(t, fleetFlags{op: "remove", device: laptop.pub, log: phone.log, yes: true}, phone.cfg, ""); code != 0 {
		t.Fatal("remove")
	}
	code, out, text = fleetCall(t, fleetFlags{op: "sync", log: tablet.log}, tablet.cfg, "")
	if code != 0 || out["removed"] != 1.0 || out["members"] != 2.0 || len(out["removed_now"].([]any)) != 1 ||
		!strings.Contains(text, "device_removed device="+fleet.DeviceID(laptop.pub)) || strings.Contains(text, "NOT PINNED") {
		t.Fatalf("sync after the removal: %d %v %s", code, out, text)
	}
	// A sync by hand with no copy and no pin is trust on first use, and says so.
	if code, out, text = fleetCall(t, fleetFlags{op: "sync", log: laptop.log}, laptop.cfg, ""); code != 0 || !strings.Contains(text, "NOT PINNED") || out["fleet_id"] != id {
		t.Fatalf("first use: %d %v %s", code, out, text)
	}
	// A carrier that forges is refused with the fixed word; the tablet's copy is unchanged.
	before, _ := os.ReadFile(tablet.log)
	c.tamper = func(b []byte) []byte { return bytes.Replace(b, []byte(`"op":"remove"`), []byte(`"op":"label"`), 1) }
	code, out, text = fleetCall(t, fleetFlags{op: "sync", log: tablet.log}, tablet.cfg, "")
	if code != 1 || out["ok"] != false || out["refused"] != fleet.RefusedForged || !strings.Contains(text, "carrier_refused word=forged") {
		t.Fatalf("forged carrier: %d %v %s", code, out, text)
	}
	// A carrier that swaps in another fleet (a valid one) is refused, pinned by the copy alone.
	c.tamper = nil
	good := c.log
	evil := newDevice(t, srv.URL)
	c.log = fleet.New()
	if code, _, _ := fleetCall(t, fleetFlags{op: "genesis", yes: true}, evil.cfg, ""); code != 0 {
		t.Fatal("second fleet")
	}
	posts := c.posts
	code, out, _ = fleetCall(t, fleetFlags{op: "sync", log: tablet.log}, tablet.cfg, "")
	if code != 1 || out["refused"] != fleet.RefusedOtherFleet || c.posts != posts {
		t.Fatalf("swapped fleet: %d %v", code, out)
	}
	if after, _ := os.ReadFile(tablet.log); !bytes.Equal(before, after) {
		t.Fatal("a refused carrier changed the copy")
	}
	// The gateway restarts empty: nothing is lost here, and the gateway gets the log back.
	c.log = fleet.New()
	code, out, _ = fleetCall(t, fleetFlags{op: "sync", log: tablet.log}, tablet.cfg, "")
	if code != 0 || out["carrier_behind"] != 4.0 || out["pushed"] != 4.0 || c.log.Len() != 4 || !c.log.IsRemoved(laptop.pub) {
		t.Fatalf("carrier restart: %d %v", code, out)
	}
	_ = good
}

// Two machines, no gateway: A serves its copy on loopback, B syncs against it (in the field through a reach port
// forward; here the loopback port directly, which is what the forward hands to B).
func TestFleetServeBetweenTwoMachines(t *testing.T) {
	t.Setenv(node.FleetAPIKeyEnv, fleetTestKey)
	a, b := newDevice(t, "https://unused.example.org"), newDevice(t, "https://unused.example.org")
	offline(t, a, fleetFlags{op: "genesis", label: "home"})
	offline(t, a, fleetFlags{op: "add", device: b.pub, label: "work"})
	_, out, _ := fleetCall(t, fleetFlags{op: "devices", log: a.log}, "", "")
	id := out["fleet_id"].(string)

	for name, f := range map[string]fleetFlags{
		"not loopback": {op: "serve", log: a.log, listen: "0.0.0.0:0"},
		"a name":       {op: "serve", log: a.log, listen: "localhost:0"},
		"no listen":    {op: "serve", log: a.log},
		"no log":       {op: "serve", listen: "127.0.0.1:0"},
		"with gateway": {op: "serve", log: a.log, listen: "127.0.0.1:0", gateway: "https://gw.example.org"},
	} {
		if code, _, _ := fleetCall(t, f, "", ""); code != 2 {
			t.Errorf("serve %s: exit %d", name, code)
		}
	}
	if code, _, _ := fleetCall(t, fleetFlags{op: "serve", log: a.log, listen: "127.0.0.1:0"}, a.cfg, ""); code != 2 {
		t.Error("serve took --config")
	}

	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	var errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- fleetRunCtx(ctx, fleetFlags{op: "serve", log: a.log, listen: "127.0.0.1:0", id: id}, "", strings.NewReader(""), pw, &errb)
		pw.Close()
	}()
	var hello struct {
		Listening string `json:"listening"`
	}
	if err := json.NewDecoder(bufio.NewReader(pr)).Decode(&hello); err != nil || hello.Listening == "" {
		t.Fatalf("serve did not start: %v %s", err, errb.String())
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	gw := "http://" + hello.Listening
	// B catches up from A.
	code, out, text := fleetCall(t, fleetFlags{op: "sync", log: b.log, id: id, gateway: gw}, b.cfg, "")
	if code != 0 || out["pulled"] != 2.0 || out["members"] != 2.0 {
		t.Fatalf("B from A: %d %v %s", code, out, text)
	}
	// B signs offline (labels itself); the next sync hands A the op.
	offline(t, b, fleetFlags{op: "label", device: b.pub, label: "lab"})
	if code, out, _ = fleetCall(t, fleetFlags{op: "sync", log: b.log, gateway: gw}, b.cfg, ""); code != 0 || out["pushed"] != 1.0 {
		t.Fatalf("B to A: %d %v", code, out)
	}
	_, out, _ = fleetCall(t, fleetFlags{op: "devices", log: a.log, label: "lab"}, "", "")
	if d := out["devices"].([]any); len(d) != 1 || d[0].(map[string]any)["device"] != b.pub {
		t.Fatalf("A did not get B's op: %v", out)
	}
	// Another token gets nothing.
	t.Setenv(node.FleetAPIKeyEnv, "another-key-0123456789")
	if code, out, _ = fleetCall(t, fleetFlags{op: "sync", log: b.log, gateway: gw}, b.cfg, ""); code != 1 || out["status"] != 401.0 {
		t.Fatalf("wrong token: %d %v", code, out)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve exit %d: %s", code, errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}
