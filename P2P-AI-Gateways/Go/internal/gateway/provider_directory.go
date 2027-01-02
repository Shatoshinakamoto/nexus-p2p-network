package gateway

// provider_directory.go -- which providers offer which service, how reachable each one was as measured by this gateway, and
// since when it is known (DSV-91; docs/features/provider-directory.md).
//
//	GET /v1/p2p/directory?service=models|web|browser|sandbox|media|storage
//
// How it works: once a minute the gateway writes down which approved nodes it hears from. Reach is the share of those
// minutes in the last 30 days, counted from the minute a node became known, only while this gateway ran. For providers of
// storage it is the share of the random checks that they passed (peerhost statement). There is no score, no stars and no
// ranking: the list is ordered by name, and what was not measured is said to be null.
//
// Inputs / trust boundaries: names and services come from nodes (validated by node_attach.go and the capability parsers);
// minutes are this gateway's own observation. A node cannot report its own reach.
//
// Security controls:
//   - Off unless GATEWAY_DIRECTORY_FILE is set (NIST CM-7). Any API key may read it, like /v1/peers/capabilities; models are
//     listed only as far as the key may use them (CWE-639).
//   - A provider's id is a one-way name made from its key, so the list shows no peer id and no address (CWE-200).
//   - Known nodes and days are bounded (CWE-770); the file is owner-only and replaced atomically. A damaged file stops the
//     start, so that a history is not silently begun anew (CWE-636).
//
// Dependencies: Go standard library only.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	dirFormat    = "nexus-provider-directory-v1"
	dirDays      = 30
	dirForget    = 90 // days without a sign of life
	dirMaxNodes  = 5000
	dirFileBytes = 64 << 20
)

var dirServices = []string{"browser", "media", "models", "sandbox", "storage", "web"}

// dirDay counts the minutes of one day (UTC).
type dirDay struct {
	Day string `json:"day"`
	Of  int    `json:"of"` // minutes in which this gateway looked
	On  int    `json:"on"` // of these, with the node there
}

type dirNode struct {
	First int64    `json:"first"` // when this gateway first heard from it
	Seen  int64    `json:"seen"`
	Days  []dirDay `json:"days"`
}

type providerDirectory struct {
	g    *Gateway
	path string
	mu   sync.Mutex
	data struct {
		Format string              `json:"format"`
		Nodes  map[string]*dirNode `json:"nodes"` // by the public name of dirName, never by peer id
	}
	stop chan struct{}
	done chan struct{}
}

// dirName is the public name of a provider: the same for as long as its key is the same.
func dirName(kind, key string) string {
	h := sha256.Sum256([]byte("NEXUS-DIRECTORY-v1\x00" + kind + "\x00" + key))
	return "p-" + hex.EncodeToString(h[:12])
}

func validDirectoryConfig(c *Config) error {
	switch {
	case c.DirectoryFile == "":
	case !filepath.IsAbs(c.DirectoryFile):
		return errors.New("GATEWAY_DIRECTORY_FILE must be a full path")
	case c.RedisURL != "":
		return errors.New("GATEWAY_DIRECTORY_FILE works on one gateway only; a replica sees only its own nodes")
	}
	return nil
}

func (g *Gateway) initDirectory() error {
	d := &providerDirectory{g: g, path: g.Cfg.DirectoryFile, stop: make(chan struct{}), done: make(chan struct{})}
	b, err := os.ReadFile(d.path) // #nosec G304 -- the operator's own setting
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case len(b) > dirFileBytes || json.Unmarshal(b, &d.data) != nil || d.data.Format != dirFormat:
		return errors.New("the file is damaged or not a provider directory")
	}
	d.data.Format = dirFormat
	if d.data.Nodes == nil {
		d.data.Nodes = map[string]*dirNode{}
	}
	if err := d.save(); err != nil { // a file that cannot be written is found now, not after ten minutes
		return err
	}
	g.directory = d
	go d.run()
	return nil
}

// run looks once a minute and saves every ten.
func (d *providerDirectory) run() {
	defer close(d.done)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-d.stop:
			return
		case <-t.C:
		}
		d.look(time.Now())
		if n%10 == 0 {
			if err := d.save(); err != nil {
				log.Printf("provider directory could not be saved: %v", err)
			}
		}
	}
}

func (d *providerDirectory) close() {
	close(d.stop)
	<-d.done
	if err := d.save(); err != nil {
		log.Printf("provider directory could not be saved: %v", err)
	}
}

func (d *providerDirectory) save() error {
	d.mu.Lock()
	b, err := json.Marshal(&d.data)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return writeFileAtomic(d.path, b)
}

// dirPeer is an approved node that is there now.
type dirPeer struct {
	id, name, node, trust string
	services              []string
}

// dirPeers lists the approved nodes that this gateway hears from.
func (g *Gateway) dirPeers() []dirPeer {
	a := g.attach
	if a == nil {
		return nil
	}
	offline := a.offlineAfter()
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []dirPeer
	for _, p := range a.peers {
		if !a.approved(p.peerID) || p.node == nil || p.departed || a.now().Sub(p.lastSeen) > offline {
			continue
		}
		x := dirPeer{id: dirName("node", p.peerID), name: registryName(p.nodeName, p.peerID), node: p.node.Name, trust: p.node.Trust().String()}
		if p.net != nil {
			x.services = append(x.services, "web")
			if p.net.Browser {
				x.services = append(x.services, "browser")
			}
		}
		if p.sandbox != nil {
			x.services = append(x.services, "sandbox")
		}
		out = append(out, x)
	}
	return out
}

// look counts one minute for every known node.
func (d *providerDirectory) look(now time.Time) {
	there := map[string]bool{}
	for _, p := range d.g.dirPeers() {
		there[p.id] = true
	}
	day := now.UTC().Format(time.DateOnly)
	d.mu.Lock()
	defer d.mu.Unlock()
	for id := range there {
		if d.data.Nodes[id] == nil && len(d.data.Nodes) < dirMaxNodes {
			d.data.Nodes[id] = &dirNode{First: now.Unix()}
		}
	}
	for id, n := range d.data.Nodes {
		if there[id] {
			n.Seen = now.Unix()
		} else if now.Sub(time.Unix(n.Seen, 0)) > dirForget*24*time.Hour {
			delete(d.data.Nodes, id)
			continue
		}
		if len(n.Days) == 0 || n.Days[len(n.Days)-1].Day != day {
			n.Days = append(n.Days, dirDay{Day: day})
			n.Days = slices.Clone(n.Days[max(0, len(n.Days)-dirDays):])
		}
		x := &n.Days[len(n.Days)-1]
		if x.Of++; there[id] {
			x.On++
		}
	}
}

// reach is what was measured of a node: nil when nothing was.
func (d *providerDirectory) reach(id string, now time.Time) (first any, reach any) {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.data.Nodes[id]
	if n == nil {
		return nil, nil
	}
	since := now.UTC().AddDate(0, 0, 1-dirDays).Format(time.DateOnly)
	of, on := 0, 0
	for _, x := range n.Days {
		if x.Day >= since {
			of, on = of+x.Of, on+x.On
		}
	}
	if of > 0 {
		reach = Map{"measure": "minutes_online", "good": on, "of": of, "days": dirDays}
	}
	return n.First, reach
}

// directoryRoute serves GET /v1/p2p/directory.
func (g *Gateway) directoryRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	if r.URL.Path != "/v1/p2p/directory" {
		return false, nil
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if g.directory == nil {
		return true, newErr(404, "the provider directory is off on this gateway (GATEWAY_DIRECTORY_FILE)", "directory_off")
	}
	if r.Method != http.MethodGet {
		return true, newErr(405, "method not allowed", "method_not_allowed")
	}
	want := r.URL.Query().Get("service")
	if want != "" && !slices.Contains(dirServices, want) {
		return true, newErr(400, "service must be one of "+strings.Join(dirServices, ", "), "invalid_request")
	}
	models, media := map[string][]string{}, map[string]bool{}
	g.Reg.View(func(v RegView) {
		for _, n := range v.Nodes() {
			if !v.InService(n) {
				continue
			}
			for _, m := range n.Models { // SECURITY: the rules of peerCapabilities (CWE-639)
				if k.MayUse(m) && v.CatalogReason(n, m) == "" {
					models[n.Name] = append(models[n.Name], m)
				}
			}
		}
	})
	if g.Cfg.Media {
		for _, kind := range g.Cfg.MediaKinds {
			for _, n := range g.Reg.mediaNodes(kind, TrustPublic) {
				media[n.Name] = true
			}
		}
	}
	now := time.Now()
	data := []Map{}
	for _, p := range g.dirPeers() {
		svc := p.services
		if len(models[p.node]) > 0 {
			svc = append(svc, "models")
		}
		if media[p.node] {
			svc = append(svc, "media")
		}
		sort.Strings(svc)
		if len(svc) == 0 || want != "" && !slices.Contains(svc, want) {
			continue
		}
		first, reach := g.directory.reach(p.id, now)
		data = append(data, Map{"id": p.id, "name": p.name, "trust": p.trust, "services": svc, "models": nonNil(models[p.node]), "known_since": first, "reach": reach})
	}
	if g.buckets != nil && (want == "" || want == "storage") {
		recs, err := g.buckets.store.Records(dirDays)
		if err != nil {
			log.Printf("provider directory: the storage statement cannot be read: %v", err) // CWE-209
			return true, newErr(503, "the record of the storage providers cannot be read now", "unavailable")
		}
		for _, x := range recs {
			row := Map{"id": dirName("storage", x.Provider), "name": nil, "trust": nil, "services": []string{"storage"}, "models": []string{}, "known_since": nil, "reach": nil,
				"price_micro_usd": Map{"gib_day": x.GiBDay, "gib_sent": x.GiBSent}}
			if t, err := time.Parse(time.DateOnly, x.First); err == nil {
				row["known_since"] = t.Unix()
			}
			if x.Checks > 0 {
				row["reach"] = Map{"measure": "checks_passed", "good": x.Checks - x.Failed, "of": x.Checks, "days": dirDays}
			}
			data = append(data, row)
		}
	}
	key := func(m Map) string { n, _ := m["name"].(string); return n + "\x00" + m["id"].(string) }
	sort.Slice(data, func(i, j int) bool { return key(data[i]) < key(data[j]) })
	return true, ok(w, Map{"object": "list", "data": data, "measured_by": g.Cfg.GatewayID,
		"notice": "Reach is what this gateway measured itself while it ran. There is no score; null means not measured."})
}
