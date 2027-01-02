package gateway

// spaces.go -- workspaces on a provider's machine, for people and for models (docs/features/peer-spaces.md; roadmap
// PSB-3). A caller asks for a container, a compose stack or a virtual machine; an approved node that offers spaces
// runs it behind its compose broker; the caller runs commands, keeps files and looks at web pages it serves.
//
//	GET    /v1/spaces/offers                 what the providers that serve this caller offer
//	POST   /v1/spaces                        ask for a space; answers at once with state "starting"
//	GET    /v1/spaces                        the caller's spaces and snapshots
//	GET    /v1/spaces/{id}                   one space, asked from its provider
//	DELETE /v1/spaces/{id}                   close it and remove everything in it
//	POST   /v1/spaces/{id}/{exec|pause|resume|renew|snapshot|preview}
//	GET|PUT|DELETE /v1/spaces/{id}/file?path=     one file
//	GET|POST       /v1/spaces/{id}/files?path=    list a folder, make a folder
//	GET|PUT        /v1/spaces/{id}/archive?path=  a whole folder as .tar.gz (PUT also takes .tar and .zip)
//	GET    /v1/spaces/{id}/logs?service=     the end of a service's log
//	DELETE /v1/spaces/snapshots/{id}         remove a snapshot
//
// How it works: every call becomes one or more signed commands (space_open, space_op) to the node that holds the
// space, like every other node command. The node passes them unchanged to its broker, which verifies the signature.
// No address of a provider is ever told to a caller, and no provider opens a port. Previews are in spaces_preview.go.
//
// Inputs / trust boundaries:
//   - Callers (API keys, account tokens): untrusted values. The owner of a space is the authenticated key, never a
//     field of a request (CWE-639, OWASP API1).
//   - Nodes: their offers and answers are untrusted; only fields of the expected type and size pass, and their messages
//     are replaced by the gateway's own sentences (CWE-20, CWE-209).
//   - What a space prints, stores or serves is a stranger's data (OWASP LLM01, LLM05).
//
// SECURITY controls:
//   - Off by default (GATEWAY_SPACES: off, admin or all), and only for the keys it names (NIST CM-7, AC-3).
//   - A space that is not the caller's answers 404, like one that does not exist (CWE-204).
//   - Only approved nodes at or above the caller's trust level that serve the caller's origin (NIST AC-4), checked again
//     at every command.
//   - Bounded: spaces per key, commands per space, sizes and times (CWE-400, CWE-770).
//   - Logged: who opened and closed which space on which node (NIST AU-2); never commands, files or output (CWE-532).
//
// Dependencies: Go standard library only.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// spaceMaxResult bounds a node's command_result while it has a space command outstanding: a previewed answer of
	// 8 MiB in base64 plus headers.
	spaceMaxResult = 12<<20 + 64<<10
	// spaceOpenWait is how long an opening may take: the broker allows 10 minutes, image pulls included.
	spaceOpenWait = 11 * time.Minute
	// spaceMaxExecS is the longest foreground command.
	spaceMaxExecS = 1800
	// spaceChunk is the piece of a file one command carries.
	spaceChunk = 1 << 20
	// spaceMaxUpload bounds one uploaded file or archive.
	spaceMaxUpload = 2 << 30
	// spacesPerPeer bounds the space commands waiting at one node.
	spacesPerPeer = 24
	// spaceParallel bounds the commands of one space at a time (the broker takes 8).
	spaceParallel = 6
	// spaceMargin is added to a command's own time for the way to the node and back.
	spaceMargin = 5 * time.Second
	// spaceKeep is how long a space that failed or ended stays in the list, so its owner can see why.
	spaceKeep = 15 * time.Minute
	// spaceMaxCompose bounds a compose document in a request.
	spaceMaxCompose = 256 << 10
)

var (
	spaceIDRe       = regexp.MustCompile(`^sp_[0-9a-f]{32}$`)
	spaceSnapIDRe   = regexp.MustCompile(`^snap_[0-9a-f]{32}$`)
	spaceRouteRe    = regexp.MustCompile(`^/v1/spaces/(sp_[0-9a-f]{32})(?:/([a-z]+))?$`)
	spaceSnapPathRe = regexp.MustCompile(`^/v1/spaces/snapshots/(snap_[0-9a-f]{32})$`)
	spaceTitleRe    = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,80}$`)
	spaceNameRe     = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$`)
	spaceImageRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,299}$`)
	spaceJobRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)
	spaceWordRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
)

// spaceCaps is the validated "spaces" part of a node's compose record.
type spaceCaps struct {
	Kinds, Isolations, Data                                      []string
	Max, Free, MemoryMB, DiskMB, MaxTTLS, MaxIdleS, MaxSnapshots int
	CPUs                                                         float64
	Preview, Packages                                            bool
}

// parseSpaceCaps reads the "spaces" object of a compose capability record; nil when there is none or it is malformed.
//
// SECURITY: node data (CWE-20): allow-lists for words, bounds for numbers. A malformed record means "offers no
// spaces" (fail closed). The caller has checked the broker's isolation already (parseComposeCaps).
func parseSpaceCaps(v any) *spaceCaps {
	m, ok := v.(Map)
	if !ok {
		return nil
	}
	words := func(k string, allowed ...string) []string {
		var out []string
		l, _ := m[k].([]any)
		for _, x := range l {
			s, _ := x.(string)
			for _, a := range allowed {
				if s == a {
					out = append(out, s)
				}
			}
			if len(allowed) == 0 && spaceWordRe.MatchString(s) && len(out) < 8 {
				out = append(out, s)
			}
		}
		return out
	}
	num := func(k string, hi int) int { return int(clampNum(m[k], float64(hi))) }
	c := &spaceCaps{Kinds: words("kinds", "container", "compose", "vm"), Isolations: words("isolations", "container", "gvisor", "vm"),
		Data: words("data"), Max: num("max", 64), Free: num("free", 64), MemoryMB: num("memory_mb", 1<<20), DiskMB: num("disk_mb", 10<<20),
		MaxTTLS: num("max_ttl_s", 30*86400), MaxIdleS: num("max_idle_s", 86400), MaxSnapshots: num("snapshots", 64), CPUs: clampNum(m["cpus"], 256)}
	c.Preview, _ = m["preview"].(bool)
	c.Packages, _ = m["packages"].(bool)
	if len(c.Kinds) == 0 || len(c.Isolations) == 0 || c.Max < 1 || c.MaxTTLS < 60 || m["network"] != "none" {
		return nil
	}
	return c
}

// spaceRec is one space or, in spaceStore.Snaps, one snapshot.
type spaceRec struct {
	ID       string `json:"id"`
	Owner    string `json:"owner"`             // key id
	Account  bool   `json:"account,omitempty"` // the owner is an account token, not a stored key
	Peer     string `json:"peer"`
	Provider string `json:"provider"` // display name
	Kind     string `json:"kind"`
	Title    string `json:"title,omitempty"`
	Source   string `json:"source,omitempty"` // image or snapshot it was made from
	State    string `json:"state"`            // starting | open | failed | ended (a snapshot: kept)
	Code     string `json:"code,omitempty"`   // why it failed or ended
	Message  string `json:"message,omitempty"`
	Created  int64  `json:"created_at"`
	Expires  int64  `json:"expires_at"`
	Ended    int64  `json:"ended_at,omitempty"`
	Size     int64  `json:"size_bytes,omitempty"`
	DiskMB   int    `json:"disk_mb,omitempty"`
	Parent   string `json:"joined,omitempty"`
	Status   Map    `json:"status,omitempty"` // the broker's last checked answer
	// Ports maps a previewed port to the service that serves it ("" = the main one).
	Ports map[string]string `json:"ports,omitempty"`
	// Scope is the agent run that opened the space, "" when a person did. A run reaches only its own (space_tools.go).
	Scope string `json:"scope,omitempty"`

	sem    chan struct{}
	origin string
	need   Trust
}

// spaceStore holds the spaces this gateway opened.
type spaceStore struct {
	g     *Gateway
	mu    sync.Mutex
	Recs  map[string]*spaceRec
	Snaps map[string]*spaceRec
	prev  *spacePreviews
}

// spacesFile is the saved form.
type spacesFile struct {
	Version   int         `json:"version"`
	Spaces    []*spaceRec `json:"spaces"`
	Snapshots []*spaceRec `json:"snapshots"`
}

// validSpacesConfig checks the GATEWAY_SPACES* settings (fail closed, CWE-636).
func validSpacesConfig(c *Config) error {
	switch c.Spaces {
	case "", "off":
		return nil
	case "admin", "all":
	default:
		return errors.New("GATEWAY_SPACES must be off, admin or all")
	}
	if c.NodeListen == "" {
		return errors.New("GATEWAY_SPACES needs GATEWAY_NODE_LISTEN: spaces run on attached nodes")
	}
	if c.SpacesPerKey < 1 || c.SpacesPerKey > 64 {
		return errors.New("GATEWAY_SPACES_PER_KEY must be from 1 to 64")
	}
	return validSpacePreviewConfig(c)
}

// spacesOn reports whether this gateway brokers spaces at all.
func (c *Config) spacesOn() bool { return c.Spaces == "admin" || c.Spaces == "all" }

// spaceAllowed reports whether k may use spaces: with GATEWAY_SPACES=all every key, with admin only admin keys.
// SECURITY: its own switch, not GATEWAY_EXEC: letting people work in a closed space must not also let every key's
// models run commands on project copies, and the other way round (NIST AC-6).
func (g *Gateway) spaceAllowed(k *APIKey) bool {
	return k != nil && (g.Cfg.Spaces == "all" || (g.Cfg.Spaces == "admin" && k.Role == "admin"))
}

// initSpaces loads the saved spaces.
// SECURITY: a file that cannot be read stops the start: the gateway would otherwise lose track of spaces that still
// run on other people's machines (fail closed, CWE-636).
func (g *Gateway) initSpaces() error {
	if !g.Cfg.spacesOn() {
		return nil
	}
	s := &spaceStore{g: g, Recs: map[string]*spaceRec{}, Snaps: map[string]*spaceRec{}, prev: newSpacePreviews()}
	if g.Cfg.SpacesFile != "" {
		b, err := os.ReadFile(g.Cfg.SpacesFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("the spaces file cannot be read")
		}
		if err == nil {
			var f spacesFile
			if json.Unmarshal(b, &f) != nil || f.Version != 1 {
				return errors.New("the spaces file is not valid")
			}
			for _, r := range f.Spaces {
				if !spaceIDRe.MatchString(r.ID) || r.Owner == "" {
					return errors.New("the spaces file is not valid")
				}
				if r.State == "starting" { // nobody waits for that answer any more; the next look finds out
					r.State = "open"
				}
				r.sem = make(chan struct{}, spaceParallel)
				s.Recs[r.ID] = r
			}
			for _, r := range f.Snapshots {
				s.Snaps[r.ID] = r
			}
		}
	}
	g.spaces = s
	return nil
}

// saveLocked writes the store. Caller holds s.mu.
func (s *spaceStore) saveLocked() {
	if s.g.Cfg.SpacesFile == "" {
		return
	}
	f := spacesFile{Version: 1}
	for _, r := range s.Recs {
		f.Spaces = append(f.Spaces, r)
	}
	for _, r := range s.Snaps {
		f.Snapshots = append(f.Snapshots, r)
	}
	b, err := json.Marshal(f)
	if err == nil {
		err = writeFileAtomic(s.g.Cfg.SpacesFile, b)
	}
	if err != nil {
		log.Printf("spaces: the spaces file could not be written")
	}
}

// spaceRoute serves /v1/spaces. handled is false for any other path.
func (g *Gateway) spaceRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	if p != "/v1/spaces" && !strings.HasPrefix(p, "/v1/spaces/") {
		return false, nil
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if g.spaces == nil {
		return true, newErr(404, "this gateway offers no spaces (GATEWAY_SPACES)", "spaces_off")
	}
	if !g.spaceAllowed(k) {
		return true, newErr(403, "this gateway offers workspaces to other keys only (GATEWAY_SPACES)", "spaces_not_allowed")
	}
	s := g.spaces
	switch {
	case p == "/v1/spaces/offers" && r.Method == http.MethodGet:
		return true, ok(w, Map{"object": "list", "data": s.offers(k)})
	case p == "/v1/spaces" && r.Method == http.MethodGet:
		return true, ok(w, s.list(k, r.URL.Query().Get("all") == "true"))
	case p == "/v1/spaces" && r.Method == http.MethodPost:
		return true, s.open(w, r, k)
	}
	if m := spaceSnapPathRe.FindStringSubmatch(p); m != nil && r.Method == http.MethodDelete {
		return true, s.dropSnapshot(w, r, k, m[1])
	}
	if m := spaceRouteRe.FindStringSubmatch(p); m != nil {
		return true, s.one(w, r, k, m[1], m[2])
	}
	return true, newErr(404, "not found", "not_found")
}

// spacePeers returns the online nodes that offer spaces to a caller at level need with origin, by display name.
// Caller holds a.mu.
func (a *nodeAttach) spacePeers(need Trust, origin string) []*attachedPeer {
	offline := a.offlineAfter()
	var out []*attachedPeer
	for _, p := range a.peers {
		if a.spacePeerOK(p, need, origin) && a.now().Sub(p.lastSeen) <= offline {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].peerID < out[j].peerID })
	return out
}

// spacePeerOK reports whether p may hold a space for a caller at level need with origin. Caller holds a.mu.
// SECURITY: NIST AC-3, AC-4: approved and routed, at or above the caller's level, serves the caller's origin.
func (a *nodeAttach) spacePeerOK(p *attachedPeer, need Trust, origin string) bool {
	return p != nil && p.compose != nil && p.compose.Spaces != nil && a.approved(p.peerID) && p.node != nil &&
		p.node.Trust().Meets(need) && peerServesOrigin(p.caps, origin)
}

// offers lists what k can ask for.
func (s *spaceStore) offers(k *APIKey) []Map {
	a := s.g.attach
	out := []Map{}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range a.spacePeers(s.g.Keys.TrustOf(k), runOrigin(k)) {
		c := p.compose.Spaces
		out = append(out, Map{"provider": registryName(p.nodeName, p.peerID), "trust": p.node.Trust().String(), "kinds": c.Kinds,
			"isolations": c.Isolations, "max": c.Max, "free": max(c.Free, 0), "memory_mb": c.MemoryMB, "disk_mb": c.DiskMB,
			"cpus": c.CPUs, "max_ttl_s": c.MaxTTLS, "max_idle_s": c.MaxIdleS, "snapshots": c.MaxSnapshots,
			"preview": c.Preview && s.g.Cfg.SpacesPreviewListen != "", "data": append([]string{}, c.Data...), "network": "none", "packages": c.Packages})
	}
	return out
}

// view is what an owner sees of a space.
func (r *spaceRec) view() Map {
	out := Map{"id": r.ID, "object": "space", "kind": r.Kind, "title": r.Title, "provider": r.Provider, "state": r.State,
		"source": r.Source, "created_at": r.Created, "expires_at": r.Expires}
	if r.State == "open" {
		for k, v := range r.Status {
			out[k] = v
		}
	}
	if r.Code != "" {
		out["error"] = Map{"code": r.Code, "message": r.Message}
	}
	if r.Parent != "" {
		out["joined"] = r.Parent
	}
	return out
}

// list returns k's spaces and snapshots. An admin may ask for all: then only who, where and since when, so an operator
// can see and close spaces without looking into them (NIST AC-6).
func (s *spaceStore) list(k *APIKey, all bool) Map {
	s.mu.Lock()
	defer s.mu.Unlock()
	spaces, snaps := []Map{}, []Map{}
	for _, r := range s.Recs {
		switch {
		case r.Owner == k.ID:
			spaces = append(spaces, r.view())
		case all && k.Role == "admin":
			spaces = append(spaces, Map{"id": r.ID, "object": "space", "kind": r.Kind, "owner": r.Owner, "provider": r.Provider,
				"state": r.State, "created_at": r.Created, "expires_at": r.Expires})
		}
	}
	for _, r := range s.Snaps {
		if r.Owner == k.ID {
			snaps = append(snaps, Map{"id": r.ID, "object": "space.snapshot", "kind": r.Kind, "title": r.Title, "provider": r.Provider,
				"source": r.Source, "created_at": r.Created, "expires_at": r.Expires, "size_bytes": r.Size})
		}
	}
	for _, l := range [][]Map{spaces, snaps} {
		sort.Slice(l, func(i, j int) bool {
			a, b := l[i]["created_at"].(int64), l[j]["created_at"].(int64)
			return a > b || a == b && l[i]["id"].(string) < l[j]["id"].(string)
		})
	}
	return Map{"object": "list", "data": spaces, "snapshots": snaps}
}

// find returns k's space id, or 404.
func (s *spaceStore) find(k *APIKey, id string) (*spaceRec, *apiErr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.Recs[id]
	// SECURITY: somebody else's space looks exactly like none (CWE-639, CWE-204).
	if r == nil || r.Owner != k.ID {
		return nil, newErr(404, "there is no such space", "not_found")
	}
	r.origin, r.need = runOrigin(k), s.g.Keys.TrustOf(k)
	return r, nil
}

func badSpaceArg(msg string) *apiErr { return newErr(400, msg, "invalid_request") }

// spaceOpenFields are the fields of POST /v1/spaces.
var spaceOpenFields = map[string]bool{"kind": true, "image": true, "snapshot": true, "compose": true, "main": true, "isolation": true,
	"name": true, "join": true, "private": true, "packages": true, "memory_mb": true, "disk_mb": true, "cpus": true, "ttl_s": true, "idle_s": true,
	"env": true, "data": true, "title": true, "provider": true}

// open checks the request, picks a provider, remembers the space and asks for it in the background.
func (s *spaceStore) open(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	b, e := s.g.readBodyLimit(w, r, 2*spaceMaxCompose)
	if e != nil {
		return e
	}
	out, e := s.start(k, b, s.g.Keys.TrustOf(k), "")
	if e != nil {
		return e
	}
	send(w, 202, out, nil)
	return nil
}

// start checks a request for a space, picks a provider and asks it to open; the answer is the space as "starting".
// need is the trust level the provider must meet. scope is the agent run that asked, "" for a person (space_tools.go).
// SECURITY: the one way a space is opened, so a model's request passes the same checks as a person's (NIST AC-3).
func (s *spaceStore) start(k *APIKey, b Map, need Trust, scope string) (Map, *apiErr) {
	for f := range b {
		if !spaceOpenFields[f] {
			return nil, badSpaceArg("unknown field " + safeField(f))
		}
	}
	for _, f := range []string{"kind", "image", "snapshot", "main", "isolation", "name", "join", "title", "provider"} {
		if _, isStr := b[f].(string); b[f] != nil && !isStr {
			return nil, badSpaceArg(f + " must be a string")
		}
	}
	if _, isBool := b["private"].(bool); b["private"] != nil && !isBool {
		return nil, badSpaceArg("private must be true or false")
	}
	packages, isBool := b["packages"].(bool)
	if b["packages"] != nil && !isBool {
		return nil, badSpaceArg("packages must be true or false")
	}
	str := func(f string) string { v, _ := b[f].(string); return v }
	rec := &spaceRec{ID: "sp_" + randHex(16), Owner: k.ID, Kind: str("kind"), Title: str("title"), State: "starting",
		Created: time.Now().Unix(), sem: make(chan struct{}, spaceParallel), origin: runOrigin(k), need: need, Scope: scope,
		Account: s.g.Keys.lookup(k.ID) == nil, Ports: map[string]string{}}
	if rec.Kind == "" {
		rec.Kind = "container"
	}
	if rec.Title != "" && !spaceTitleRe.MatchString(rec.Title) {
		return nil, badSpaceArg("title must be 1 to 80 characters on one line")
	}
	cmd := Map{"space_id": rec.ID, "kind": rec.Kind}
	var findings any
	peer, provider := "", str("provider")
	switch rec.Kind {
	case "container", "vm":
		if b["compose"] != nil || b["main"] != nil || (rec.Kind == "vm" && b["image"] != nil) {
			return nil, badSpaceArg("this kind takes no compose document, and a vm no image")
		}
		img, snap := str("image"), str("snapshot")
		if rec.Kind == "container" && (img == "") == (snap == "") {
			return nil, badSpaceArg("a container space needs either image or snapshot")
		}
		if img != "" && !spaceImageRe.MatchString(img) {
			return nil, badSpaceArg("image must be a registry image, for example node:22-alpine")
		}
		if snap != "" {
			s.mu.Lock()
			sr := s.Snaps[snap]
			s.mu.Unlock()
			if sr == nil || sr.Owner != k.ID || sr.Kind != rec.Kind {
				return nil, newErr(404, "there is no such snapshot", "not_found")
			}
			peer, cmd["snapshot"], rec.Source = sr.Peer, snap, snap // a snapshot stays where it was made
		} else if img != "" {
			cmd["image"], rec.Source = img, img
		}
	case "compose":
		if b["image"] != nil || b["snapshot"] != nil || b["join"] != nil {
			return nil, badSpaceArg("a compose space takes compose and main only")
		}
		doc, main, f, e := spaceCompose(b["compose"], str("main"))
		if e != nil {
			return nil, e
		}
		cmd["compose"], cmd["main"], findings, rec.Source = doc, main, f, "compose"
	default:
		return nil, badSpaceArg("kind must be container, compose or vm")
	}
	if v := str("name"); v != "" {
		if !spaceNameRe.MatchString(v) {
			return nil, badSpaceArg("name must be 1 to 31 lower-case letters, digits or '-'")
		}
		cmd["name"] = v
	}
	iso := str("isolation")
	switch iso {
	case "":
	case "container", "gvisor", "vm":
		cmd["isolation"] = iso
	default:
		return nil, badSpaceArg("isolation must be container, gvisor or vm")
	}
	if v, set := b["private"].(bool); set {
		cmd["private"] = v
	}
	if packages {
		// SECURITY: a way out is asked for per workspace, never shared with a joined one (NIST AC-4, CWE-668).
		if rec.Kind != "container" || str("join") != "" {
			return nil, badSpaceArg("packages goes with a container space that joins no other")
		}
		cmd["packages"] = true
	}
	if j := str("join"); j != "" {
		parent, e := s.find(k, j)
		if e != nil {
			return nil, e
		}
		if peer != "" && peer != parent.Peer {
			return nil, badSpaceArg("the snapshot and the space to join are on different providers")
		}
		peer, cmd["join"], rec.Parent = parent.Peer, j, j
	}
	want := map[string]int{}
	for f, lim := range map[string][2]int{"memory_mb": {64, 1 << 20}, "disk_mb": {64, 10 << 20}, "ttl_s": {60, 30 * 86400}, "idle_s": {60, 86400}} {
		if v, has := b[f]; has && v != nil {
			n, isNum := v.(float64)
			if !isNum || n != float64(int(n)) || int(n) < lim[0] || int(n) > lim[1] {
				return nil, badSpaceArg(f + " must be a whole number from " + strconv.Itoa(lim[0]) + " to " + strconv.Itoa(lim[1]))
			}
			cmd[f], want[f] = n, int(n)
		}
	}
	cpus := 0.0
	if v, has := b["cpus"]; has && v != nil {
		n, isNum := v.(float64)
		if !isNum || !(n >= 0.1 && n <= 256) {
			return nil, badSpaceArg("cpus must be a number from 0.1 to 256")
		}
		cmd["cpus"], cpus = n, n
	}
	if e := checkSpaceEnv(b["env"]); e != nil {
		return nil, e
	}
	if b["env"] != nil {
		cmd["env"] = b["env"]
	}
	var data []string
	if v, has := b["data"]; has && v != nil {
		l, isList := v.([]any)
		for _, x := range l {
			n, _ := x.(string)
			if !spaceWordRe.MatchString(n) || len(data) >= 8 {
				isList = false
				break
			}
			data = append(data, n)
		}
		if !isList {
			return nil, badSpaceArg("data must be a list of at most 8 names from the provider's offer")
		}
		cmd["data"] = l
	}
	fits := func(p *attachedPeer) bool {
		c := p.compose.Spaces
		if provider != "" && registryName(p.nodeName, p.peerID) != provider || peer != "" && p.peerID != peer {
			return false
		}
		for _, d := range data {
			if !listHasStr(c.Data, d) {
				return false
			}
		}
		return (!packages || c.Packages) && listHasStr(c.Kinds, rec.Kind) && (iso == "" || listHasStr(c.Isolations, iso)) && want["memory_mb"] <= c.MemoryMB &&
			want["disk_mb"] <= c.DiskMB && want["ttl_s"] <= c.MaxTTLS && want["idle_s"] <= c.MaxIdleS && cpus <= c.CPUs+1e-9
	}
	a := s.g.attach
	a.mu.Lock()
	var best *attachedPeer
	any := false
	for _, p := range a.spacePeers(rec.need, rec.origin) {
		any = true
		// The provider with the most free places takes it, so load spreads.
		if fits(p) && (best == nil || p.compose.Spaces.Free > best.compose.Spaces.Free) {
			best = p
		}
	}
	if best != nil {
		rec.Peer, rec.Provider = best.peerID, registryName(best.nodeName, best.peerID)
		rec.DiskMB = want["disk_mb"]
	}
	a.mu.Unlock()
	if best == nil {
		if any {
			return nil, newErr(409, "no provider that serves you can hold this space; compare it with GET /v1/spaces/offers", "space_unavailable")
		}
		return nil, newErr(409, "no provider offers spaces to this key right now", "space_unavailable")
	}
	// SECURITY: counted and taken under one lock (CWE-367, CWE-770).
	s.mu.Lock()
	n := 0
	for _, x := range s.Recs {
		if x.Owner == k.ID && (x.State == "open" || x.State == "starting") {
			n++
		}
	}
	if n >= s.g.Cfg.SpacesPerKey {
		s.mu.Unlock()
		return nil, newErr(429, "this key has as many spaces as the gateway allows; close one first", "space_limit")
	}
	s.Recs[rec.ID] = rec
	s.saveLocked()
	out := rec.view()
	s.mu.Unlock()
	log.Printf("spaces: key %s opens %s (%s) on peer %s", k.ID, rec.ID, rec.Kind, rec.Peer)
	go s.finishOpen(rec, cmd)
	if findings != nil {
		out["findings"] = findings
	}
	return out, nil
}

// spaceCompose reads a compose document (YAML text or an object) and makes it safe with the same allow-list as
// compose_check. main may be empty when there is one service.
func spaceCompose(v any, main string) (Map, string, any, *apiErr) {
	var doc Map
	switch x := v.(type) {
	case string:
		if len(x) > spaceMaxCompose {
			return nil, "", nil, badSpaceArg("the compose document is larger than 256 KiB")
		}
		var problem string
		if doc, problem = parseComposeText(x); problem != "" {
			return nil, "", nil, badSpaceArg("compose: " + problem)
		}
	case Map:
		doc = x
	default:
		return nil, "", nil, badSpaceArg("a compose space needs compose: the text of a compose file")
	}
	safe, findings, verdict := sanitizeCompose(doc)
	if verdict == "refused" || safe == nil {
		return nil, "", nil, badSpaceArg("nothing in the compose document can run in a space (compose_check shows why)")
	}
	services, _ := safe["services"].(Map)
	if main == "" && len(services) == 1 {
		for main = range services {
		}
	}
	if services[main] == nil {
		return nil, "", nil, badSpaceArg("main must name the service that commands run in")
	}
	if raw, err := json.Marshal(safe); err != nil || len(raw) > spaceMaxCompose {
		return nil, "", nil, badSpaceArg("the compose document is larger than 256 KiB")
	}
	return safe, main, findings.list, nil
}

// checkSpaceEnv checks an object of environment variables.
func checkSpaceEnv(v any) *apiErr {
	if v == nil {
		return nil
	}
	m, isMap := v.(Map)
	if !isMap || len(m) > 64 {
		return badSpaceArg("env must be an object of at most 64 names")
	}
	for _, x := range m {
		if s, isStr := x.(string); !isStr || len(s) > 8192 {
			return badSpaceArg("env values must be strings of at most 8192 characters")
		}
	}
	return nil
}

// finishOpen sends space_open and records how it ended.
func (s *spaceStore) finishOpen(rec *spaceRec, cmd Map) {
	res, e := s.command(context.Background(), rec, "space_open", cmd, spaceOpenWait)
	s.mu.Lock()
	gone := s.Recs[rec.ID] != rec
	if !gone {
		if e != nil {
			rec.State, rec.Code, rec.Message, rec.Ended = "failed", e.code, e.msg, time.Now().Unix()
		} else {
			rec.State = "open"
			rec.take(res)
		}
		s.saveLocked()
	}
	s.mu.Unlock()
	if gone || e != nil && e.status == 504 {
		// Closed while it started, or nobody knows how it went: ask for it to be removed.
		_, _ = s.command(context.Background(), rec, "space_op", Map{"space_id": rec.ID, "op": "close"}, 2*time.Minute)
	}
	if e != nil {
		log.Printf("spaces: %s did not open on peer %s: %s", rec.ID, rec.Peer, e.code)
	}
}

// take keeps the checked fields of a broker's status. Caller holds the store's lock.
// SECURITY: node data (CWE-20): fixed names, types and bounds.
func (r *spaceRec) take(res Map) {
	st := Map{}
	for k, hi := range map[string]float64{"memory_mb": 1 << 20, "disk_mb": 10 << 20, "disk_used_bytes": 1 << 44, "idle_s": 86400, "cpus": 256} {
		if _, isNum := res[k].(float64); isNum {
			st[k] = clampNum(res[k], hi)
		}
	}
	for k, allowed := range map[string][]string{"isolation": {"container", "gvisor", "vm"}, "network": {"none", "private", "packages"}} {
		if v, _ := res[k].(string); listHasStr(allowed, v) {
			st[k] = v
		}
	}
	st["activity"] = "running"
	if res["state"] == "paused" {
		st["activity"] = "paused"
	}
	if m, _ := res["main"].(string); composeNameRe.MatchString(m) {
		st["main"] = m
	}
	names := []string{}
	l, _ := res["services"].([]any)
	for _, x := range l {
		if n, _ := x.(string); composeNameRe.MatchString(n) && len(names) < 16 {
			names = append(names, n)
		}
	}
	st["services"] = names
	r.Status = st
	if d, isNum := st["disk_mb"].(float64); isNum {
		r.DiskMB = int(d)
	}
	if exp := int64(clampNum(res["expires_at"], 1<<40)); exp > 0 {
		r.Expires = min(exp, time.Now().Unix()+30*86400)
	}
}

// spaceErrs are the gateway's own sentences for what a broker answers (CWE-209).
var spaceErrs = map[string]*apiErr{
	"not_found":          newErr(404, "the provider has nothing by that name (the space may have ended)", "not_found"),
	"invalid_argument":   newErr(400, "the provider did not accept a value of the request", "invalid_request"),
	"resource_exhausted": newErr(503, "the provider is busy or has no room; try again shortly", "busy"),
	"unavailable":        newErr(503, "the space or its provider cannot do this right now", "unavailable"),
	"timeout":            newErr(504, "it did not finish in time", "timeout"),
	"start_failed":       newErr(422, "it did not start (a space's image needs /bin/sh)", "start_failed"),
	"pull_failed":        newErr(422, "the image could not be pulled from its registry", "pull_failed"),
	"refused":            newErr(422, "the provider's rules do not allow this", "refused"),
	"permission_denied":  newErr(409, "the provider does not offer spaces to this key any more", "space_unavailable"),
}

// spaceReasons are more exact sentences for some reasons.
var spaceReasons = map[string]string{
	"port":      "nothing answers on that port of the space",
	"too_large": "the answer is larger than a preview carries (8 MiB)",
	"preview":   "this provider offers no web preview",
	"vm":        "this provider offers no virtual machines",
	"packages":  "this provider offers no package installs",
	"vm_param":  "a kernel parameter is not on the list of parameters a run may set (docs/features/peer-spaces.md)",
	"isolation": "this provider does not have, or requires more than, the isolation you asked for",
	"kind":      "this kind of space does not support that",
	"snapshot":  "this provider's sandbox cannot keep saved copies; download the files instead",
	"file":      "the space refused the file operation (permissions, or no room)",
	"no_shell":  "the space did not start: its image needs /bin/sh",
	"in_use":    "a space still uses this snapshot; close it first",
	"data":      "this provider does not offer one of the data sets",
}

// command sends one signed space command to the node that holds rec and returns the broker's checked result object.
//
// SECURITY: the node is checked at every command, not only when the space opened: approval, trust level and origin may
// have changed (NIST AC-3). A close goes through whatever changed, so nothing is left behind on a provider.
func (s *spaceStore) command(ctx context.Context, rec *spaceRec, typ string, body Map, wait time.Duration) (Map, *apiErr) {
	s.mu.Lock()
	need, origin := rec.need, rec.origin
	s.mu.Unlock()
	body["origin"] = origin
	a := s.g.attach
	offline := a.offlineAfter()
	a.mu.Lock()
	p := a.peers[rec.Peer]
	switch {
	case p == nil || a.now().Sub(p.lastSeen) > offline:
		a.mu.Unlock()
		e := newErr(503, "the provider that holds the space is offline; the space is still there when it returns in time", "provider_offline")
		e.retry = 15
		return nil, e
	case body["op"] != "close" && !a.spacePeerOK(p, need, origin):
		a.mu.Unlock()
		return nil, newErr(409, "the provider does not offer spaces to this key any more", "space_unavailable")
	case p.spaces >= spacesPerPeer:
		a.mu.Unlock()
		e := newErr(503, "the provider is busy; try again shortly", "busy")
		e.retry = 2
		return nil, e
	}
	cid, ch, queued := a.enqueueLocked(p, typ, body, true)
	if !queued {
		a.mu.Unlock()
		e := newErr(503, "the provider is busy; try again shortly", "busy")
		e.retry = 2
		return nil, e
	}
	p.spaces++
	peerID, sess := p.peerID, p.tokenHash
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if p := a.peers[peerID]; p != nil && p.tokenHash == sess && p.spaces > 0 {
			p.spaces--
		}
		a.mu.Unlock()
	}()
	res, reason := a.waitResultUntil(ctx, ch, peerID, sess, cid, offline, wait+spaceMargin)
	switch reason {
	case "":
	case "timeout":
		return nil, newErr(504, "the provider did not answer in time", "timeout")
	case "client_gone", "gateway_stopping":
		return nil, newErr(503, "the call was abandoned", "unavailable")
	default:
		e := newErr(503, "the provider left while it worked on this; try again", "unavailable")
		e.retry = 5
		return nil, e
	}
	if okRes, _ := res["ok"].(bool); okRes {
		out, isMap := res["result"].(Map)
		if !isMap {
			return nil, newErr(502, "the provider gave an answer that is not valid", "node_error")
		}
		return out, nil
	}
	em, _ := res["error"].(Map)
	code, _ := em["code"].(string)
	known := spaceErrs[code]
	if known == nil {
		return nil, newErr(502, "the provider could not do this", "node_error")
	}
	e := *known
	reason, _ = res["error_reason"].(string)
	if msg := spaceReasons[reason]; msg != "" {
		e.msg = msg
	} else if msg := composeRefusals[reason]; msg != "" {
		e.msg = msg
	}
	if e.status == 503 {
		e.retry = 2
	}
	return nil, &e
}

// op runs one space_op on an open space, at most spaceParallel at a time; a caller waits for a place at most 20 s.
func (s *spaceStore) op(ctx context.Context, rec *spaceRec, op string, args Map, wait time.Duration) (Map, *apiErr) {
	s.mu.Lock()
	state := rec.State
	s.mu.Unlock()
	switch state {
	case "starting":
		e := newErr(409, "the space is still starting", "space_starting")
		e.retry = 2
		return nil, e
	case "open":
	default:
		return nil, newErr(410, "the space has ended", "space_ended")
	}
	t := time.NewTimer(20 * time.Second)
	defer t.Stop()
	select {
	case rec.sem <- struct{}{}:
		defer func() { <-rec.sem }()
	case <-ctx.Done():
		return nil, newErr(503, "the call was abandoned", "unavailable")
	case <-t.C:
		e := newErr(503, "the space is busy with other commands", "busy")
		e.retry = 2
		return nil, e
	}
	body := Map{"space_id": rec.ID, "op": op}
	for k, v := range args {
		if v != nil {
			body[k] = v
		}
	}
	res, e := s.command(ctx, rec, "space_op", body, wait)
	// The provider removed the space itself: its time, its disk budget, or the provider's own decision.
	if e != nil && e.status == 404 && (op == "status" || op == "resume" || op == "exec" || op == "renew") {
		s.mu.Lock()
		if rec.State == "open" {
			rec.State, rec.Ended = "ended", time.Now().Unix()
			rec.Code, rec.Message = "ended", "the provider closed the space: its time was up, or it used more disk than it had"
			s.saveLocked()
		}
		s.mu.Unlock()
		return nil, newErr(410, "the space has ended", "space_ended")
	}
	return res, e
}

// close asks the provider to remove rec and forgets it. The space ends by itself at its end time when the provider
// cannot be reached.
func (s *spaceStore) close(rec *spaceRec, by string) {
	s.mu.Lock()
	delete(s.Recs, rec.ID)
	for id, r := range s.Recs {
		if r.Parent == rec.ID { // the broker closes joined spaces with it
			delete(s.Recs, id)
			s.prev.drop(id)
		}
	}
	s.saveLocked()
	wasOpen := rec.State == "open"
	s.mu.Unlock()
	s.prev.drop(rec.ID)
	log.Printf("spaces: %s on peer %s closed by %s", rec.ID, rec.Peer, by)
	if wasOpen { // a starting one is removed by finishOpen, which sees that it is gone
		go func() {
			if _, e := s.command(context.Background(), rec, "space_op", Map{"space_id": rec.ID, "op": "close"}, 2*time.Minute); e != nil && e.status != 404 {
				log.Printf("spaces: peer %s did not confirm that %s is gone (%s); it ends by itself at its end time", rec.Peer, rec.ID, e.code)
			}
		}()
	}
}

// maintainSpaces ends spaces whose time is up or whose key is gone. The gateway's maintenance loop calls it.
func (g *Gateway) maintainSpaces() {
	s := g.spaces
	if s == nil {
		return
	}
	now := time.Now().Unix()
	var orphans []*spaceRec
	s.mu.Lock()
	changed := false
	for id, r := range s.Recs {
		switch {
		case r.State == "open" && r.Expires > 0 && now > r.Expires+30:
			r.State, r.Ended, r.Code, r.Message, changed = "ended", now, "expired", "the time of the space was up", true
		case r.Ended > 0 && now-r.Ended > int64(spaceKeep/time.Second):
			delete(s.Recs, id)
			changed = true
		case r.State == "open" && !r.Account && g.Keys.lookup(r.Owner) == nil && g.shared == nil:
			// SECURITY: a deleted key keeps nothing running (NIST AC-2). With shared keys a failed look-up reads the
			// same as a deleted key, so there the end time does this.
			orphans = append(orphans, r)
		}
	}
	for id, r := range s.Snaps {
		if now > r.Expires {
			delete(s.Snaps, id)
			changed = true
		}
	}
	if changed {
		s.saveLocked()
	}
	s.mu.Unlock()
	for _, r := range orphans {
		s.close(r, "the gateway (its key was deleted)")
	}
	s.prev.prune(time.Now())
}

// extendSpaceDeadline lets one answer take up to d longer than the server's default (CWE-400: bounded by the call).
func extendSpaceDeadline(w http.ResponseWriter, d time.Duration) {
	c := http.NewResponseController(w)
	_ = c.SetWriteDeadline(time.Now().Add(d))
	_ = c.SetReadDeadline(time.Now().Add(d))
}

// one serves the routes of one space.
func (s *spaceStore) one(w http.ResponseWriter, r *http.Request, k *APIKey, id, what string) *apiErr {
	if what == "" && r.Method == http.MethodDelete && k.Role == "admin" {
		// SECURITY: an operator may close any space, and do nothing else with it (NIST AC-6).
		s.mu.Lock()
		rec := s.Recs[id]
		s.mu.Unlock()
		if rec != nil {
			s.close(rec, "key "+k.ID)
			return ok(w, Map{"id": id, "object": "space", "deleted": true})
		}
	}
	rec, e := s.find(k, id)
	if e != nil {
		return e
	}
	ctx, q := r.Context(), r.URL.Query()
	switch r.Method + " " + what {
	case "GET ":
		s.mu.Lock()
		live := rec.State == "open"
		s.mu.Unlock()
		if live {
			res, e := s.op(ctx, rec, "status", nil, 10*time.Second)
			s.mu.Lock()
			if e == nil {
				rec.take(res)
			}
			out := rec.view()
			s.mu.Unlock()
			if e != nil && e.status == 503 {
				out["activity"] = "unknown" // the provider is away; say so instead of repeating an old state
			}
			return ok(w, out)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return ok(w, rec.view())
	case "DELETE ":
		s.close(rec, "key "+k.ID)
		return ok(w, Map{"id": id, "object": "space", "deleted": true})
	case "POST exec":
		return s.exec(w, r, rec)
	case "POST pause", "POST resume":
		res, e := s.op(ctx, rec, what, nil, 30*time.Second)
		return s.status(w, rec, res, e)
	case "POST renew":
		b, e := s.g.readBodyLimit(w, r, 1<<10)
		if e != nil {
			return e
		}
		ttl, isNum := b["ttl_s"].(float64)
		if !isNum || ttl != float64(int(ttl)) || ttl < 60 || ttl > 30*86400 || len(b) != 1 {
			return badSpaceArg("ttl_s must be a whole number of seconds, at least 60")
		}
		if off := s.maxTTL(rec); off > 0 {
			ttl = min(ttl, float64(off))
		}
		res, e := s.op(ctx, rec, "renew", Map{"ttl_s": ttl}, 30*time.Second)
		return s.status(w, rec, res, e)
	case "POST snapshot":
		return s.snapshot(w, r, rec)
	case "POST preview":
		return s.startPreview(w, r, rec)
	case "GET logs":
		svc := q.Get("service")
		args := Map{}
		if svc != "" {
			if !composeNameRe.MatchString(svc) {
				return badSpaceArg("service must be a service of the space")
			}
			args["service"] = svc
		}
		res, e := s.op(ctx, rec, "logs", args, 30*time.Second)
		if e != nil {
			return e
		}
		text, _ := res["output"].(string)
		return ok(w, Map{"output": text, "truncated": res["truncated"] == true, "untrusted": true})
	case "GET files", "POST files":
		p, e := spaceArgPath(q.Get("path"), r.Method == http.MethodGet)
		if e != nil {
			return e
		}
		if r.Method == http.MethodPost {
			if _, e := s.op(ctx, rec, "mkdir", Map{"path": p}, 30*time.Second); e != nil {
				return e
			}
			return ok(w, Map{"path": p, "created": true})
		}
		res, e := s.op(ctx, rec, "ls", Map{"path": p}, 60*time.Second)
		if e != nil {
			return e
		}
		return ok(w, Map{"object": "list", "path": p, "data": spaceListing(res["entries"]), "truncated": res["truncated"] == true})
	case "GET file", "PUT file", "DELETE file":
		p, e := spaceArgPath(q.Get("path"), false)
		if e != nil {
			return e
		}
		switch r.Method {
		case http.MethodGet:
			return s.download(w, r, rec, p, path.Base(p), "application/octet-stream")
		case http.MethodDelete:
			if _, e := s.op(ctx, rec, "rm", Map{"path": p}, 60*time.Second); e != nil {
				return e
			}
			return ok(w, Map{"path": p, "deleted": true})
		}
		n, e := s.upload(w, r, rec, p, q.Get("executable") == "true")
		if e != nil {
			return e
		}
		return ok(w, Map{"path": p, "size": n})
	case "GET archive", "PUT archive":
		return s.archive(w, r, rec)
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// maxTTL is the longest life the space's provider offers now (0 when unknown).
func (s *spaceStore) maxTTL(rec *spaceRec) int {
	a := s.g.attach
	a.mu.Lock()
	defer a.mu.Unlock()
	if p := a.peers[rec.Peer]; p != nil && p.compose != nil && p.compose.Spaces != nil {
		return p.compose.Spaces.MaxTTLS
	}
	return 0
}

// status keeps a broker's status answer and sends the space.
func (s *spaceStore) status(w http.ResponseWriter, rec *spaceRec, res Map, e *apiErr) *apiErr {
	if e != nil {
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec.take(res)
	s.saveLocked()
	return ok(w, rec.view())
}

// spaceArgPath checks a path of a request: relative to /workspace, without "..". The broker checks it again.
func spaceArgPath(p string, rootOK bool) (string, *apiErr) {
	if p == "/workspace" || strings.HasPrefix(p, "/workspace/") {
		p = strings.TrimPrefix(p, "/workspace")
	}
	clean := strings.TrimPrefix(path.Clean("/"+p), "/")
	if clean == "" && !rootOK {
		return "", badSpaceArg("path must name something inside the space's folder")
	}
	if len(p) > 1024 || strings.ContainsFunc(p, func(c rune) bool { return c < 0x20 || c == 0x7f || c == 0xFFFD }) {
		return "", badSpaceArg("path must be at most 1024 ordinary characters")
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return "", badSpaceArg("path must not contain ..")
		}
	}
	if clean == "" {
		return "/workspace", nil
	}
	return clean, nil
}

// spaceListing keeps the checked fields of a folder listing.
func spaceListing(v any) []Map {
	out := []Map{}
	l, _ := v.([]any)
	for _, x := range l {
		m, _ := x.(Map)
		name, _ := m["name"].(string)
		typ, _ := m["type"].(string)
		if name == "" || len(name) > 1024 || !listHasStr([]string{"file", "folder", "link", "other"}, typ) || len(out) >= 1000 {
			continue
		}
		out = append(out, Map{"name": name, "type": typ, "size": clampNum(m["size"], 1<<50), "modified_at": clampNum(m["modified_at"], 1<<40)})
	}
	return out
}

// spaceExecFields are the fields of POST /v1/spaces/{id}/exec.
var spaceExecFields = map[string]bool{"argv": true, "command": true, "cwd": true, "env": true, "timeout_s": true, "service": true,
	"background": true, "vm": true}

// parseSpaceExec checks the body of an exec call and returns the command's arguments and its time limit in seconds.
func parseSpaceExec(b Map) (Map, int, *apiErr) {
	for f := range b {
		if !spaceExecFields[f] {
			return nil, 0, badSpaceArg("unknown field " + safeField(f))
		}
	}
	args := Map{}
	if c, isStr := b["command"].(string); isStr {
		// A line as a person types it. It runs in the space's own shell, which is the caller's to use as they like.
		if b["argv"] != nil || c == "" || len(c) > 64<<10 || strings.ContainsRune(c, 0) {
			return nil, 0, badSpaceArg("give either command (one line for the shell) or argv (a list)")
		}
		args["argv"] = []any{"/bin/sh", "-c", c}
	} else {
		l, isList := b["argv"].([]any)
		if !isList || len(l) == 0 || len(l) > 256 {
			return nil, 0, badSpaceArg("argv must be a list of 1 to 256 strings")
		}
		for _, x := range l {
			if v, isStr := x.(string); !isStr || strings.ContainsRune(v, 0) {
				return nil, 0, badSpaceArg("argv must be a list of strings")
			}
		}
		args["argv"] = l
	}
	secs := 60
	if v, has := b["timeout_s"]; has && v != nil {
		n, isNum := v.(float64)
		if !isNum || n != float64(int(n)) || n < 1 || n > spaceMaxExecS {
			return nil, 0, badSpaceArg("timeout_s must be a whole number from 1 to 1800")
		}
		secs = int(n)
	}
	args["timeout_s"] = float64(secs)
	if e := checkSpaceEnv(b["env"]); e != nil {
		return nil, 0, e
	}
	if v, _ := b["background"].(string); b["background"] != nil && !spaceJobRe.MatchString(v) {
		return nil, 0, badSpaceArg("background must be a short name for the job: letters, digits, _ and -")
	}
	if v, _ := b["service"].(string); b["service"] != nil && !composeNameRe.MatchString(v) {
		return nil, 0, badSpaceArg("service must be a service of the space")
	}
	for _, f := range []string{"env", "background", "service", "cwd", "vm"} {
		if b[f] != nil {
			args[f] = b[f]
		}
	}
	return args, secs, nil
}

// exec runs a command and answers with its output.
func (s *spaceStore) exec(w http.ResponseWriter, r *http.Request, rec *spaceRec) *apiErr {
	b, e := s.g.readBodyLimit(w, r, 256<<10)
	if e != nil {
		return e
	}
	args, secs, e := parseSpaceExec(b)
	if e != nil {
		return e
	}
	extendSpaceDeadline(w, time.Duration(secs)*time.Second+2*time.Minute)
	res, e := s.op(r.Context(), rec, "exec", args, time.Duration(secs)*time.Second+time.Minute)
	if e != nil {
		return e
	}
	return ok(w, spaceExecView(res))
}

// spaceExecView keeps the checked fields of a command's result.
func spaceExecView(res Map) Map {
	out := Map{"object": "space.exec", "untrusted": true}
	if res["started"] == true {
		out["started"] = true
		for _, k := range []string{"name", "log"} {
			if v, _ := res[k].(string); len(v) <= 100 {
				out[k] = v
			}
		}
		return out
	}
	text, _ := res["output"].(string)
	out["output"], out["truncated"], out["timed_out"] = text, res["truncated"] == true, res["timed_out"] == true
	if _, isNum := res["exit_code"].(float64); isNum {
		out["exit_code"] = int(clampNum(res["exit_code"], 255))
	}
	out["duration_ms"] = clampNum(res["duration_ms"], 1<<40)
	if vm, isMap := res["vm"].(Map); isMap {
		v := Map{"console": ".space/console.log"}
		if x, _ := vm["result"].(string); listHasStr([]string{"exit", "panic", "timeout", "no_boot", "unknown"}, x) {
			v["result"] = x
		}
		if _, isNum := vm["exit_code"].(float64); isNum {
			v["exit_code"] = int(clampNum(vm["exit_code"], 255))
		}
		out["vm"] = v
	}
	return out
}

// upload streams the request body into a file of the space, piece by piece, and returns its size.
//
// SECURITY: nothing is kept on the gateway's disk, one piece is in memory at a time, and the size is bounded by the
// space's own disk budget and spaceMaxUpload (CWE-400).
func (s *spaceStore) upload(w http.ResponseWriter, r *http.Request, rec *spaceRec, p string, executable bool) (int64, *apiErr) {
	limit := int64(spaceMaxUpload)
	s.mu.Lock()
	if rec.DiskMB > 0 {
		limit = min(limit, int64(rec.DiskMB)<<20)
	}
	s.mu.Unlock()
	if r.ContentLength > limit {
		return 0, newErr(413, "the file is larger than the space can hold", "too_large")
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	buf := make([]byte, spaceChunk)
	var total int64
	for first := true; ; first = false {
		// Each piece gets its own time, so a slow line works and a silent one does not hold the place.
		extendSpaceDeadline(w, 2*time.Minute)
		n, err := io.ReadFull(body, buf)
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return 0, newErr(413, "the file is larger than the space can hold", "too_large")
		}
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return 0, newErr(400, "the upload was cut off", "invalid_request")
		}
		if n > 0 || first {
			args := Map{"path": p, "data_b64": base64.StdEncoding.EncodeToString(buf[:n]), "append": !first}
			if executable && first {
				args["executable"] = true
			}
			if _, e := s.op(r.Context(), rec, "put", args, 60*time.Second); e != nil {
				return 0, e
			}
			total += int64(n)
		}
		if last {
			return total, nil
		}
	}
}

// download streams a file of the space.
// SECURITY: always an attachment with a neutral type, so a stranger's page never opens as a page of the gateway
// (CWE-79, CWE-434).
func (s *spaceStore) download(w http.ResponseWriter, r *http.Request, rec *spaceRec, p, name, typ string) *apiErr {
	var off int64
	for {
		res, e := s.op(r.Context(), rec, "get", Map{"path": p, "offset": float64(off), "length": float64(spaceChunk)}, 60*time.Second)
		var data []byte
		if e == nil {
			b64, _ := res["data_b64"].(string)
			var err error
			if data, err = base64.StdEncoding.DecodeString(b64); err != nil || len(data) > spaceChunk {
				e = newErr(502, "the provider gave an answer that is not valid", "node_error")
			}
		}
		if e != nil {
			if off == 0 {
				return e
			}
			panic(http.ErrAbortHandler) // the answer has begun: break it off, so nobody takes a part for the whole
		}
		if off == 0 {
			h := w.Header()
			h.Set("Content-Type", typ)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Content-Security-Policy", "sandbox")
			h.Set("Cache-Control", "no-store")
			h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		}
		extendSpaceDeadline(w, 2*time.Minute)
		if _, err := w.Write(data); err != nil {
			return nil
		}
		off += int64(len(data))
		if res["eof"] == true || len(data) == 0 {
			return nil
		}
	}
}

// archive puts a packed folder into the space, or fetches one.
//
// SECURITY: the archive is unpacked by the space's own tar or unzip, as the space's user: neither the gateway nor the
// provider's engine opens it, so a hostile archive can only harm the space it was sent to (CWE-22, CWE-409).
func (s *spaceStore) archive(w http.ResponseWriter, r *http.Request, rec *spaceRec) *apiErr {
	dir, e := spaceArgPath(r.URL.Query().Get("path"), true)
	if e != nil {
		return e
	}
	if dir == "/workspace" {
		dir = "."
	}
	tmp := ".space/transfer-" + randHex(8)
	run := func(argv ...any) *apiErr {
		extendSpaceDeadline(w, 12*time.Minute)
		res, e := s.op(r.Context(), rec, "exec", Map{"argv": argv, "timeout_s": 600.0}, 11*time.Minute)
		if e != nil {
			return e
		}
		if c, isNum := res["exit_code"].(float64); !isNum || c != 0 {
			return newErr(422, "the space could not pack or unpack the archive (is it complete, and has the image tar or unzip?)", "archive_failed")
		}
		return nil
	}
	defer func() {
		_, _ = s.op(context.WithoutCancel(r.Context()), rec, "rm", Map{"path": tmp}, 30*time.Second)
	}()
	if r.Method == http.MethodGet {
		// Names are arguments, never part of the script (CWE-78).
		if e := run("/bin/sh", "-c", `mkdir -p .space && tar -C "$1" --exclude=./.space -czf "$2" . || { [ $? = 1 ] && [ -s "$2" ]; }`, "sh", "./"+dir, tmp); e != nil {
			return e
		}
		name := "workspace.tar.gz"
		if dir != "." {
			name = path.Base(dir) + ".tar.gz"
		}
		return s.download(w, r, rec, tmp, name, "application/gzip")
	}
	format := r.URL.Query().Get("format")
	flag := map[string]string{"": "z", "tar.gz": "z", "tar": "", "zip": "zip"}
	how, known := flag[format]
	if !known {
		return badSpaceArg("format must be tar.gz, tar or zip")
	}
	n, e := s.upload(w, r, rec, tmp, false)
	if e != nil {
		return e
	}
	if how == "zip" {
		e = run("/bin/sh", "-c", `mkdir -p "$1" && unzip -q -o "$2" -d "$1"`, "sh", "./"+dir, tmp)
	} else {
		e = run("/bin/sh", "-c", `mkdir -p "$1" && tar -C "$1" -x"$3"f "$2"`, "sh", "./"+dir, tmp, how)
	}
	if e != nil {
		return e
	}
	return ok(w, Map{"path": dir, "unpacked": true, "size": n})
}

// snapshot saves the space's files on its provider.
func (s *spaceStore) snapshot(w http.ResponseWriter, r *http.Request, rec *spaceRec) *apiErr {
	b, e := s.g.readBodyLimit(w, r, 1<<10)
	if e != nil {
		return e
	}
	title, _ := b["title"].(string)
	if title == "" {
		title = rec.Title
	}
	if title != "" && !spaceTitleRe.MatchString(title) {
		return badSpaceArg("title must be 1 to 80 characters on one line")
	}
	id := "snap_" + randHex(16)
	extendSpaceDeadline(w, 6*time.Minute)
	res, e := s.op(r.Context(), rec, "snapshot", Map{"snapshot_id": id}, 5*time.Minute)
	if e != nil {
		return e
	}
	now := time.Now().Unix()
	sn := &spaceRec{ID: id, Owner: rec.Owner, Account: rec.Account, Peer: rec.Peer, Provider: rec.Provider, Kind: rec.Kind, Title: title,
		Source: rec.Source, State: "kept", Created: now, Size: int64(clampNum(res["size_bytes"], 1<<50)),
		Expires: min(max(int64(clampNum(res["expires_at"], 1<<40)), now), now+90*86400)}
	s.mu.Lock()
	s.Snaps[id] = sn
	s.saveLocked()
	s.mu.Unlock()
	return ok(w, Map{"id": id, "object": "space.snapshot", "kind": sn.Kind, "title": title, "size_bytes": sn.Size, "expires_at": sn.Expires})
}

// dropSnapshot removes a snapshot from its provider.
func (s *spaceStore) dropSnapshot(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	s.mu.Lock()
	sn := s.Snaps[id]
	s.mu.Unlock()
	if sn == nil || sn.Owner != k.ID {
		return newErr(404, "there is no such snapshot", "not_found")
	}
	s.mu.Lock()
	sn.origin, sn.need = runOrigin(k), s.g.Keys.TrustOf(k)
	s.mu.Unlock()
	body := Map{"space_id": "sp_" + strings.Repeat("0", 32), "op": "unsnap", "snapshot_id": id}
	if _, e := s.command(r.Context(), sn, "space_op", body, time.Minute); e != nil && e.status != 404 {
		return e
	}
	s.mu.Lock()
	delete(s.Snaps, id)
	s.saveLocked()
	s.mu.Unlock()
	return ok(w, Map{"id": id, "object": "space.snapshot", "deleted": true})
}
