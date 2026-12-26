package gateway

// embodied_commons.go -- the skill and atlas commons of the embodied P2P-AI network (rows EMB-40, EMB-41, EMB-42
// of docs/roadmap/EMBODIED-NETWORK-PLAN.md; feature page docs/features/embodied-commons.md). Opt-in:
// GATEWAY_EMBODIED_COMMONS=on (off by default; off = every route answers 404).
//
// Purpose: a NEXUS node that learned how an app's screens connect (screen atlas) and which routes work (skills)
// exports that as a signed pack (`nexus-embodb pack-export`, format nexus-embodb-pack-v1). Publishing it here lets
// every other node of the network fetch it and plan/replay in that app without exploring it first. Nodes report
// how often a pack's skills replayed and failed (counts only); good packs rise, and when many nodes see a pack fail
// right after an app update the commons lists an early warning so others switch to fallbacks first.
//
//	POST   /v1/embodied/packs                 {pack, app_version}             publish (201; 200 when already held)
//	GET    /v1/embodied/packs?app=&publisher=&intent=&limit=                  list summaries, best score first
//	GET    /v1/embodied/packs/{id}                                            one summary
//	GET    /v1/embodied/packs/{id}/pack[?segments=skills]                     the verified pack (optionally a subset)
//	DELETE /v1/embodied/packs/{id}                                            uploader or admin
//	POST   /v1/embodied/packs/{id}/replays    {app_version, ok, fail}         one vote per key and app version
//	                                          + {app, intent}                 about one intent only (embodied_gap_board.go)
//	GET    /v1/embodied/warnings?app=                                         app-update early warnings (k reporters)
//
// Inputs / trust boundaries: pack bytes and replay counts come from any key holder (untrusted). The pack's
// signature proves its publisher; nothing proves its routes are right. The commons stores and serves packs but
// NEVER decides trust for a node: `nexus-embodb pack-import` still imports only from keys its owner listed and
// checks every step against the live screen (plan rule ENW-R4).
//
// Security controls:
//   - Opt-in, deny by default (NIST CM-7): routes 404 unless GATEWAY_EMBODIED_COMMONS=on; every route needs a key.
//   - Authenticity and integrity (CWE-345, CWE-347, NIST SI-7): every pack passes embodiedpack.Parse (Ed25519 over
//     the exact head, canonical head, Merkle root, every segment's length and SHA-256) before it is stored, again
//     when it is loaded from disk, and the served copy is re-encoded from the verified values.
//   - Privacy (CWE-200, CWE-359, plan rule ENW-R3): packs carry structure only (no screen or typed text exists in
//     the format); replay reports are counts; reporter key ids are never shown; a warning needs at least k distinct
//     reporters (GATEWAY_EMBODIED_WARN_K, default 5, minimum 3).
//   - Vote integrity (CWE-294 replay, Sybil): one vote per key per pack and app version, the latest replaces the
//     earlier one (resending cannot inflate); in the score a key is one voice however many versions it reported on
//     (ENW-36); a key that uploaded any pack of a publisher key cannot vote on that publisher's packs; score is the
//     Wilson lower bound, so a handful of votes is worth little.
//   - Resource limits (CWE-400, CWE-770, plan rule ENW-R6): 8 MiB per pack, 32 packs per key, 2,048 packs and
//     512 MiB per gateway, 32 app versions and 4,096 votes per pack, one publish per key per 5 s, 120 votes per key
//     per hour; body read with a hard cap before parsing.
//   - Storage (CWE-732, CWE-367, CWE-636): with GATEWAY_EMBODIED_COMMONS_DIR the packs and the index are written
//     atomically and owner-only; an unreadable or tampered file stops start-up instead of starting empty.
//   - Logging (CWE-117, CWE-532, NIST AU-2/AU-3): key id, pack id, sizes and fixed words only; never pack content.
//   - Output (CWE-79): JSON only, nosniff (server.send); the pack download is application/json with
//     Content-Disposition: attachment.
//
// Dependencies: Go standard library; the node module's embodiedpack package (pack verifier, shared with nodes).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/api"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedpack"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/embodiedscope"
)

const (
	commonsMaxPackBytes  = 8 << 20   // per pack (the format allows 64 MiB; a commons serves many)
	commonsMaxPacksKey   = 32        // packs per uploader key
	commonsMaxPacks      = 2048      // packs per gateway
	commonsMaxTotalBytes = 512 << 20 // pack bytes per gateway
	commonsMaxVersions   = 32        // app versions voted on per pack
	commonsMaxVotesPack  = 4096      // votes per pack
	commonsMaxCount      = 1000      // ok / fail counts per report
	commonsVotesPerHour  = 120       // replay reports per key per hour
	commonsPublishGap    = 5 * time.Second
	commonsListMax       = 200
	commonsIndexFile     = "index.json"
	commonsMaxIndexBytes = 64 << 20
	commonsWilsonZ       = 1.96
)

var (
	commonsPathRe    = regexp.MustCompile(`^/v1/embodied/packs/(pk_[0-9a-f]{32})(/pack|/replays)?$`)
	commonsVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,39}$`)
	commonsAppRe     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
	commonsHex64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// embodiedCommonsOn reports whether the commons is switched on.
func (f FabricConfig) embodiedCommonsOn() bool { return f.EmbodiedCommons == "on" }

// isEmbodiedRoute delegates to internal/api.IsEmbodiedRoute (PRC-F-28c).
func isEmbodiedRoute(p string) bool { return api.IsEmbodiedRoute(p) }

// commonsPack is one stored pack. Uploader is a key id: shown only to that key and to admins.
type commonsPack struct {
	ID         string   `json:"id"`
	Publisher  string   `json:"publisher"`
	Apps       []string `json:"apps"`
	AppVersion string   `json:"app_version"`
	CreatedAt  int64    `json:"created_at"`
	Bytes      int      `json:"bytes"`
	Segments   []string `json:"segments"`
	Uploader   string   `json:"uploader"`
	AddedAt    int64    `json:"added_at"`
	// AppFPs are the v2 head's app version fingerprints (ENW-11), copied for listing and the fp filter.
	AppFPs []embodiedpack.AppFP `json:"app_fps,omitempty"`
	raw    []byte
	// cons are the pack's skills and recipes reduced to comparable step lists (ENW-3/EMB-45, embodied_consensus.go).
	cons []consItem
	// merkle is the head's Merkle root (join key of embodied_hub_bridge.go).
	merkle string
	// pairs counts the pack's skills per app and signed intent tag; badTags counts tagged skills that failed a check
	// (ENW-29, embodied_gap_board.go). Both come from derive and are never stored: the index on disk keeps its shape,
	// so an older gateway can still read it.
	pairs   map[skillPair]int
	badTags int
}

// commonsVote is one key's latest report for one pack and app version. ok is the vote: more successes than
// failures in that report.
type commonsVote struct {
	Pack    string `json:"pack"`
	Key     string `json:"key"`
	Version string `json:"version"`
	OK      bool   `json:"ok"`
}

type voteKey struct{ key, version string }

// embodiedCommons is the store. All fields are guarded by mu.
type embodiedCommons struct {
	mu         sync.Mutex
	dir        string
	warnK      int
	packs      map[string]*commonsPack
	votes      map[string]map[voteKey]bool
	totalBytes int
	// uploadersOf maps a publisher key to the key ids that uploaded its packs (self-vote block).
	uploadersOf map[string]map[string]bool
	lastPublish map[string]time.Time
	voteWindow  map[string][]time.Time
	// intentVotes are the replay reports that name an intent, per pack id (ENW-29, embodied_gap_board.go). Memory
	// only, like the gap reports they answer.
	intentVotes map[string]map[intentVoteKey]intentVote
	now         func() time.Time // clock; tests replace it
}

// newEmbodiedCommons opens the commons. dir "" keeps it in memory. Errors stop start-up (CWE-636).
func newEmbodiedCommons(dir string, warnK int) (*embodiedCommons, error) {
	c := &embodiedCommons{dir: dir, warnK: warnK, packs: map[string]*commonsPack{}, votes: map[string]map[voteKey]bool{},
		uploadersOf: map[string]map[string]bool{}, lastPublish: map[string]time.Time{}, voteWindow: map[string][]time.Time{},
		intentVotes: map[string]map[intentVoteKey]intentVote{}, now: time.Now}
	if dir == "" {
		return c, nil
	}
	// SECURITY: owner-only folder (CWE-732). MkdirAll's mode means nothing on Windows (the folder
	// inherits the drive's DACL, e.g. Authenticated Users: Modify, found by ENW-PC-1), so both folders
	// get a protected owner-only DACL, re-applied at every start to repair folders made by older builds.
	if err := os.MkdirAll(filepath.Join(dir, "packs"), 0o700); err != nil {
		return nil, err
	}
	for _, d := range []string{dir, filepath.Join(dir, "packs")} {
		if err := accounts.RestrictDir(d); err != nil {
			return nil, fmt.Errorf("embodied commons: make %s owner-only: %w", filepath.Base(d), err)
		}
	}
	return c, c.load()
}

// commonsIndex is the on-disk index (pack files live in packs/<id>.json).
type commonsIndex struct {
	Packs []*commonsPack `json:"packs"`
	Votes []commonsVote  `json:"votes"`
}

// load reads the index and re-verifies every pack file. Any mismatch is an error, never a silent drop. A pack that is
// intact but would be refused at publish today is left out with a log line; the index forgets it at its next change, and
// its file stays in packs/ for the operator.
func (c *embodiedCommons) load() error {
	b, err := commonsReadCapped(filepath.Join(c.dir, commonsIndexFile), commonsMaxIndexBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var ix commonsIndex
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ix); err != nil {
		return fmt.Errorf("embodied commons index unreadable")
	}
	if len(ix.Packs) > commonsMaxPacks {
		return fmt.Errorf("embodied commons index over the pack cap")
	}
	leftOut := map[string]bool{}
	for _, p := range ix.Packs {
		if p == nil || !commonsPathRe.MatchString("/v1/embodied/packs/"+p.ID) {
			return fmt.Errorf("embodied commons index has a bad pack id")
		}
		raw, err := commonsReadCapped(filepath.Join(c.dir, "packs", p.ID+".json"), commonsMaxPackBytes)
		if err != nil {
			return fmt.Errorf("embodied commons pack %s unreadable", p.ID)
		}
		// SECURITY: re-verify on load; a pack changed on disk stops start-up (NIST SI-7, CWE-345). The time check
		// uses the moment it was added, so a pack that was valid then stays valid.
		v, err := embodiedpack.Parse(raw, commonsMaxPackBytes, time.UnixMilli(p.AddedAt).Add(time.Minute))
		if err != nil || "pk_"+v.ID != p.ID || v.Publisher != p.Publisher {
			return fmt.Errorf("embodied commons pack %s failed verification", p.ID)
		}
		// SECURITY: an older gateway may have stored a pack under a weaker check, so what may be published decides again
		// what is offered (OWASP LLM06, ENW-12).
		if e := commonsStepsRefusal(v); e != nil {
			log.Printf("embodied commons: stored pack=%s is no longer offered (%s)", p.ID, e.code)
			leftOut[p.ID] = true
			continue
		}
		p.raw = raw
		p.derive(v)
		c.addLocked(p)
	}
	for _, v := range ix.Votes {
		if leftOut[v.Pack] {
			continue
		}
		if _, ok := c.packs[v.Pack]; !ok || !commonsVersionRe.MatchString(v.Version) {
			return fmt.Errorf("embodied commons index has a bad vote")
		}
		c.votesOf(v.Pack)[voteKey{v.Key, v.Version}] = v.OK
	}
	return nil
}

func commonsReadCapped(path string, max int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	// SECURITY: regular files only, never through a link (CWE-59); size checked before reading (CWE-400).
	if !st.Mode().IsRegular() || st.Size() > max {
		return nil, fmt.Errorf("not a regular file or too large")
	}
	return os.ReadFile(path)
}

func (c *embodiedCommons) votesOf(id string) map[voteKey]bool {
	m := c.votes[id]
	if m == nil {
		m = map[voteKey]bool{}
		c.votes[id] = m
	}
	return m
}

// derive fills the views of the pack's content that listings need from v, the same pack as just verified: consensus
// items (embodied_consensus.go), skills per app and intent (embodied_gap_board.go) and the head's Merkle root. It
// reads every skill, so a publish does it before taking the store's lock (CWE-400).
func (p *commonsPack) derive(v *embodiedpack.Verified) {
	p.cons = consensusItems(p, v)
	p.pairs, p.badTags = packSkillPairs(v)
	p.merkle = v.Head.MerkleRoot
}

// commonsStepsRefusal says why the skills or the screen map of the verified pack v may not be offered here, or nil when
// they may.
//
// SECURITY: ENW-12, a commons skill is replayed automatically by others and routes are planned from the map, so no step in
// either may target an irreversible action (send, pay, delete, credentials). What cannot be read fails closed (CWE-20,
// OWASP LLM06).
func commonsStepsRefusal(v *embodiedpack.Verified) *apiErr {
	if seg, has := v.Pack.Segments["skills"]; has {
		bad, err := embodiedpack.IrreversibleSkills(seg)
		if err != nil {
			return newErr(400, "the skills segment is not readable", "bad_pack")
		}
		if len(bad) > 0 {
			return newErr(400, "a skill has a step that targets an irreversible action (send, pay, delete, credentials); remove it from the pack", "irreversible_step")
		}
	}
	if seg, has := v.Pack.Segments["atlas"]; has {
		bad, err := embodiedpack.IrreversibleMapSteps(seg)
		if err != nil {
			return newErr(400, "the atlas segment is not readable", "bad_pack")
		}
		if bad > 0 {
			return newErr(400, "the screen map has a step that targets an irreversible action (send, pay, delete, credentials); remove it from the pack", "irreversible_step")
		}
	}
	return nil
}

func (c *embodiedCommons) addLocked(p *commonsPack) {
	c.packs[p.ID] = p
	c.totalBytes += len(p.raw)
	u := c.uploadersOf[p.Publisher]
	if u == nil {
		u = map[string]bool{}
		c.uploadersOf[p.Publisher] = u
	}
	u[p.Uploader] = true
}

// saveLocked writes the index atomically, owner-only (CWE-367, CWE-732). Memory mode: no-op.
func (c *embodiedCommons) saveLocked() error {
	if c.dir == "" {
		return nil
	}
	ix := commonsIndex{}
	ids := make([]string, 0, len(c.packs))
	for id := range c.packs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		ix.Packs = append(ix.Packs, c.packs[id])
		vk := make([]voteKey, 0, len(c.votes[id]))
		for k := range c.votes[id] {
			vk = append(vk, k)
		}
		sort.Slice(vk, func(i, j int) bool {
			if vk[i].key != vk[j].key {
				return vk[i].key < vk[j].key
			}
			return vk[i].version < vk[j].version
		})
		for _, k := range vk {
			ix.Votes = append(ix.Votes, commonsVote{Pack: id, Key: k.key, Version: k.version, OK: c.votes[id][k]})
		}
	}
	b, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(c.dir, commonsIndexFile), b)
}

// wilson is the lower bound of the Wilson score interval for s successes out of n (0 when n is 0).
func wilson(s, n int) float64 { return wilsonShare(float64(s), n) }

// wilsonShare is wilson for a sum of voices that need not be whole numbers.
func wilsonShare(s float64, n int) float64 {
	if n == 0 {
		return 0
	}
	z := commonsWilsonZ
	p := s / float64(n)
	fn := float64(n)
	lb := (p + z*z/(2*fn) - z*math.Sqrt(p*(1-p)/fn+z*z/(4*fn*fn))) / (1 + z*z/fn)
	return math.Round(math.Max(0, lb)*1000) / 1000
}

// scoreLocked returns pack p's score and how many keys reported on it. The score is the Wilson lower bound over the
// keys: each key is one voice, the share of the app versions it reported on where the pack worked.
//
// SECURITY: version labels are free text to a reporter. Until 2026-12-22 every label counted as a vote, so one key could
// name 32 versions and lift a pack from 0.21 to 0.89 alone (ENW-36, CWE-294).
func (c *embodiedCommons) scoreLocked(p *commonsPack) (score float64, reporters int) {
	type tally struct{ ok, all int }
	per := map[string]tally{}
	for vk, good := range c.votes[p.ID] {
		t := per[vk.key]
		t.all++
		if good {
			t.ok++
		}
		per[vk.key] = t
	}
	voices := 0.0
	for _, t := range per {
		voices += float64(t.ok) / float64(t.all)
	}
	return wilsonShare(voices, len(per)), len(per)
}

// weakestVersion returns the app version that gives way when a report on ver would make a pack's votes cover more than
// commonsMaxVersions versions, or "" when there is room. A key's weight is split evenly over the versions it reported
// on; the version with the least weight goes, then the lowest label.
//
// SECURITY: until 2026-12-22 the 33rd version was refused, so one key could fill the list with made-up labels and shut
// out every real version, and with it the app-update warning (ENW-36, CWE-770). Thirty made-up versions of one key
// weigh a thirtieth each and go before a version that a single other key reported on.
func weakestVersion(votes map[voteKey]bool, ver string) string {
	of := map[string]int{} // versions per key
	for vk := range votes {
		of[vk.key]++
	}
	weight := map[string]float64{}
	for vk := range votes {
		weight[vk.version] += 1 / float64(of[vk.key])
	}
	if _, known := weight[ver]; known || len(weight) < commonsMaxVersions {
		return ""
	}
	weakest := ""
	for v, w := range weight {
		if weakest == "" || w < weight[weakest] || (w == weight[weakest] && v < weakest) {
			weakest = v
		}
	}
	return weakest
}

// summaryLocked is the public view of a pack: counts only, never reporter ids; the uploader id only to that key
// or an admin (CWE-359).
func (c *embodiedCommons) summaryLocked(p *commonsPack, k *APIKey) Map {
	ok, fail := 0, 0
	score, reporters := c.scoreLocked(p)
	versions := map[string][2]int{}
	for vk, good := range c.votes[p.ID] {
		x := versions[vk.version]
		if good {
			ok++
			x[0]++
		} else {
			fail++
			x[1]++
		}
		versions[vk.version] = x
	}
	vs := []Map{}
	names := make([]string, 0, len(versions))
	for n := range versions {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool { return compareAppVersions(names[i], names[j]) < 0 })
	for _, n := range names {
		vs = append(vs, Map{"app_version": n, "ok_votes": versions[n][0], "fail_votes": versions[n][1]})
	}
	m := Map{
		"id": p.ID, "publisher": p.Publisher, "apps": p.Apps, "app_version": p.AppVersion, "created_at": p.CreatedAt,
		"bytes": p.Bytes, "segments": p.Segments, "added_at": p.AddedAt,
		"score": score, "reporters": reporters, "ok_votes": ok, "fail_votes": fail, "versions": vs,
		"warning": c.warningLocked(p) != nil,
	}
	if len(p.AppFPs) > 0 {
		m["app_fps"] = p.AppFPs
	}
	if rows := c.intentRowsLocked(p); len(rows) > 0 {
		m["intents"] = rows
	}
	if k != nil && (k.Role == "admin" || k.ID == p.Uploader) {
		m["mine"] = k.ID == p.Uploader
		if p.badTags > 0 {
			m["intents_refused"] = p.badTags // tells the publisher why a tagged skill does not count
		}
	}
	return m
}

// warningLocked returns the newest app version on which at least warnK distinct reporters voted, at least half of
// them failing, while the pack worked elsewhere (success votes on another version, or it was published for
// another version). nil when there is none.
func (c *embodiedCommons) warningLocked(p *commonsPack) Map {
	type tally struct{ ok, fail int }
	per := map[string]*tally{}
	for vk, good := range c.votes[p.ID] {
		t := per[vk.version]
		if t == nil {
			t = &tally{}
			per[vk.version] = t
		}
		if good {
			t.ok++
		} else {
			t.fail++
		}
	}
	var best Map
	for ver, t := range per {
		n := t.ok + t.fail
		// SECURITY: k-anonymity: no warning, and so no signal about any reporter, below warnK reporters (CWE-359).
		if n < c.warnK || t.fail*2 < n {
			continue
		}
		worked := ver != p.AppVersion
		var workedOn []string
		for v2, t2 := range per {
			if v2 != ver && t2.ok > 0 {
				worked = true
				workedOn = append(workedOn, v2)
			}
		}
		if !worked {
			continue
		}
		if ver != p.AppVersion {
			workedOn = append(workedOn, p.AppVersion)
		}
		sort.Slice(workedOn, func(i, j int) bool { return compareAppVersions(workedOn[i], workedOn[j]) < 0 })
		workedOn = slicesCompactStrings(workedOn)
		w := Map{"pack": p.ID, "apps": p.Apps, "app_version": ver, "reporters": n,
			"fail_share": math.Round(float64(t.fail)/float64(n)*1000) / 1000, "worked_on": workedOn}
		if best == nil || compareAppVersions(ver, best["app_version"].(string)) > 0 {
			best = w
		}
	}
	return best
}

func slicesCompactStrings(l []string) []string {
	out := l[:0]
	for i, s := range l {
		if i == 0 || s != l[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// handleEmbodied serves /v1/embodied/*.
func (g *Gateway) handleEmbodied(w http.ResponseWriter, r *http.Request, ip string) *apiErr {
	if !g.Cfg.Fabric.embodiedCommonsOn() || g.commons == nil {
		return newErr(404, "the embodied commons is not enabled on this gateway", "not_found")
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return e
	}
	p, m := r.URL.Path, r.Method
	if m != http.MethodGet {
		if e := g.enforce(k); e != nil {
			return e
		}
	}
	switch {
	case p == "/v1/embodied/packs" && m == http.MethodPost:
		return g.commonsPublish(w, r, k)
	case p == "/v1/embodied/packs" && m == http.MethodGet:
		return g.commonsList(w, r, k)
	case p == "/v1/embodied/warnings" && m == http.MethodGet:
		return g.commonsWarnings(w, r)
	case p == "/v1/embodied/consensus" && m == http.MethodGet:
		return g.commonsConsensus(w, r) // ENW-3, EMB-45 (embodied_consensus.go)
	case p == "/v1/embodied/hub" && m == http.MethodGet:
		return g.commonsHub(w, r, k) // ENW-21 (embodied_hub_bridge.go)
	case p == "/v1/embodied/gaps" && m == http.MethodPost && g.gaps != nil:
		return g.gapsReport(w, r, k) // ENW-7/ENW-8 (embodied_gaps.go)
	case p == "/v1/embodied/gaps" && m == http.MethodGet && g.gaps != nil:
		return g.gapsList(w, r)
	case p == "/v1/embodied/gaps/board" && m == http.MethodGet && g.gaps != nil:
		return g.commonsGapBoard(w, r) // ENW-29 (embodied_gap_board.go)
	}
	sm := commonsPathRe.FindStringSubmatch(p)
	if sm == nil {
		return newErr(404, "not found", "not_found")
	}
	id, sub := sm[1], sm[2]
	switch {
	case sub == "" && m == http.MethodGet:
		return g.commonsGet(w, k, id)
	case sub == "" && m == http.MethodDelete:
		return g.commonsDelete(w, k, id)
	case sub == "/pack" && m == http.MethodGet:
		return g.commonsDownload(w, r, id)
	case sub == "/replays" && m == http.MethodPost:
		return g.commonsReplay(w, r, k, id)
	}
	return newErr(405, "method not allowed", "method_not_allowed")
}

// commonsPublish handles POST /v1/embodied/packs {pack, app_version}.
func (g *Gateway) commonsPublish(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	// SECURITY: hard body cap before reading (CWE-400); the pack is inside a JSON wrapper, so allow framing.
	r.Body = http.MaxBytesReader(w, r.Body, commonsMaxPackBytes+64<<10)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return newErr(413, "pack too large", "too_large")
	}
	var in struct {
		Pack       json.RawMessage `json:"pack"`
		AppVersion string          `json:"app_version"`
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || len(in.Pack) == 0 {
		return newErr(400, "body must be {pack, app_version}", "invalid_request")
	}
	// SECURITY: allow-listed version label; it appears in listings and warnings (CWE-20).
	if !commonsVersionRe.MatchString(in.AppVersion) {
		return newErr(400, "app_version must be 1-40 letters, digits or ._+- starting with a letter or digit", "invalid_request")
	}
	now := g.commons.now()
	// SECURITY: full signature + Merkle verification before anything is stored (CWE-345, CWE-347, NIST SI-7).
	v, err := embodiedpack.Parse(in.Pack, commonsMaxPackBytes, now)
	if err != nil {
		return newErr(400, "the pack is malformed, tampered or too large", "bad_pack")
	}
	// SECURITY: v2 segment contents are served to strangers: recipes must carry no values and every voice-derived
	// item needs the speaker's signed, unexpired consent to share (EMB-45, ENW-14, EMB-47; CWE-359, NIST AC-3).
	if _, err := embodiedpack.CheckContent(v, now); err != nil {
		code := err.Error()
		if errors.Is(err, embodiedpack.ErrBad) {
			code = "bad_pack"
		}
		return newErr(400, "a v2 segment failed its content check ("+code+")", code)
	}
	// Store the canonical re-encoding of the verified values, never the caller's bytes.
	names := make([]string, 0, len(v.Pack.Segments))
	for n := range v.Pack.Segments {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return newErr(400, "a published pack must carry at least one segment", "bad_pack")
	}
	id := "pk_" + v.ID
	if e := commonsStepsRefusal(v); e != nil {
		// SECURITY: ids and a fixed word only (NIST AU-2, CWE-532).
		log.Printf("embodied commons: refused key=%s pack=%s (%s)", k.ID, id, e.code)
		return e
	}
	raw, err := v.Subset(names...)
	if err != nil {
		return newErr(400, "the pack is malformed", "bad_pack")
	}
	p := &commonsPack{ID: id, Publisher: v.Publisher, Apps: v.Head.Apps, AppVersion: in.AppVersion,
		CreatedAt: v.Head.CreatedAt, Bytes: len(raw), Segments: names, Uploader: k.ID, AddedAt: now.UnixMilli(), raw: raw,
		AppFPs: v.Head.AppFPs}
	p.derive(v)
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	if held, ok := c.packs[id]; ok {
		return ok200(w, c.summaryLocked(held, k))
	}
	// SECURITY: per-key rate and caps, per-gateway caps (CWE-400, CWE-770).
	if t, ok := c.lastPublish[k.ID]; ok && now.Sub(t) < commonsPublishGap {
		return newErr(429, "one publish per 5 seconds per key", "rate_limit_exceeded")
	}
	mine := 0
	for _, q := range c.packs {
		if q.Uploader == k.ID {
			mine++
		}
	}
	if mine >= commonsMaxPacksKey {
		return newErr(409, "this key already holds the most packs allowed (32); delete one first", "limit_reached")
	}
	if len(c.packs) >= commonsMaxPacks || c.totalBytes+len(raw) > commonsMaxTotalBytes {
		return newErr(507, "the commons on this gateway is full", "storage_full")
	}
	if c.dir != "" {
		if err := writeFileAtomic(filepath.Join(c.dir, "packs", id+".json"), raw); err != nil {
			return newErr(500, "could not store the pack", "internal_error")
		}
	}
	c.addLocked(p)
	c.lastPublish[k.ID] = now
	if err := c.saveLocked(); err != nil {
		log.Printf("embodied commons: index write failed")
	}
	// SECURITY: audit line with key id, pack id, size and fixed words only (NIST AU-3, CWE-532).
	log.Printf("embodied commons: publish key=%s pack=%s bytes=%d", k.ID, id, len(raw))
	send(w, 201, c.summaryLocked(p, k), nil)
	return nil
}

func ok200(w http.ResponseWriter, body any) *apiErr { send(w, 200, body, nil); return nil }

// commonsList handles GET /v1/embodied/packs?app=&publisher=&fp=&intent=&limit=. Best score first; with intent= the
// packs whose skills for that intent are best reported on come first (ENW-29).
func (g *Gateway) commonsList(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	q := r.URL.Query()
	app, pub, fp := q.Get("app"), strings.ToLower(q.Get("publisher")), q.Get("fp")
	// ENW-11: filter by an app version fingerprint value (64 hex or a package id).
	if fp != "" && !regexp.MustCompile(`^[A-Za-z0-9._+-]{1,128}$`).MatchString(fp) {
		return newErr(400, "bad fp", "invalid_request")
	}
	if app != "" && !commonsAppRe.MatchString(app) {
		return newErr(400, "bad app", "invalid_request")
	}
	if pub != "" && !commonsHex64Re.MatchString(pub) {
		return newErr(400, "publisher must be 64 hex characters", "invalid_request")
	}
	intent := q.Get("intent") // ENW-29: packs with a verified skill for this intent (in ?app=, when given)
	if intent != "" && !containsString(embodiedscope.Intents, intent) {
		return newErr(400, errBadIntentFilter, "invalid_request")
	}
	limit := commonsListMax
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > commonsListMax {
			return newErr(400, "limit must be 1-200", "invalid_request")
		}
		limit = n
	}
	links := g.hubPackLinks() // ENW-21: hub lock taken and released before the commons lock
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	type listed struct {
		row  Map
		said float64 // score of the asked intent, 0 without one
	}
	out := []listed{}
	for _, p := range c.packs {
		if pub != "" && p.Publisher != pub {
			continue
		}
		if app != "" && !containsString(p.Apps, app) {
			continue
		}
		if fp != "" && !packHasFP(p, fp) {
			continue
		}
		if intent != "" && !p.hasIntent(app, intent) {
			continue
		}
		row := c.summaryLocked(p, k)
		if ls := links[packKey(p.Publisher, p.merkle)]; len(ls) > 0 {
			hub := []Map{}
			for _, l := range ls[:min(len(ls), 8)] {
				hub = append(hub, l.view())
			}
			row["hub"] = hub // the community hub listings that carry this pack
		}
		l := listed{row: row}
		if intent != "" {
			l.said = c.intentScoreLocked(p, app, intent)
		}
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].said != out[j].said {
			return out[i].said > out[j].said
		}
		si, sj := out[i].row["score"].(float64), out[j].row["score"].(float64)
		if si != sj {
			return si > sj
		}
		return out[i].row["id"].(string) < out[j].row["id"].(string)
	})
	data := make([]Map, 0, min(len(out), limit))
	for _, l := range out[:min(len(out), limit)] {
		data = append(data, l.row)
	}
	return ok200(w, Map{"object": "list", "data": data})
}

func containsString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (g *Gateway) commonsGet(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.packs[id]
	if !ok {
		return newErr(404, "no such pack", "not_found")
	}
	return ok200(w, c.summaryLocked(p, k))
}

// commonsDownload handles GET /v1/embodied/packs/{id}/pack[?segments=a,b].
func (g *Gateway) commonsDownload(w http.ResponseWriter, r *http.Request, id string) *apiErr {
	c := g.commons
	c.mu.Lock()
	p, ok := c.packs[id]
	var raw []byte
	if ok {
		raw = p.raw
	}
	c.mu.Unlock()
	if !ok {
		return newErr(404, "no such pack", "not_found")
	}
	if s := r.URL.Query().Get("segments"); s != "" {
		var names []string
		for _, n := range strings.Split(s, ",") {
			if !containsString(embodiedpack.Segments, n) {
				return newErr(400, "segments must name atlas, recipes, skills, sounds or vocal", "invalid_request")
			}
			names = append(names, n)
		}
		v, err := embodiedpack.Parse(raw, commonsMaxPackBytes, time.Now().Add(24*time.Hour))
		if err != nil {
			return newErr(500, "stored pack failed verification", "internal_error")
		}
		if raw, err = v.Subset(names...); err != nil {
			return newErr(500, "could not build the subset", "internal_error")
		}
	}
	// SECURITY: a speaker's consent can expire after publish; voice-derived segments are then no longer served
	// (ENW-14, NIST AC-3). The rest of the pack still verifies because the head is unchanged.
	if v, err := embodiedpack.Parse(raw, commonsMaxPackBytes, time.Now().Add(24*time.Hour)); err == nil {
		if _, err := embodiedpack.CheckContent(v, time.Now()); err != nil {
			var keep []string
			for n := range v.Pack.Segments {
				if n != "sounds" && n != "vocal" {
					keep = append(keep, n)
				}
			}
			sort.Strings(keep)
			if raw, err = v.Subset(keep...); err != nil {
				return newErr(500, "could not build the subset", "internal_error")
			}
		}
	}
	send(w, 200, raw, map[string]string{"Content-Disposition": `attachment; filename="` + id + `.json"`})
	return nil
}

func (g *Gateway) commonsDelete(w http.ResponseWriter, k *APIKey, id string) *apiErr {
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.packs[id]
	// SECURITY: someone else's pack answers 404, not 403, so ids of others cannot be probed (CWE-639, CWE-204).
	if !ok || !(k.Role == "admin" || k.ID == p.Uploader) {
		return newErr(404, "no such pack", "not_found")
	}
	if c.dir != "" {
		if err := os.Remove(filepath.Join(c.dir, "packs", id+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return newErr(500, "could not delete the pack", "internal_error")
		}
	}
	delete(c.packs, id)
	delete(c.votes, id)
	delete(c.intentVotes, id)
	c.totalBytes -= len(p.raw)
	// Rebuild the uploader set of this publisher from what remains.
	u := map[string]bool{}
	for _, q := range c.packs {
		if q.Publisher == p.Publisher {
			u[q.Uploader] = true
		}
	}
	if len(u) == 0 {
		delete(c.uploadersOf, p.Publisher)
	} else {
		c.uploadersOf[p.Publisher] = u
	}
	if err := c.saveLocked(); err != nil {
		log.Printf("embodied commons: index write failed")
	}
	log.Printf("embodied commons: delete key=%s pack=%s", k.ID, id)
	return ok200(w, Map{"id": id, "deleted": true})
}

// commonsReplay handles POST /v1/embodied/packs/{id}/replays {app_version, ok, fail}. With {app, intent} beside them
// the report is about the pack's skills for that intent only (commonsIntentReplay) and leaves the pack's vote alone.
func (g *Gateway) commonsReplay(w http.ResponseWriter, r *http.Request, k *APIKey, id string) *apiErr {
	body, e := g.readBodyLimit(w, r, 4<<10)
	if e != nil {
		return e
	}
	for key := range body {
		if key != "app_version" && key != "ok" && key != "fail" && key != "app" && key != "intent" {
			return newErr(400, "unknown field "+strconv.Quote(key), "invalid_request")
		}
	}
	ver, _ := body["app_version"].(string)
	if !commonsVersionRe.MatchString(ver) {
		return newErr(400, "app_version must be 1-40 letters, digits or ._+-", "invalid_request")
	}
	okN, ok1 := wholeCount(body["ok"])
	failN, ok2 := wholeCount(body["fail"])
	// SECURITY: whole numbers in range only (CWE-20); an empty report says nothing.
	if !ok1 || !ok2 || okN+failN == 0 {
		return newErr(400, "ok and fail must be whole numbers 0-1000, not both 0", "invalid_request")
	}
	_, hasApp := body["app"]
	_, hasIntent := body["intent"]
	if hasApp || hasIntent {
		app, _ := body["app"].(string)
		intent, _ := body["intent"].(string)
		return g.commonsIntentReplay(w, k, id, ver, skillPair{app, intent}, okN > failN)
	}
	c := g.commons
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	p, e := c.votableLocked(id, k)
	if e != nil {
		return e
	}
	win, e := c.voteBudgetLocked(k.ID, now)
	if e != nil {
		return e
	}
	votes := c.votesOf(id)
	vk := voteKey{k.ID, ver}
	if _, had := votes[vk]; !had {
		if weak := weakestVersion(votes, ver); weak != "" {
			for x := range votes {
				if x.version == weak {
					delete(votes, x)
				}
			}
		}
		if len(votes) >= commonsMaxVotesPack {
			return newErr(507, "this pack holds the most votes allowed", "storage_full")
		}
	}
	// SECURITY: the latest report REPLACES this key's earlier one for this version (replay cannot inflate, CWE-294).
	votes[vk] = okN > failN
	c.voteWindow[k.ID] = append(win, now)
	if err := c.saveLocked(); err != nil {
		log.Printf("embodied commons: index write failed")
	}
	return ok200(w, c.summaryLocked(p, k))
}

// votableLocked returns the pack when key k may report replays of it.
//
// SECURITY: no votes on a publisher's packs from any key that uploaded that publisher's packs (Sybil/self-promotion).
func (c *embodiedCommons) votableLocked(id string, k *APIKey) (*commonsPack, *apiErr) {
	p, found := c.packs[id]
	if !found {
		return nil, newErr(404, "no such pack", "not_found")
	}
	if c.uploadersOf[p.Publisher][k.ID] {
		return nil, newErr(403, "a key cannot vote on packs of a publisher it uploads for", "forbidden")
	}
	return p, nil
}

// voteBudgetLocked returns the key's replay reports of the last hour, or 429 when its budget is used up. The caller
// stores the slice back with the new report's time once the report is accepted.
//
// SECURITY: per-key hourly vote budget, shared by pack reports and intent reports (CWE-770).
func (c *embodiedCommons) voteBudgetLocked(key string, now time.Time) ([]time.Time, *apiErr) {
	win := c.voteWindow[key][:0]
	for _, t := range c.voteWindow[key] {
		if now.Sub(t) < time.Hour {
			win = append(win, t)
		}
	}
	c.voteWindow[key] = win
	if len(win) >= commonsVotesPerHour {
		return nil, newErr(429, "at most 120 replay reports per key per hour", "rate_limit_exceeded")
	}
	return win, nil
}

func wholeCount(v any) (int, bool) {
	if v == nil {
		return 0, true
	}
	f, ok := v.(float64)
	if !ok || f < 0 || f > commonsMaxCount || f != math.Trunc(f) {
		return 0, false
	}
	return int(f), true
}

// commonsWarnings handles GET /v1/embodied/warnings?app=.
func (g *Gateway) commonsWarnings(w http.ResponseWriter, r *http.Request) *apiErr {
	app := r.URL.Query().Get("app")
	if app != "" && !commonsAppRe.MatchString(app) {
		return newErr(400, "bad app", "invalid_request")
	}
	c := g.commons
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []Map{}
	for _, p := range c.packs {
		if app != "" && !containsString(p.Apps, app) {
			continue
		}
		if w := c.warningLocked(p); w != nil {
			out = append(out, w)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["pack"].(string) < out[j]["pack"].(string) })
	return ok200(w, Map{"object": "list", "data": out, "min_reporters": c.warnK})
}
