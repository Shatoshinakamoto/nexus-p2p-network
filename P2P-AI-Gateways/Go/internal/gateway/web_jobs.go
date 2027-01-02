package gateway

// web_jobs.go -- web research through the web runners of peers: read a page, take fields out of it, list and read the pages
// of a site, watch a page or a search, and answer a question with sources (DSV-22 to DSV-26; docs/features/web-research.md).
//
//	POST   /v1/web/read                    {url, format, links, max_chars}       one page as Markdown, text or sections
//	POST   /v1/web/extract                 {url, model, schema}                  fields, each with its words on the page
//	POST   /v1/web/jobs                    {kind: map|crawl|watch|research, …}   starts longer work
//	GET    /v1/web/jobs                    the key's jobs
//	GET    /v1/web/jobs/{id}               one job; a watch lists its changes, a research its answer
//	GET    /v1/web/jobs/{id}/pages?after=  what a map or crawl has found so far
//	POST   /v1/web/jobs/{id}/stop          ends a job and keeps what it found
//	DELETE /v1/web/jobs/{id}               ends a job and deletes it
//
// How it works: this file never opens a connection to a website. Every page is a signed web_fetch command to an approved
// node (net_tools.go netCommand), whose web runner reaches the internet only through the volunteer's egress proxy. Jobs run
// here, one page after the other, and write what they find to a folder of the operator. web_jobs_run.go holds the work of
// each kind; the rules for sites, quotes and changes are in internal/webread.
//
// Inputs / trust boundaries: requests come from key holders (UNTRUSTED); pages, links and sitemaps come from the internet
// through a volunteer's computer (UNTRUSTED, and possibly written to steer a model); model answers are UNTRUSTED too.
//
// Security controls:
//   - Off by default (GATEWAY_WEB_JOBS), needs GATEWAY_NET_TOOLS; the key's permission is checked again for every page
//     (NIST AC-3, CM-7). Another key's job is "not found" (OWASP API1, CWE-639).
//   - Every address passes netCheckURL here and the runner's and the proxy's checks on the node (CWE-918).
//   - robots.txt is followed by everything that chooses pages itself (map, crawl, watch, research); one address that a
//     person names (read, extract) is read like a browser would. One pace for each site over all jobs and nodes, so that
//     many volunteers together do not overload a site (CWE-406).
//   - Pages for each key and day, pages for each job, jobs, bytes (of a job, a watch and all together) and time are bounded,
//     and free disk space is left (CWE-770, CWE-400).
//   - Text from the web is marked untrusted. A model that reads it gets no tools, and its answer counts only with words that
//     are on the page (OWASP LLM01, LLM09). Which pages are read is never decided by a page's text.
//   - Files are owner-only and named by a random id of a fixed form (CWE-22, CWE-732). Logs name ids and counts, never an
//     address or a question (CWE-532).
//
// Dependencies: Go standard library, internal/webread, and bucketstore for the free space of a disk.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/webread"
	"github.com/shatoshinakamoto/p2p-ai-nodes/go/bucketstore"
)

const (
	webKeyRunning  = 2 // running jobs of one key, and of all keys
	webAllRunning  = 32
	webKeyWatches  = 20
	webAllWatches  = 500
	webKeyFinished = 20 // finished jobs kept for one key: the oldest goes first
	webAllJobs     = 3000
	webKeep        = 7 * 24 * time.Hour
	webJobTime     = 2 * time.Hour
	webJobBytes    = 20 << 20
	webPageBytes   = 64 << 10 // text of one page in a job
	webAnswerBytes = 4 << 20  // one answer with pages
	webMaxHosts    = 5000     // sites whose pace and rules are remembered
	webRobotsKeep  = time.Hour
	webRobotsBytes = 500 << 10 // RFC 9309 2.5: read at least this much
	webBodyBytes   = 64 << 10
	webFetchTime   = 45 * time.Second
	webEvents      = 50
	webEventBytes  = 64 << 10           // one event of a watch as JSON
	webWatchBytes  = 128 << 10          // all events of a watch: the oldest go first
	webStoreBytes  = 5 << 30            // what the pages files of all jobs take together
	webKeepFree    = 5 << 30            // free space that the jobs leave on the disk
	webKeyBytes    = webStoreBytes / 16 // what the jobs of one key take together
	webMinWatch    = 15                 // minutes
	webMaxWatch    = 7 * 24 * 60
)

var (
	webJobIDRe   = regexp.MustCompile(`^wj_[0-9a-f]{16}$`)
	webJobPathRe = regexp.MustCompile(`^/v1/web/jobs/(wj_[0-9a-f]{16})(?:/(pages|stop))?$`)
)

// webJobReq is a request for a job. Fields that a kind does not use are refused, so that a mistake is not silent.
type webJobReq struct {
	Kind     string   `json:"kind"`
	URL      string   `json:"url,omitempty"`              // map, crawl, watch
	MaxPages int      `json:"max_pages,omitempty"`        // map, crawl, research
	MaxURLs  int      `json:"max_urls,omitempty"`         // map
	MaxDepth int      `json:"max_depth,omitempty"`        // crawl: clicks away from the first page
	Include  []string `json:"include,omitempty"`          // map, crawl: beginnings of paths
	Exclude  []string `json:"exclude,omitempty"`          // map, crawl
	Sitemap  bool     `json:"sitemap,omitempty"`          // crawl: also start from the site's own list of pages
	Query    string   `json:"query,omitempty"`            // watch: a search instead of a page
	Every    int      `json:"interval_minutes,omitempty"` // watch
	Days     int      `json:"days,omitempty"`             // watch: ends after so many days
	Question string   `json:"question,omitempty"`         // research
	Queries  []string `json:"queries,omitempty"`          // research: instead of the model's own
	Model    string   `json:"model,omitempty"`            // research
}

// webEvent is one thing a watch saw.
type webEvent struct {
	At     int64           `json:"at"`
	Kind   string          `json:"kind"` // first, changed, failed, back
	Reason string          `json:"reason,omitempty"`
	Change *webread.Change `json:"change,omitempty"`
}

// webJob is one job. Its fields are guarded by webJobs.mu, except Req, ID, Key and Need, which never change.
type webJob struct {
	ID       string      `json:"id"`
	Key      string      `json:"key"`
	Need     Trust       `json:"need"`
	Req      webJobReq   `json:"request"`
	State    string      `json:"state"` // running, watching, done, stopped, failed
	Error    string      `json:"error,omitempty"`
	Created  int64       `json:"created_at"`
	Updated  int64       `json:"updated_at"`
	Pages    int         `json:"pages"`   // entries in the pages file
	Fetched  int         `json:"fetched"` // addresses asked for
	Failed   int         `json:"failed"`  // of these, without a usable page
	Robots   int         `json:"robots"`  // left out because the site asks for it
	Bytes    int64       `json:"bytes"`
	Tokens   int         `json:"tokens,omitempty"`
	Limit    string      `json:"limit,omitempty"` // why a finished job is not complete
	Result   *webFinding `json:"result,omitempty"`
	Next     int64       `json:"next_at,omitempty"`
	Ends     int64       `json:"ends_at,omitempty"`
	LastFail string      `json:"last_fail,omitempty"`
	Events   []webEvent  `json:"events,omitempty"`

	cancel context.CancelFunc
	busy   bool // a watch that is being looked at
}

// webJobs is the service.
type webJobs struct {
	g      *Gateway
	dir    string
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	looks  chan struct{} // watches looked at together
	tick   time.Duration

	saveMu sync.Mutex // one writer of job files; taken before mu
	mu     sync.Mutex
	jobs   map[string]*webJob
	sites  map[string]*webSite
	day    string
	used   map[string]int // pages of each key today (UTC)
	stored int64          // bytes of all pages files

	storedBy           map[string]int64 // of stored, for each key
	maxStore, keepFree int64            // webStoreBytes and webKeepFree; tests change them
	maxKey             int64            // webKeyBytes; tests change it
	free               func(dir string) int64
}

// webSite is what is remembered about a host.
type webSite struct {
	next   time.Time // the first moment for another request
	robots *webread.Robots
	until  time.Time
}

// validWebJobsConfig checks the GATEWAY_WEB_* settings.
func validWebJobsConfig(c *Config) error {
	if !c.WebJobs {
		return nil
	}
	switch {
	case c.NetTools == "off":
		return errors.New("GATEWAY_WEB_JOBS=true needs GATEWAY_NET_TOOLS (admin or all): pages are read by nodes with a web runner")
	case !filepath.IsAbs(c.WebJobsDir):
		return errors.New("GATEWAY_WEB_JOBS=true needs GATEWAY_WEB_JOBS_DIR, the full path of a folder of its own")
	case c.RedisURL != "":
		// SECURITY: replicas would not share the pace of a site or the counts of a key, so this fails closed (CWE-636).
		return errors.New("GATEWAY_WEB_JOBS works on one gateway only; it cannot be used with GATEWAY_REDIS_URL")
	case c.WebJobsMaxPages < 1 || c.WebJobsMaxPages > 1000:
		return errors.New("GATEWAY_WEB_JOBS_MAX_PAGES must be 1-1000")
	case c.WebPagesPerDay < 1 || c.WebPagesPerDay > 1_000_000:
		return errors.New("GATEWAY_WEB_PAGES_PER_DAY must be 1-1000000")
	case c.WebSitePaceMS < 200 || c.WebSitePaceMS > 60_000:
		return errors.New("GATEWAY_WEB_SITE_PACE_MS must be 200-60000")
	}
	return nil
}

// initWebJobs reads the folder. Work that ran when the gateway stopped is marked failed; watches go on. A damaged job file
// is left out and named in the log; it holds nothing that a right depends on.
func (g *Gateway) initWebJobs() error {
	dir := g.Cfg.WebJobsDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	s := &webJobs{g: g, dir: dir, jobs: map[string]*webJob{}, sites: map[string]*webSite{}, used: map[string]int{}, looks: make(chan struct{}, 4), tick: 15 * time.Second,
		maxStore: webStoreBytes, keepFree: webKeepFree, maxKey: webKeyBytes, storedBy: map[string]int64{}, free: bucketstore.DiskFree}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	names, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, n := range names {
		id, isJob := strings.CutSuffix(n.Name(), ".json")
		if !isJob || !webJobIDRe.MatchString(id) || len(s.jobs) >= webAllJobs {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, n.Name())) // #nosec G304 -- the operator's folder and a checked name
		var j webJob
		if err != nil || json.Unmarshal(b, &j) != nil || j.ID != id || j.Key == "" {
			log.Printf("web jobs: the file of %s cannot be read and is left out", id)
			continue
		}
		if st, err := os.Stat(s.file(id, "pages")); err == nil {
			j.Bytes = st.Size() // the file may have more than the last saved count
		}
		s.count(j.Key, j.Bytes)
		s.jobs[id] = &j
		if j.State == "running" {
			j.State, j.Error, j.Updated = "failed", "gateway_restart", time.Now().Unix()
			s.save(&j)
		}
	}
	for _, n := range names { // parts without a job: a crash between two steps
		if id, _, _ := strings.Cut(n.Name(), "."); webJobIDRe.MatchString(id) && s.jobs[id] == nil && !strings.HasSuffix(n.Name(), ".json") {
			_ = os.Remove(filepath.Join(dir, n.Name()))
		}
	}
	g.web = s
	s.wg.Add(1)
	go s.clock()
	log.Printf("web jobs on (jobs=%d)", len(s.jobs))
	return nil
}

// close stops all work and waits for it.
func (s *webJobs) close() {
	s.mu.Lock()
	s.cancel() // under the lock of place, so that no job starts after the wait began
	s.mu.Unlock()
	s.wg.Wait()
}

// clock starts watches that are due and deletes what is too old.
func (s *webJobs) clock() {
	defer s.wg.Done()
	t := time.NewTicker(s.tick)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		s.step(time.Now())
	}
}

// step is one tick of the clock.
func (s *webJobs) step(now time.Time) {
	var due []*webJob
	var old []string
	s.mu.Lock()
	for id, j := range s.jobs {
		switch {
		case s.g.Keys.lookup(j.Key) == nil: // the key was deleted: its data goes with it
			old = append(old, id)
		case j.State == "watching" && !j.busy && j.Next <= now.Unix():
			due = append(due, j)
		case j.State != "watching" && j.State != "running" && now.Sub(time.Unix(j.Updated, 0)) > webKeep:
			old = append(old, id)
		}
	}
	s.mu.Unlock()
	for _, id := range old {
		s.remove(id)
	}
	for _, j := range due {
		select {
		case s.looks <- struct{}{}:
		default:
			return // the others wait for the next tick
		}
		s.mu.Lock()
		ctx, cancel := context.WithTimeout(s.ctx, 5*time.Minute)
		j.busy, j.cancel = true, cancel
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.looks }()
			defer cancel()
			s.look(ctx, j)
		}()
	}
}

// save writes a job's file, unless the job was deleted.
func (s *webJobs) save(j *webJob) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	here := s.jobs[j.ID] == j
	b, err := json.Marshal(j)
	s.mu.Unlock()
	if !here {
		return
	}
	if err == nil {
		err = writeFileAtomic(s.file(j.ID, "json"), b)
	}
	if err != nil {
		log.Printf("web jobs: job %s could not be saved: %v", j.ID, err)
	}
}

// file is the path of a part of a job. id has the form of webJobIDRe (CWE-22).
func (s *webJobs) file(id, part string) string { return filepath.Join(s.dir, id+"."+part) }

// remove ends a job and deletes its files.
func (s *webJobs) remove(id string) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	j := s.jobs[id]
	delete(s.jobs, id)
	if j != nil {
		s.count(j.Key, -j.Bytes)
		if j.cancel != nil {
			j.cancel()
		}
	}
	s.mu.Unlock()
	for _, part := range []string{"json", "pages", "text"} {
		_ = os.Remove(s.file(id, part))
	}
}

// webCaller is who a page is read for.
type webCaller struct {
	key  string
	need Trust
}

// webPage is a page as a node reported it, checked by netResultView.
type webPage struct {
	URL, Type, Title, Text, Format, RedirectTo string
	Status                                     int
	Cut                                        bool
	Links                                      []webLink
	Err, Reason                                string // set when there is no page
}

type webLink struct {
	URL  string `json:"url"`
	Text string `json:"text"`
}

// fine says whether the page can be used.
func (p *webPage) fine() bool { return p.Err == "" && p.Status < 400 && p.Text != "" }

// problem is a word for why it cannot.
func (p *webPage) problem() string {
	switch {
	case p.Err != "":
		return p.Err
	case p.Status >= 400:
		return "http_" + strconv.Itoa(p.Status)
	case p.RedirectTo != "":
		return "other_site"
	}
	return "empty"
}

// page has a node read one address. links is the most links to return, chars the most text. wait is how long the call may
// wait for the site's turn.
//
// Security: the key is looked up again for each page, so a deleted key or a lost permission ends running work (NIST AC-3).
func (s *webJobs) page(ctx context.Context, c webCaller, addr, format string, links, chars int, wait time.Duration) (*webPage, *apiErr) {
	addr, host, e := netCheckURL(addr)
	if e != nil {
		return nil, e
	}
	k := s.g.Keys.lookup(c.key)
	if k == nil || !s.g.netAllowed(k) {
		return nil, errNetNotAllowed()
	}
	if e := s.turn(ctx, c.key, host, wait); e != nil {
		return nil, e
	}
	call := &toolCall{ctx: ctx, pr: &Project{}, keyID: k.ID, key: k, need: c.need, tool: webFetchTool, timeout: webFetchTime, maxLinks: links}
	body := Map{"request_id": "wf_" + randHex(8), "url": addr, "links": links > 0, "origin": runOrigin(k)}
	if links > netMaxLinks {
		body["max_links"] = links
	}
	if format == "markdown" {
		body["format"] = format
	}
	res, node, e := s.g.attach.netCommand(call, "web_fetch", body, webFetchTime)
	if e != nil {
		return nil, e
	}
	view, e := netResultView(res, call, node, links > 0, chars)
	if e != nil {
		return nil, e
	}
	m, _ := view["structured"].(Map)
	if em, isErr := m["error"].(Map); isErr {
		p := &webPage{URL: addr}
		p.Err, _ = em["code"].(string)
		p.Reason, _ = em["reason"].(string)
		return p, nil
	}
	str := func(k string) string { v, _ := m[k].(string); return v }
	p := &webPage{URL: str("url"), Type: str("content_type"), Title: str("title"), Text: str("text"), Format: "text", RedirectTo: str("redirect_to")}
	p.Status, _ = m["status"].(int)
	p.Cut, _ = m["truncated"].(bool)
	if str("format") == "markdown" {
		p.Format = "markdown"
	}
	if p.URL == "" {
		p.URL = addr
	}
	list, _ := m["links"].([]any)
	for _, x := range list {
		l, _ := x.(Map)
		href, _ := l["url"].(string)
		label, _ := l["text"].(string)
		p.Links = append(p.Links, webLink{href, label})
	}
	return p, nil
}

// turn counts a page for the key and waits until the site may be asked again.
func (s *webJobs) turn(ctx context.Context, key, host string, wait time.Duration) *apiErr {
	now := time.Now()
	s.mu.Lock()
	if d := now.UTC().Format(time.DateOnly); d != s.day {
		s.day = d
		clear(s.used)
	}
	if s.used[key] >= s.g.Cfg.WebPagesPerDay {
		s.mu.Unlock()
		e := newErr(429, "this key has read its web pages for today", "web_day_limit")
		e.retry = 3600
		return e
	}
	st := s.siteLocked(host, now)
	pace := time.Duration(s.g.Cfg.WebSitePaceMS) * time.Millisecond
	if st.robots != nil {
		pace = max(pace, st.robots.Delay)
	}
	at := st.next
	if at.Before(now) {
		at = now
	}
	if at.Sub(now) > wait {
		s.mu.Unlock()
		e := newErr(429, "many pages of this site are being read already; retry shortly", "site_busy")
		e.retry = at.Sub(now).Seconds()
		return e
	}
	st.next = at.Add(pace) // the turn is taken before the wait, so that nobody else gets the same one (CWE-362)
	s.used[key]++
	s.mu.Unlock()
	if !webSleep(ctx, at.Sub(now)) {
		return errStopped()
	}
	return nil
}

// siteLocked returns the entry of a host. Caller holds mu.
func (s *webJobs) siteLocked(host string, now time.Time) *webSite {
	st := s.sites[host]
	if st == nil {
		if len(s.sites) >= webMaxHosts {
			for h, x := range s.sites {
				if x.next.Before(now) && (len(s.sites) >= webMaxHosts || x.until.Before(now)) {
					delete(s.sites, h) // its rules are read again when needed
				}
			}
		}
		st = &webSite{}
		s.sites[host] = st
	}
	return st
}

// webSleep waits; false when ctx ended first.
func webSleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// patient calls page again when a node is busy or went away.
func (s *webJobs) patient(ctx context.Context, c webCaller, addr, format string, links, chars int) (*webPage, *apiErr) {
	for try := 0; ; try++ {
		p, e := s.page(ctx, c, addr, format, links, chars, webJobTime)
		if e == nil || try == 5 || !slices.Contains([]string{"busy", "unavailable", "timeout", "concurrency_limit", "overloaded", "no_eligible_node", "net_unavailable"}, e.code) {
			return p, e
		}
		if !webSleep(ctx, time.Duration(2<<try)*time.Second) {
			return nil, errStopped()
		}
	}
}

// robots returns the rules of the site of origin ("https://host"), read at most once an hour.
func (s *webJobs) robots(ctx context.Context, c webCaller, origin, host string) (*webread.Robots, *apiErr) {
	s.mu.Lock()
	if st := s.sites[host]; st != nil && st.robots != nil && time.Now().Before(st.until) {
		defer s.mu.Unlock()
		return st.robots, nil
	}
	s.mu.Unlock()
	addr := origin + "/robots.txt"
	r := webread.DenyAll // RFC 9309 2.3.1.4: rules that cannot be read forbid everything
	for range 3 {
		p, e := s.patient(ctx, c, addr, "text", 0, webRobotsBytes)
		if e != nil {
			return nil, e
		}
		if p.RedirectTo != "" { // for example from example.com to www.example.com
			addr = p.RedirectTo
			continue
		}
		switch {
		case p.Err != "" || p.Status >= 500:
		case p.Status >= 400:
			r = webread.AllowAll // 2.3.1.3: a site without rules
		default:
			r = webread.ParseRobots(p.Text, webAgent)
		}
		break
	}
	s.mu.Lock()
	st := s.siteLocked(host, time.Now())
	st.robots, st.until = r, time.Now().Add(webRobotsKeep)
	s.mu.Unlock()
	return r, nil
}

// webAgent is the product name of the web runner's User-Agent (P2P-AI-Nodes internal/webrunner).
const webAgent = "p2p-ai-web-fetch"

// webBody reads a small body with known fields only (CWE-20).
func webBody(w http.ResponseWriter, r *http.Request, into any) *apiErr {
	b, e := readRawBody(w, r, webBodyBytes)
	if e != nil {
		return e
	}
	if strictJSON(b, into) != nil {
		return newErr(400, "the body is not valid JSON with the fields of docs/features/web-research.md", "invalid_request")
	}
	return nil
}

// webRoute serves /v1/web/….
func (g *Gateway) webRoute(w http.ResponseWriter, r *http.Request, ip string) (bool, *apiErr) {
	p := r.URL.Path
	if p != "/v1/web/read" && p != "/v1/web/extract" && p != "/v1/web/jobs" && !strings.HasPrefix(p, "/v1/web/jobs/") {
		return false, nil
	}
	k, e := g.auth(ip, r, false)
	if e != nil {
		return true, e
	}
	if g.web == nil {
		return true, newErr(404, "web research is off on this gateway (GATEWAY_WEB_JOBS)", "web_jobs_off")
	}
	if !g.netAllowed(k) {
		return true, errNetNotAllowed()
	}
	s := g.web
	method := func(m string) *apiErr {
		if r.Method != m {
			return newErr(405, "method not allowed", "method_not_allowed")
		}
		return nil
	}
	switch p {
	case "/v1/web/read":
		if e = method(http.MethodPost); e == nil {
			e = s.readRoute(w, r, k)
		}
		return true, e
	case "/v1/web/extract":
		if e = method(http.MethodPost); e == nil {
			e = s.extractRoute(w, r, k)
		}
		return true, e
	case "/v1/web/jobs":
		if r.Method == http.MethodGet {
			return true, ok(w, Map{"object": "list", "data": s.list(k.ID)})
		}
		if e = method(http.MethodPost); e == nil {
			e = s.startRoute(w, r, k)
		}
		return true, e
	}
	m := webJobPathRe.FindStringSubmatch(p)
	var j *webJob
	if m != nil {
		s.mu.Lock()
		j = s.jobs[m[1]]
		s.mu.Unlock()
	}
	if j == nil || j.Key != k.ID { // SECURITY: another key's job is "not found" (OWASP API1, CWE-639)
		return true, newErr(404, "web job not found", "not_found")
	}
	switch {
	case m[2] == "" && r.Method == http.MethodGet:
		return true, ok(w, s.view(j, true))
	case m[2] == "" && r.Method == http.MethodDelete:
		s.remove(j.ID)
		w.WriteHeader(http.StatusNoContent)
		return true, nil
	case m[2] == "stop" && r.Method == http.MethodPost:
		s.mu.Lock()
		if j.cancel != nil {
			j.cancel()
		}
		if j.State == "running" || j.State == "watching" {
			j.State, j.Updated, j.Next = "stopped", time.Now().Unix(), 0
		}
		s.mu.Unlock()
		s.save(j)
		return true, ok(w, s.view(j, true))
	case m[2] == "pages" && r.Method == http.MethodGet:
		return true, s.pagesRoute(w, r, j)
	}
	return true, newErr(405, "method not allowed", "method_not_allowed")
}

// view is a job for its owner.
func (s *webJobs) view(j *webJob, full bool) Map {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := Map{"object": "web.job", "id": j.ID, "kind": j.Req.Kind, "state": j.State, "created_at": j.Created, "updated_at": j.Updated,
		"pages": j.Pages, "fetched": j.Fetched, "failed": j.Failed, "left_out_by_robots": j.Robots, "bytes": j.Bytes, "untrusted": true}
	if j.Error != "" {
		m["error"] = Map{"code": j.Error}
	}
	if j.Limit != "" {
		m["limit"] = j.Limit
	}
	if j.Tokens > 0 {
		m["tokens"] = j.Tokens
	}
	if j.Req.Kind == "watch" {
		m["next_at"], m["ends_at"], m["changes"] = j.Next, j.Ends, len(j.Events)
	}
	if full {
		m["request"] = j.Req
		if j.Result != nil {
			m["result"] = j.Result
		}
		if j.Req.Kind == "watch" {
			m["events"] = slices.Clone(j.Events)
		}
	}
	return m
}

// list is the key's jobs, newest first.
func (s *webJobs) list(key string) []Map {
	s.mu.Lock()
	var mine []*webJob
	for _, j := range s.jobs {
		if j.Key == key {
			mine = append(mine, j)
		}
	}
	s.mu.Unlock()
	slices.SortFunc(mine, func(a, b *webJob) int {
		if a.Created != b.Created {
			return int(b.Created - a.Created)
		}
		return strings.Compare(a.ID, b.ID)
	})
	out := []Map{}
	for _, j := range mine {
		out = append(out, s.view(j, false))
	}
	return out
}

// pagesRoute sends entries of the pages file from number after on, at most 100 and at most webAnswerBytes.
func (s *webJobs) pagesRoute(w http.ResponseWriter, r *http.Request, j *webJob) *apiErr {
	after := 0
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return newErr(400, "after must be the number of pages that you have already", "invalid_request")
		}
		after = n
	}
	s.mu.Lock()
	total, state := j.Pages, j.State
	s.mu.Unlock()
	data, n, size := []json.RawMessage{}, 0, 0
	f, err := os.Open(s.file(j.ID, "pages"))
	if err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<20)
		for n < total && len(data) < 100 && size < webAnswerBytes && sc.Scan() { // total: a line that is being written is not read
			if n++; n > after && json.Valid(sc.Bytes()) {
				data = append(data, bytes.Clone(sc.Bytes()))
				size += len(sc.Bytes())
			}
		}
	}
	next := max(after, n)
	return ok(w, Map{"object": "list", "data": data, "next": next, "more": next < total || state == "running", "untrusted": true, "notice": netNotice})
}

// count adds n (also below zero) to what the jobs of key take. Caller holds mu.
func (s *webJobs) count(key string, n int64) {
	s.stored += n
	if s.storedBy[key] += n; s.storedBy[key] == 0 {
		delete(s.storedBy, key)
	}
}

// full says whether there is no room for n more bytes of the jobs of key. Caller holds mu.
//
// SECURITY: many jobs of many keys together must not fill the operator's disk (CWE-770, NIST SC-5). When the free space
// cannot be read, there is none. One key has a sixteenth of the space, so that a few keys cannot keep it from the others.
func (s *webJobs) full(key string, n int64) bool {
	return s.storedBy[key]+n > s.maxKey || s.stored+n > s.maxStore || s.free(s.dir) < s.keepFree+n
}

// add appends an entry to the job's pages. false: the job or the disk is full.
func (s *webJobs) add(j *webJob, entry any) bool {
	b, err := json.Marshal(entry)
	if err != nil {
		return false
	}
	size, why := int64(len(b))+1, ""
	s.mu.Lock()
	switch {
	case j.Bytes+size > webJobBytes || s.jobs[j.ID] != j:
		why = "size"
	case s.full(j.Key, size):
		why = "storage"
	default:
		s.count(j.Key, size) // before the write, so that jobs that write together count each other (CWE-362)
	}
	s.mu.Unlock()
	if why != "" {
		s.limit(j, why)
		return false
	}
	f, err := os.OpenFile(s.file(j.ID, "pages"), os.O_APPEND|os.O_WRONLY, 0) // made at the start, owner-only
	if err == nil {
		_, err = f.Write(append(b, '\n')) // one write, one line; only this job's worker writes here
		err = errors.Join(err, f.Close())
	}
	if err != nil {
		s.mu.Lock()
		s.count(j.Key, -size)
		s.mu.Unlock()
		log.Printf("web jobs: job %s cannot write: %v", j.ID, err)
		s.limit(j, "storage")
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs[j.ID] != j { // deleted in the meantime, with what it had until then
		s.count(j.Key, -size)
		return false
	}
	j.Pages, j.Bytes, j.Updated = j.Pages+1, j.Bytes+size, time.Now().Unix()
	return true
}

// limit notes why a job ends early.
func (s *webJobs) limit(j *webJob, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j.Limit == "" {
		j.Limit = why
	}
}

// createPages makes the empty pages file, owner-only on every system (CWE-732).
func (s *webJobs) createPages(id string) error {
	f, err := accounts.CreatePrivateTemp(s.dir, id+".pages.*.tmp")
	if err != nil {
		return err
	}
	err = f.Close()
	if err == nil {
		err = os.Rename(f.Name(), s.file(id, "pages"))
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// check fills in the defaults of a request and refuses what does not fit its kind.
func (q *webJobReq) check(g *Gateway) *apiErr {
	bad := func(msg string) *apiErr { return newErr(400, msg, "invalid_request") }
	num := func(v *int, def, lo, hi int) bool {
		if *v == 0 {
			*v = min(def, hi)
		}
		return *v >= lo && *v <= hi
	}
	most := g.Cfg.WebJobsMaxPages
	rest := *q // what is left after the kind has taken its fields
	rest.Kind = ""
	switch q.Kind {
	case "map", "crawl":
		rest.URL, rest.MaxPages, rest.Include, rest.Exclude = "", 0, nil, nil
		if q.URL == "" {
			return bad("a " + q.Kind + " takes a url")
		}
		if len(q.Include) > 20 || len(q.Exclude) > 20 {
			return bad("include and exclude take at most 20 paths each")
		}
		for _, p := range slices.Concat(q.Include, q.Exclude) {
			if !strings.HasPrefix(p, "/") || len(p) > 200 {
				return bad("a path in include or exclude begins with / and has at most 200 bytes")
			}
		}
		if q.Kind == "map" {
			rest.MaxURLs = 0
			if !num(&q.MaxPages, 10, 1, min(50, most)) || !num(&q.MaxURLs, 1000, 1, 5000) {
				return bad("a map takes max_pages 1-50 (sitemaps and pages to look at) and max_urls 1-5000")
			}
		} else {
			rest.MaxDepth, rest.Sitemap = 0, false
			if !num(&q.MaxPages, 50, 1, most) || !num(&q.MaxDepth, 2, 1, 5) {
				return bad("a crawl takes max_pages 1-" + strconv.Itoa(most) + " and max_depth 1-5")
			}
		}
	case "watch":
		rest.URL, rest.Query, rest.Every, rest.Days = "", "", 0, 0
		if (q.URL == "") == (q.Query == "") {
			return bad("a watch takes either url or query")
		}
		if !num(&q.Every, 24*60, webMinWatch, webMaxWatch) || !num(&q.Days, 90, 1, 365) {
			return bad("a watch takes interval_minutes 15-10080 and days 1-365")
		}
	case "research":
		rest.Question, rest.Queries, rest.Model, rest.MaxPages = "", nil, "", 0
		if _, e := lookupText(q.Question, "question", 3, 1000); e != nil {
			return e
		}
		if q.Model == "" || len(q.Model) > 200 || len(q.Queries) > 5 || !num(&q.MaxPages, 5, 1, min(20, most)) {
			return bad("a research takes a model, at most 5 queries and max_pages 1-20")
		}
	default:
		return bad("kind must be map, crawl, watch or research")
	}
	if b, _ := json.Marshal(rest); string(b) != `{"kind":""}` {
		return bad("the request has a field that a " + q.Kind + " does not use")
	}
	if q.URL != "" {
		addr, _, e := netCheckURL(q.URL)
		if e != nil {
			return e
		}
		q.URL = addr
	}
	words := q.Queries
	if q.Query != "" {
		words = []string{q.Query}
	}
	for _, x := range words {
		if _, _, e := g.searchAddress(Map{"query": x}); e != nil {
			return e
		}
	}
	if q.Kind == "research" && g.Cfg.NetSearchURL == "" {
		return newErr(409, "this gateway has no search service (GATEWAY_NET_SEARCH_URL)", "net_unavailable")
	}
	return nil
}

// startRoute checks a request, takes the place of a job and starts it.
func (s *webJobs) startRoute(w http.ResponseWriter, r *http.Request, k *APIKey) *apiErr {
	var q webJobReq
	if e := webBody(w, r, &q); e != nil {
		return e
	}
	if e := q.check(s.g); e != nil {
		return e
	}
	if q.Kind == "research" && !k.MayUse(q.Model) {
		return errModelNotFound()
	}
	need, e := s.g.requiredTrust(r, k)
	if e != nil {
		return e
	}
	now := time.Now().Unix()
	j := &webJob{ID: "wj_" + randHex(8), Key: k.ID, Need: need, Req: q, State: "running", Created: now, Updated: now}
	var pay *unitPayer
	if q.Kind == "watch" {
		if len(r.Header.Values(payHeaderOptIn)) > 0 {
			return newErr(400, "a watch cannot be paid from a session: it runs longer than one", "invalid_request")
		}
		j.State, j.Next, j.Ends = "watching", now, now+int64(q.Days)*86400
	} else {
		handled := false
		if pay, handled, e = s.g.payUnitsGate(w, r, k, "/v1/web/jobs", unitPage, q.MaxPages, false); handled || e != nil {
			return e
		}
		if err := s.createPages(j.ID); err != nil {
			pay.close(false)
			log.Printf("web jobs: no file for a new job: %v", err)
			return newErr(503, "the job cannot be stored now", "unavailable")
		}
	}
	ctx, cancel := context.WithTimeout(s.ctx, webJobTime)
	if e := s.place(j, cancel); e != nil {
		cancel()
		pay.close(false)
		s.remove(j.ID)
		return e
	}
	s.save(j)
	log.Printf("web job started id=%s key=%s kind=%s", j.ID, k.ID, q.Kind) // NIST AU-2; no address (CWE-532)
	if q.Kind != "watch" {
		go func() {
			defer s.wg.Done()
			defer cancel()
			s.work(ctx, j, pay)
		}()
	} else {
		cancel() // the clock looks at it within seconds
	}
	send(w, http.StatusAccepted, s.view(j, true), nil)
	return nil
}

// place puts a job into the table if the limits allow it, and lets the key's oldest finished job go when there are too many.
func (s *webJobs) place(j *webJob, cancel context.CancelFunc) *apiErr {
	watch := j.State == "watching"
	s.mu.Lock()
	defer s.mu.Unlock()
	mine, all, done := 0, 0, 0
	var oldest *webJob
	for _, x := range s.jobs {
		if x.State == j.State {
			all++
			if x.Key == j.Key {
				mine++
			}
		}
		if x.Key == j.Key && x.State != "running" && x.State != "watching" {
			if done++; oldest == nil || x.Updated < oldest.Updated {
				oldest = x
			}
		}
	}
	keyMax, allMax := webKeyRunning, webAllRunning
	if watch {
		keyMax, allMax = webKeyWatches, webAllWatches
	}
	switch {
	case s.ctx.Err() != nil:
		return newErr(503, "the gateway is stopping", "unavailable")
	case mine >= keyMax:
		return newErr(429, "this key has "+strconv.Itoa(mine)+" jobs of this sort already", "web_job_limit")
	case all >= allMax || len(s.jobs) >= webAllJobs:
		return newErr(503, "this gateway has too many web jobs now; retry later", "busy")
	case s.full(j.Key, 1):
		return newErr(503, "no room for web jobs of this key or this gateway now; delete old ones or retry later", "storage")
	}
	s.jobs[j.ID] = j
	if !watch {
		j.cancel = cancel
		s.wg.Add(1) // see close
	}
	if done >= webKeyFinished {
		go s.remove(oldest.ID)
	}
	return nil
}
