package fleetview

// usage.go -- the index of agent sessions and token use (SHP-N11): what this machine's node did, and copies of what the
// person's other machines say they did.
//
// Purpose: two kinds of records. "use" is one line per day and model with the number of model jobs and tokens; it grows
// during its day. "session" is one agent loop that ran on this machine. A machine writes only its own records. The records
// of another machine come from that machine itself, in a session in which it proved its key (link.go), and are filed under
// that key. So a record has no field that says whose it is, and nobody can write one for somebody else.
//
// The merge rule: a record is known by its id. Of two versions the one with the higher N is kept, of two with the same N the
// one whose JSON sorts last; over the limit the oldest ids go. The result does not depend on the order or on how often
// something arrives, so a replayed old answer changes nothing.
//
// Inputs / trust boundaries: records from another machine are untrusted and pass Record.check; what they claim stays that
// machine's word. Model names from the gateway are cut to an allow-list. Outputs: the file. No prompt, answer, goal, file
// name, account or address is in a record, and the id of a grant is stored as a keyed hash only.
//
// Security controls: CWE-290 / CWE-345 (owner = proven key), CWE-294 (replay), CWE-20 (strict records), CWE-190 (bounded
// numbers), CWE-770 (records per machine, machines, bytes), CWE-200 / CWE-532 (metadata only), CWE-362 (store.go), NIST
// AU-3, AU-9, IA-3.
//
// Dependencies: Go standard library.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	usageSchema = "nexus-fleet-usage/1"

	// MaxRecords is how many records one machine can have in the index; the oldest go first.
	MaxRecords = 4000
	// MaxDevices is how many other machines the index can hold.
	MaxDevices = 32

	maxUsageFile = 64 << 20
	maxAmount    = 1_000_000_000_000 // of any number in a record; sums over all machines stay far below 2^63
	clockSkew    = 48 * time.Hour
	firstDay     = "2024-01-01"
	dayForm      = "2006-01-02"
)

// Kinds of a record, and states of a session.
const (
	KindUse     = "use"
	KindSession = "session"

	StateRunning = "running"
	StateLost    = "lost" // only shown: "running" for longer than a session can last
)

// SessionStates are the states a session record can have: "running", and the words the agent loop of the node ends with.
var SessionStates = []string{StateRunning, "done", "budget", "stopped", "failed"}

// OtherModel stands for a model whose name cannot be shown.
const OtherModel = "other"

// Record is one line of the index.
type Record struct {
	ID        string `json:"id"` // u-BOOK-YYYYMMDD-HASH or s-BOOK-YYYYMMDD-HASH
	N         int64  `json:"n"`  // version, grows with every change
	Kind      string `json:"kind"`
	Day       string `json:"day"` // UTC
	Model     string `json:"model"`
	Calls     int64  `json:"calls"`  // use: model jobs; session: steps
	Failed    int64  `json:"failed"` // use: jobs without an answer
	TokensIn  int64  `json:"tokens_in"`
	TokensOut int64  `json:"tokens_out"`
	Started   int64  `json:"started,omitempty"` // session: unix seconds
	Ended     int64  `json:"ended,omitempty"`
	State     string `json:"state,omitempty"`
}

var (
	recordID = regexp.MustCompile(`^([us])-[0-9a-f]{8}-([0-9]{8})-[0-9a-f]{16}$`)
	bookID   = regexp.MustCompile(`^[0-9a-f]{8}$`)
	modelRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`)
	driveRe  = regexp.MustCompile(`^[A-Za-z]:[/\\]`)
)

// CleanModel returns the name when it is one that can be shown, else OtherModel.
//
// Security: a path (from "/", "~", a drive letter or "..") does not pass, so a model that is named by its file does not
// tell other machines where it lies (CWE-200).
func CleanModel(s string) string {
	if !modelRe.MatchString(s) || driveRe.MatchString(s) || strings.Contains(s, "..") || strings.Contains(s, "//") {
		return OtherModel
	}
	return s
}

// ValidDay reports whether s is a day in the form 2026-12-26.
func ValidDay(s string) bool {
	t, err := time.Parse(dayForm, s)
	return err == nil && t.Format(dayForm) == s
}

// check holds one record to its rules.
func (r *Record) check(now time.Time) error {
	bad := refuse(RefusedMalformed, "a record is outside the rules")
	m := recordID.FindStringSubmatch(r.ID)
	if m == nil || !ValidDay(r.Day) || m[2] != strings.ReplaceAll(r.Day, "-", "") ||
		r.Day < firstDay || r.Day > now.Add(clockSkew).UTC().Format(dayForm) || CleanModel(r.Model) != r.Model {
		return bad
	}
	for _, n := range []int64{r.N, r.Calls, r.Failed, r.TokensIn, r.TokensOut} {
		if n < 0 || n > maxAmount { // SECURITY: sums cannot overflow (CWE-190)
			return bad
		}
	}
	switch {
	case r.N < 1:
		return bad
	case r.Kind == KindUse && m[1] == "u":
		if r.Started != 0 || r.Ended != 0 || r.State != "" || r.Failed > r.Calls {
			return bad
		}
	case r.Kind == KindSession && m[1] == "s":
		if time.Unix(r.Started, 0).UTC().Format(dayForm) != r.Day || !slices.Contains(SessionStates, r.State) || r.Failed != 0 ||
			(r.State == StateRunning) != (r.Ended == 0) || r.Ended != 0 && (r.Ended < r.Started || r.Ended > now.Add(clockSkew).Unix()) {
			return bad
		}
	default:
		return bad
	}
	return nil
}

// checkRecords holds a list from a file or another machine to the rules: sorted by age and id, no id twice.
func checkRecords(rs []Record, now time.Time) error {
	if len(rs) > MaxRecords {
		return refuse(RefusedTooLarge, "more records than one machine can have")
	}
	for i := range rs {
		if err := rs[i].check(now); err != nil {
			return err
		}
		if i > 0 && byAge(rs[i-1], rs[i]) >= 0 {
			return refuse(RefusedMalformed, "the records are not in order, or one is there twice")
		}
	}
	return nil
}

// byAge orders records by day and id. Both are part of the id, so the order of a record never changes.
func byAge(a, b Record) int {
	if c := strings.Compare(a.Day, b.Day); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// newer reports whether a is to be kept over b, which has the same id.
func newer(a, b Record) bool {
	if a.N != b.N {
		return a.N > b.N
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) > string(y)
}

// merge joins two lists of one machine by the merge rule above.
func merge(a, b []Record) []Record {
	at := make(map[string]int, len(a)+len(b))
	out := make([]Record, 0, len(a)+len(b))
	for _, r := range slices.Concat(a, b) {
		if i, ok := at[r.ID]; !ok {
			at[r.ID] = len(out)
			out = append(out, r)
		} else if newer(r, out[i]) {
			out[i] = r
		}
	}
	return keepNewest(out)
}

func keepNewest(rs []Record) []Record {
	slices.SortFunc(rs, byAge)
	return slices.Clone(rs[max(0, len(rs)-MaxRecords):])
}

// Digest names a list of records, so that two machines can see that nothing changed without sending the list.
func Digest(rs []Record) string {
	var b []byte
	if len(rs) > 0 { // nil and empty are the same list
		b, _ = json.Marshal(rs)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Remote is what another machine said about itself.
type Remote struct {
	Device  string   `json:"device"` // the key it proved, 64 hex
	Synced  int64    `json:"synced"` // unix seconds, this machine's clock
	Records []Record `json:"records"`
}

type usageFile struct {
	Schema string   `json:"schema"`
	Book   string   `json:"book"` // random, part of every id made with this file
	Own    []Record `json:"own"`
	From   []Remote `json:"from"`
}

// UsageStore is the file with the index.
type UsageStore struct {
	file jsonFile
	now  func() time.Time
}

// NewUsageStore returns the store at path. The file is made with the first record.
func NewUsageStore(path string) (*UsageStore, error) {
	f, err := newJSONFile(path, maxUsageFile)
	return &UsageStore{file: f, now: time.Now}, err
}

func (s *UsageStore) read() (*usageFile, error) {
	u := &usageFile{}
	there, err := s.file.read(u)
	if err != nil {
		return nil, err
	}
	if !there {
		b := make([]byte, 4)
		if _, err := rand.Read(b); err != nil {
			return nil, refuse(RefusedFailed, "no random numbers")
		}
		return &usageFile{Schema: usageSchema, Book: hex.EncodeToString(b), Own: []Record{}, From: []Remote{}}, nil
	}
	later := s.now().AddDate(10, 0, 0) // the file is not damaged only because this machine's clock went back
	ok := u.Schema == usageSchema && bookID.MatchString(u.Book) && len(u.From) <= MaxDevices && checkRecords(u.Own, later) == nil
	seen := map[string]bool{}
	for _, r := range u.From {
		ok = ok && deviceKey.MatchString(r.Device) && !seen[r.Device] && checkRecords(r.Records, later) == nil
		seen[r.Device] = true
	}
	if !ok {
		return nil, s.file.damaged()
	}
	return u, nil
}

var deviceKey = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Load returns this machine's own records and those of the others.
func (s *UsageStore) Load() (own []Record, from []Remote, err error) {
	if s.file.missing() {
		return nil, nil, nil
	}
	err = s.file.locked(func() error {
		u, err := s.read()
		if err == nil {
			own, from = u.Own, u.From
		}
		return err
	})
	return own, from, err
}

// Use is what happened since the last Add with one model on one day.
type Use struct {
	Day, Model                         string
	Calls, Failed, TokensIn, TokensOut int64
}

// Session is the present state of one agent loop. Key is its name inside the node; only a keyed hash of it is stored.
type Session struct {
	Key, Model, State          string
	Started, Ended             int64
	Calls, TokensIn, TokensOut int64
}

// Add enters what this machine did.
func (s *UsageStore) Add(use []Use, sessions []Session) error {
	if len(use)+len(sessions) == 0 {
		return nil
	}
	return s.file.locked(func() error {
		u, err := s.read()
		if err != nil {
			return err
		}
		at := make(map[string]int, len(u.Own))
		for i, r := range u.Own {
			at[r.ID] = i
		}
		entry := func(kind, day, key string) *Record {
			// SECURITY: keyed with the file's random name, so an id does not give away the id of a grant (CWE-200).
			mac := hmac.New(sha256.New, []byte(u.Book))
			mac.Write([]byte(kind + "\x00" + key))
			id := kind[:1] + "-" + u.Book + "-" + strings.ReplaceAll(day, "-", "") + "-" + hex.EncodeToString(mac.Sum(nil)[:8])
			i, ok := at[id]
			if !ok {
				i = len(u.Own)
				at[id] = i
				u.Own = append(u.Own, Record{ID: id, Kind: kind, Day: day})
			}
			u.Own[i].N++
			return &u.Own[i]
		}
		add := func(to *int64, n int64) { *to = min(maxAmount, *to+min(maxAmount, max(0, n))) }
		for _, d := range use {
			m := CleanModel(d.Model)
			r := entry(KindUse, d.Day, m)
			r.Model = m
			add(&r.Calls, d.Calls)
			add(&r.Failed, d.Failed)
			add(&r.TokensIn, d.TokensIn)
			add(&r.TokensOut, d.TokensOut)
		}
		for _, d := range sessions {
			r := entry(KindSession, time.Unix(d.Started, 0).UTC().Format(dayForm), d.Key)
			r.Model, r.State, r.Started, r.Ended = CleanModel(d.Model), d.State, d.Started, d.Ended
			r.Calls, r.TokensIn, r.TokensOut = 0, 0, 0
			add(&r.Calls, d.Calls)
			add(&r.TokensIn, d.TokensIn)
			add(&r.TokensOut, d.TokensOut)
		}
		u.Own = keepNewest(u.Own)
		for i := range u.Own {
			if err := u.Own[i].check(s.now()); err != nil {
				return err // a fault of this program or a clock before 2024: nothing is written
			}
		}
		return s.file.write(u)
	})
}

// Of returns the records that came from device.
func (s *UsageStore) Of(device string) ([]Record, error) {
	_, from, err := s.Load()
	i := slices.IndexFunc(from, func(r Remote) bool { return r.Device == device })
	if err != nil || i < 0 {
		return nil, err
	}
	return from[i].Records, nil
}

// Merge files records under device. may is asked under the lock right before the change.
//
// Security: device must be the key the other side proved in the session the records came from, and may must say that it is a
// member of the fleet at this moment (CWE-290, CWE-367). A removed device's records stay as they were.
func (s *UsageStore) Merge(device string, records []Record, may func() error) error {
	if !deviceKey.MatchString(device) || may == nil {
		return errors.New("fleetview: merge without a proven device")
	}
	if err := checkRecords(records, s.now()); err != nil {
		return err
	}
	return s.file.locked(func() error {
		u, err := s.read()
		if err != nil {
			return err
		}
		if err := may(); err != nil {
			return err
		}
		i := slices.IndexFunc(u.From, func(r Remote) bool { return r.Device == device })
		if i < 0 {
			if len(u.From) >= MaxDevices {
				return refuse(RefusedTooLarge, "the index holds as many machines as it can")
			}
			i = len(u.From)
			u.From = append(u.From, Remote{Device: device})
		}
		u.From[i].Records = merge(u.From[i].Records, records)
		u.From[i].Synced = s.now().Unix()
		return s.file.write(u)
	})
}
