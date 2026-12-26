package main

import (
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type Session struct {
	ID        string    `json:"id"`
	IP        string    `json:"ip"`
	UserAgent string    `json:"user_agent"`
	Why       string    `json:"caught_by"`
	Bait      string    `json:"first_request"`
	Level     uint64    `json:"level"`
	Pieces    uint64    `json:"pieces"`
	Lines     uint64    `json:"lines"`
	Hits      uint64    `json:"hits"`
	First     time.Time `json:"first_seen"`
	Last      time.Time `json:"last_seen"`

	Linked  []string `json:"other_addresses,omitempty"`
	Changes int      `json:"lure_changes"`

	// Guarded by Tracker.mu.
	board  *Stack
	events []Event
	idle   int
	reused bool
}

// Event is one step in an attacker's replay.
type Event struct {
	At     time.Time     `json:"at"`
	After  time.Duration `json:"after_ns"`
	Kind   string        `json:"kind"`
	Detail string        `json:"detail"`
	Count  int           `json:"count"`

	path string // the page an attack was aimed at
}

// Target is a page attackers aimed at.
type Target struct {
	Kind  string `json:"attack"`
	Path  string `json:"path"`
	Count int    `json:"count"`
}

const (
	keepFirst = 50  // how it started is always kept
	keepAll   = 200 // per session
	maxEvents = 100000
)

func (s Session) Wasted() time.Duration { return s.Last.Sub(s.First).Round(time.Second) }

// Tracker keeps scores in memory, with a hard cap on how many it holds.
type Tracker struct {
	mu  sync.Mutex
	max int
	m   map[string]*Session
	n   int // events held, over all sessions
}

func NewTracker(max int) *Tracker {
	return &Tracker{max: max, m: map[string]*Session{}}
}

// Hit records a request and reports whether the session is new.
func (t *Tracker) Hit(id, ip, ua, why, where string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	s, ok := t.m[id]
	if !ok {
		if len(t.m) >= t.max {
			t.evictOldest()
		}
		s = &Session{ID: id, IP: ip, UserAgent: clip(ua, 200), Why: why, Bait: clip(where, 200), First: now}
		t.m[id] = s
	}
	s.Hits++
	s.Last = now
	return !ok
}

// Reach records a cleared level and reports whether it is a new best.
func (t *Tracker) Reach(id string, level uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[id]
	if !ok || level <= s.Level {
		return false
	}
	s.Level = level
	return true
}

// Note adds a step to the replay. Repeats of the same move are counted, not
// listed.
func (t *Tracker) Note(id, kind, detail string) { t.note(id, kind, detail, "") }

// NoteAttack is Note for an attack on a page.
func (t *Tracker) NoteAttack(id, kind, detail, page string) { t.note(id, kind, detail, page) }

func (t *Tracker) note(id, kind, detail, page string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[id]
	if !ok {
		return
	}
	now := time.Now()
	detail = strings.ToValidUTF8(clip(detail, 300), "?")
	if n := len(s.events); n > 0 {
		if e := &s.events[n-1]; e.Kind == kind && (kind == "block" || e.Detail == detail) {
			e.Count++
			e.Detail = detail
			return
		}
	}
	if len(s.events) >= keepAll {
		s.events = slices.Delete(s.events, keepFirst, keepFirst+1)
		t.n--
	}
	s.events = append(s.events, Event{At: now, After: now.Sub(s.First).Round(time.Second), Kind: kind, Detail: detail, Count: 1, path: clip(page, 200)})
	t.n++
	for t.n > maxEvents && len(t.m) > 1 {
		t.evictOldest()
	}
}

func (t *Tracker) Replay(id string) (Session, []Event, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[id]
	if !ok {
		return Session{}, nil, false
	}
	return *s, slices.Clone(s.events), true
}

// Targets adds up attacks by page, for one session or, with no ID, for all.
func (t *Tracker) Targets(id string, n int) []Target {
	t.mu.Lock()
	sum := map[Target]int{}
	for k, s := range t.m {
		if id != "" && k != id {
			continue
		}
		for _, e := range s.events {
			if e.path != "" {
				sum[Target{Kind: e.Kind, Path: e.path}] += e.Count
			}
		}
	}
	t.mu.Unlock()
	out := make([]Target, 0, len(sum))
	for k, c := range sum {
		k.Count = c
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Kind+out[i].Path < out[j].Kind+out[j].Path
	})
	return out[:min(n, len(out))]
}

// Look counts a request that made no progress. After enough of them the lure
// changes.
func (t *Tracker) Look(id string) (scene string, changed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[id]
	if !ok {
		return sceneStack, false
	}
	s.idle++
	if s.idle >= patience {
		s.idle = 0
		s.Changes++
		changed = true
	}
	return sceneOrder(s.Why)[s.Changes%3], changed
}

// Progress says the client is still playing along.
func (t *Tracker) Progress(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.m[id]; ok {
		s.idle = 0
	}
}

func (t *Tracker) Scene(id string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.m[id]; ok {
		return sceneOrder(s.Why)[s.Changes%3]
	}
	return sceneStack
}

// Link records another address using this session, and reports if it's new.
func (t *Tracker) Link(id, ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[id]
	if !ok || s.IP == ip || slices.Contains(s.Linked, ip) || len(s.Linked) >= 20 {
		return false
	}
	s.Linked = append(s.Linked, ip)
	return true
}

// FirstReuse is true once per session.
func (t *Tracker) FirstReuse(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[id]
	if !ok || s.reused {
		return false
	}
	s.reused = true
	return true
}

// Level is the highest lock the session has opened.
func (t *Tracker) Level(id string) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s, ok := t.m[id]; ok {
		return s.Level
	}
	return 0
}

// Board runs f on the session's board for a level, dealing a new one if needed.
func (t *Tracker) Board(id string, level uint64, f func(*Stack) (pieces, lines int)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.m[id]
	if !ok { // evicted a moment ago: play on a throwaway board
		s = &Session{}
	}
	if s.board == nil || s.board.Level != level || s.board.Lines >= Goal(level) {
		s.board = &Stack{Level: level}
	}
	p, l := f(s.board)
	s.Pieces += uint64(p)
	s.Lines += uint64(l)
}

func (t *Tracker) evictOldest() {
	var id string
	var oldest time.Time
	for k, s := range t.m {
		if id == "" || s.Last.Before(oldest) {
			id, oldest = k, s.Last
		}
	}
	t.n -= len(t.m[id].events)
	delete(t.m, id)
}

// Top returns up to n sessions, highest level first.
func (t *Tracker) Top(n int) []Session {
	t.mu.Lock()
	out := make([]Session, 0, len(t.m))
	for _, s := range t.m {
		out = append(out, *s)
	}
	t.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Level != out[j].Level {
			return out[i].Level > out[j].Level
		}
		return out[i].Last.After(out[j].Last)
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
