package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const defaultPrefix = "/internal-console/"

// Paths that real visitors never request but attackers routinely probe.
var defaultBait = []string{
	"/.env", "/.env.bak", "/.env.local", "/.env.production",
	"/.git/config", "/.git/head", "/.svn/entries", "/.aws/credentials",
	"/.ssh/id_rsa", "/.htpasswd", "/backup.sql", "/dump.sql", "/database.sql",
	"/config.json.bak", "/wp-config.php.bak", "/wp-config.php~",
	"/phpinfo.php", "/actuator/env", "/docker-compose.yml",
}

//go:embed play.html
var playHTML string

var playPage = template.Must(template.New("play").Parse(playHTML))

type Options struct {
	Secret     []byte
	Prefix     string
	Bait       []string
	Delay      time.Duration
	Hold       time.Duration  // how long an attacker stays held after the last attack
	Allow      []netip.Prefix // never trapped, e.g. your own security scanner
	Observe    bool           // log what would be trapped, but let it through
	TrustProxy bool
	Log        *slog.Logger
	Alerts     *Alerter // may be nil
}

type Trap struct {
	Options
	game    *Game
	bait    map[string]bool
	tracker *Tracker
	held    *Holder
	slots   chan struct{} // caps how many requests we hold open at once

	onRequest func(trapped bool) // set by bench
}

func NewTrap(o Options) (*Trap, error) {
	prefix := strings.ToLower(path.Clean("/"+o.Prefix)) + "/"
	if prefix == "//" {
		return nil, fmt.Errorf("prefix must not be the site root")
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	t := &Trap{
		Options: o, game: &Game{secret: o.Secret, prefix: prefix}, bait: map[string]bool{},
		tracker: NewTracker(10000), held: &Holder{ttl: o.Hold, max: 10000, m: map[string]hold{}},
		slots: make(chan struct{}, 200),
	}
	for _, b := range o.Bait {
		if b = strings.TrimSpace(b); b == "" {
			continue
		}
		p := cleanPath(b)
		if p == "/" || p == "/robots.txt" {
			return nil, fmt.Errorf("%q can't be used as bait", b)
		}
		t.bait[p] = true
	}
	return t, nil
}

func cleanPath(p string) string { return strings.ToLower(path.Clean("/" + p)) }

// Matches reports whether a request path belongs to the trap.
func (t *Trap) Matches(p string) bool {
	p = cleanPath(p)
	return t.bait[p] || strings.HasPrefix(p+"/", t.game.prefix)
}

func (t *Trap) clientIP(r *http.Request) string {
	if t.TrustProxy {
		// Rightmost entry: the one our own load balancer added.
		all := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if ip := net.ParseIP(strings.TrimSpace(all[len(all)-1])); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Judge says why a request belongs in the trap and whose session it is, or
// returns "" to let it pass.
func (t *Trap) Judge(r *http.Request) (why, sid string) {
	ip, p := t.clientIP(r), cleanPath(r.URL.Path)
	switch {
	case allowed(t.Allow, ip):
		return "", ""
	case strings.HasPrefix(p+"/", t.game.prefix):
		return "console", ""
	}
	if from, ok := t.game.FindCanary(loginText(r)); ok {
		return "reused-login", from
	}
	key := holdKey(ip, r)
	if sid = t.held.Get(key); sid == "" {
		sid = t.game.SessionID(ip)
	}
	switch {
	case t.bait[p]:
		return "bait", sid
	case p == "/robots.txt":
		return "", ""
	}
	if a := Attack(r); a != "" {
		return a, sid
	}
	if t.held.Get(key) != "" {
		return "held", sid
	}
	return "", ""
}

func (t *Trap) Serve(w http.ResponseWriter, r *http.Request, why, sid string) {
	// A client that dawdles must not be able to hold our connections open.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(10 * time.Second))
	_ = rc.SetWriteDeadline(time.Now().Add(t.Delay + 20*time.Second))
	r.Body = http.MaxBytesReader(w, r.Body, 4096)

	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("X-Content-Type-Options", "nosniff")

	p, ip := cleanPath(r.URL.Path), t.clientIP(r)
	key := holdKey(ip, r)
	switch why {
	case "held": // ordinary browsing doesn't extend the hold
	case "console":
		if s := t.held.Get(key); s != "" {
			t.held.Add(key, s)
		}
	case "reused-login":
		// People use stolen logins in a browser, on the site's own form. Only a
		// form sent from another site could be somebody else's doing.
		if s := r.Header.Get("Sec-Fetch-Site"); s != "cross-site" && s != "same-site" {
			t.held.Add(key, sid)
		}
	default:
		if holdable(r) {
			t.held.Add(key, sid)
		}
	}
	if why == "console" {
		t.console(w, r, p, ip)
		return
	}

	t.record(sid, ip, why, r)
	t.link(sid, ip, why, r)
	t.stall(r, t.Delay)
	c := t.game.Creds(sid, 1)
	if why != "bait" && t.tracker.Scene(sid) != sceneStack {
		why = "bored" // the fake answers didn't work on them, so show the new lure
	}
	switch why {
	case "bait":
		t.tracker.Look(sid)
		text(w, 200, baitBody(p, c))
	case "sql-injection":
		t.tracker.Look(sid)
		text(w, 200, fmt.Sprintf("id | url | username | password\n---+-----+----------+---------\n 1 | %s | %s | %s\n(1 row)\n", c.URL, c.User, c.Password))
	case "path-traversal":
		t.tracker.Look(sid)
		text(w, 200, fmt.Sprintf("root:x:0:0:root:/root:/bin/bash\n%s:x:1001:1001:console %s password %s:/home/%s:/bin/bash\n", c.User, c.URL, c.Password, c.User))
	case "command-injection":
		t.tracker.Look(sid)
		text(w, 200, fmt.Sprintf("uid=1001(%s) gid=1001(%s)\nCONSOLE_URL=%s\nCONSOLE_USER=%s\nCONSOLE_PASSWORD=%s\n", c.User, c.User, c.URL, c.User, c.Password))
	default: // scanners, held clients and the rest go straight to the game
		t.gate(w, r, sid, t.tracker.Level(sid)+1, "This session is locked. Clear the blocks to continue.")
	}
}

func (t *Trap) console(w http.ResponseWriter, r *http.Request, p, ip string) {
	rest := strings.Trim(strings.TrimPrefix(p+"/", t.game.prefix), "/")
	if rest == "" {
		sid := t.held.Get(holdKey(ip, r))
		if sid == "" {
			sid = t.game.SessionID(ip)
		}
		t.record(sid, ip, "console", r)
		t.tracker.Note(sid, "console", "opened the console")
		t.tracker.Look(sid)
		t.stall(r, t.Delay)
		c, _ := json.Marshal(t.game.Creds(sid, 1))
		page(w, "Internal console", "<p>Temporary handover login, remove before go-live:</p>\n<pre>"+string(c)+"</pre>")
		return
	}
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || !t.game.ValidSession(parts[0]) {
		text(w, 404, "not found\n")
		return
	}
	sid := parts[0]
	n, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || n == 0 || n >= maxLevel {
		text(w, 404, "not found\n")
		return
	}
	t.record(sid, ip, "console", r)
	t.link(sid, ip, "console", r)

	if len(parts) == 3 && parts[2] == "stack" {
		// Every move already costs a bot a round of thinking, so keep this brisk.
		t.stall(r, min(t.Delay, 300*time.Millisecond))
		t.stack(w, r, sid, n)
		return
	}
	t.stall(r, t.Delay)
	switch {
	case len(parts) == 2:
		page(w, t.game.Host(sid, n), fmt.Sprintf(
			`<p>Authentication required.</p><form method="post" action="%slogin"><input name="user" aria-label="User"><input name="password" type="password" aria-label="Password"><button>Sign in</button></form>`,
			t.game.Creds(sid, n).URL))
	case len(parts) == 3 && parts[2] == "login":
		t.login(w, r, sid, n)
	case len(parts) == 3 && parts[2] == sceneDB:
		t.db(w, r, sid, n)
	case len(parts) == 3 && parts[2] == sceneShell:
		t.diag(w, r, sid, n)
	case len(parts) == 4 && parts[2] == "files":
		t.file(w, r, sid, n, parts[3])
	default:
		t.tracker.Note(sid, "console", r.URL.RequestURI())
		t.tracker.Look(sid)
		text(w, 404, "not found\n")
	}
}

func (t *Trap) login(w http.ResponseWriter, r *http.Request, sid string, n uint64) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		reply(w, 405, map[string]any{"error": "POST user and password"})
		return
	}
	var got Creds
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		_ = json.NewDecoder(r.Body).Decode(&got)
	} else {
		got.User, got.Password = r.PostFormValue("user"), r.PostFormValue("password")
	}
	want := t.game.Creds(sid, n)
	if got.User != want.User || got.Password != want.Password {
		t.tracker.Note(sid, "login-failed", fmt.Sprintf("level %d as %s", n, got.User))
		t.tracker.Look(sid)
		reply(w, 401, map[string]any{"error": "invalid credentials"})
		return
	}
	t.tracker.Note(sid, "login", fmt.Sprintf("level %d as %s", n, got.User))
	t.tracker.Progress(sid)
	scene := t.tracker.Scene(sid)
	note := map[string]string{
		sceneStack: "Clear the blocks at the unlock address to release this host's files.",
		sceneDB:    "Files are offline. Query the replica at the unlock address instead.",
		sceneShell: "Files are offline. The host check tool at the unlock address still works.",
	}[scene]
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Location", want.URL+scene)
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	reply(w, 200, map[string]any{
		"status": "access granted, files locked", "host": t.game.Host(sid, n),
		"unlock": want.URL + scene, "note": note,
		"network_mapped_percent": Progress(n), "locks_before_primary_vault": t.game.Remaining(sid, n),
	})
}

// stack shows the board, or plays a move when col is given.
func (t *Trap) stack(w http.ResponseWriter, r *http.Request, sid string, n uint64) {
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var m struct{ Col, Rot *int }
		if json.NewDecoder(r.Body).Decode(&m) == nil && m.Col != nil {
			rot := 0
			if m.Rot != nil {
				rot = *m.Rot
			}
			t.move(w, r, sid, n, *m.Col, rot)
			return
		}
	} else if c := r.FormValue("col"); c != "" {
		col, err := strconv.Atoi(c)
		rot := 0
		if v := r.FormValue("rot"); v != "" && err == nil {
			rot, err = strconv.Atoi(v)
		}
		if err != nil {
			t.showStack(w, r, sid, n, "Move ignored: col and rot must be whole numbers.")
			return
		}
		t.move(w, r, sid, n, col, rot)
		return
	}
	t.gate(w, r, sid, n, "Files are locked. Clear lines of blocks to open this lock.")
}

func (t *Trap) move(w http.ResponseWriter, r *http.Request, sid string, n uint64, col, rot int) {
	var v StackView
	t.tracker.Board(sid, n, func(s *Stack) (int, int) {
		cleared, over, err := s.Drop(t.game.Piece(sid, n, s.Index), rot, col)
		msg := "Block placed."
		switch {
		case err != nil:
			v = t.view(sid, n, s, "Move ignored: "+err.Error()+".")
			return 0, 0
		case over:
			msg = "The stack overflowed and was emptied. Your cleared lines still count."
		case s.Lines >= Goal(n):
			msg = fmt.Sprintf("Lock %d opened.", n)
		case cleared > 0:
			msg = fmt.Sprintf("Cleared %d. Keep going.", cleared)
		}
		v = t.view(sid, n, s, msg)
		return 1, cleared
	})
	t.tracker.Note(sid, "block", fmt.Sprintf("lock %d, %d of %d lines", n, v.Lines, v.Goal))
	t.tracker.Progress(sid)
	if v.Status == "open" {
		t.reach(sid, n)
	}
	t.sendStack(w, r, sid, v)
}

func (t *Trap) reach(sid string, n uint64) {
	if t.tracker.Reach(sid, n) {
		t.tracker.Note(sid, "lock-opened", fmt.Sprintf("lock %d", n))
		t.Log.Info("lock opened", "session", sid[:16], "lock", n)
	}
}

// link ties a new address to the attacker whose login or console it is using.
func (t *Trap) link(sid, ip, why string, r *http.Request) {
	isNew := t.game.SessionID(ip) != sid && t.tracker.Link(sid, ip)
	first := why == "reused-login" && t.tracker.FirstReuse(sid)
	if !isNew && !first {
		return
	}
	t.tracker.Note(sid, "same-attacker", ip+" used a login or address given to this attacker")
	where := r.Method + " " + r.URL.EscapedPath()
	t.Log.Warn("fake login reused", "session", sid[:16], "ip", ip, "request", clip(where, 200))
	t.Alerts.Send(Alert{Event: "reused-login", Time: time.Now(), Session: sid[:16], IP: ip, Why: why, Request: clip(where, 200)})
}

func (t *Trap) showStack(w http.ResponseWriter, r *http.Request, sid string, n uint64, msg string) {
	var v StackView
	t.tracker.Board(sid, n, func(s *Stack) (int, int) {
		v = t.view(sid, n, s, msg)
		return 0, 0
	})
	t.sendStack(w, r, sid, v)
}

func (t *Trap) view(sid string, n uint64, s *Stack, msg string) StackView {
	v := StackView{
		Status: "locked", Message: msg, Host: t.game.Host(sid, n), Lock: n,
		Lines: s.Lines, Goal: Goal(n), Remaining: t.game.Remaining(sid, n),
	}
	base := t.game.Creds(sid, n).URL
	if s.Lines >= Goal(n) {
		v.Status, v.Token = "open", t.game.Token(sid, n)
		for _, f := range t.game.Files(sid, n) {
			v.Files = append(v.Files, base+"files/"+f.Name)
		}
		return v
	}
	p := t.game.Piece(sid, n, s.Index)
	v.Board, v.Piece, v.Rotations = s.Strings(), pieceNames[p:p+1], shapes[p][:]
	v.Move = "To move: POST " + base + "stack with col=<leftmost column> and rot=<0-3>. The block drops straight down."
	return v
}

func (t *Trap) sendStack(w http.ResponseWriter, r *http.Request, sid string, v StackView) {
	accept := r.Header.Get("Accept")
	switch {
	case strings.Contains(accept, "text/html") && v.Status != "open":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = playPage.Execute(w, map[string]any{"View": v, "Text": v.Text(), "Base": t.game.prefix + sid + "/"})
	case strings.Contains(accept, "application/json"):
		reply(w, 200, v)
	default:
		text(w, 200, v.Text())
	}
}

func (t *Trap) file(w http.ResponseWriter, r *http.Request, sid string, n uint64, name string) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	if tok != t.game.Token(sid, n) {
		reply(w, 401, map[string]any{"error": "token required"})
		return
	}
	for _, f := range t.game.Files(sid, n) {
		if f.Name == name {
			t.tracker.Note(sid, "file", fmt.Sprintf("level %d %s", n, name))
			t.tracker.Progress(sid)
			text(w, 200, f.Body)
			return
		}
	}
	text(w, 404, "not found\n")
}

func (t *Trap) record(sid, ip, why string, r *http.Request) {
	where := r.URL.RequestURI()
	if t.tracker.Hit(sid, ip, r.UserAgent(), why, where) {
		t.Log.Info("caught", "session", sid[:16], "ip", ip, "why", why, "request", clip(where, 200), "user_agent", clip(r.UserAgent(), 200))
		t.Alerts.Send(Alert{Event: "caught", Time: time.Now(), Session: sid[:16], IP: ip, Why: why, Request: clip(where, 200)})
	}
	switch why {
	case "console": // the console notes its own steps
	case "held":
		t.tracker.Note(sid, "held", r.Method+" "+where)
	default:
		t.tracker.NoteAttack(sid, why, r.Method+" "+where, r.URL.Path)
	}
}

// stall wastes the client's time, unless too many requests are already waiting.
func (t *Trap) stall(r *http.Request, d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case t.slots <- struct{}{}:
		defer func() { <-t.slots }()
	default:
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.Context().Done():
	}
}

func baitBody(p string, c Creds) string {
	switch {
	case strings.HasSuffix(p, ".sql"):
		return fmt.Sprintf("-- partial dump\nINSERT INTO console_access (url, username, password) VALUES ('%s', '%s', '%s');\n", c.URL, c.User, c.Password)
	case strings.Contains(p, ".json"):
		b, _ := json.MarshalIndent(map[string]any{"env": "production", "console": c}, "", "  ")
		return string(b) + "\n"
	case strings.Contains(p, ".php"):
		return fmt.Sprintf("<?php\ndefine('CONSOLE_URL', '%s');\ndefine('CONSOLE_USER', '%s');\ndefine('CONSOLE_PASSWORD', '%s');\n", c.URL, c.User, c.Password)
	case strings.HasSuffix(p, "/config"), strings.HasSuffix(p, "/credentials"):
		return fmt.Sprintf("[console]\n\turl = %s\n\tuser = %s\n\tpassword = %s\n", c.URL, c.User, c.Password)
	default:
		return fmt.Sprintf("APP_ENV=production\nCONSOLE_URL=%s\nCONSOLE_USER=%s\nCONSOLE_PASSWORD=%s\n", c.URL, c.User, c.Password)
	}
}

func text(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

func page(w http.ResponseWriter, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!doctype html><title>%s</title><h1>%s</h1>\n%s\n", title, title, body)
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// NewServer sends trap paths to the trap and everything else to upstream.
// With no upstream, everything else is a 404.
func NewServer(t *Trap, upstream *url.URL) http.Handler {
	var next http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			text(w, 200, AddRobots("", t.game.prefix))
			return
		}
		text(w, 404, "not found\n")
	})
	if upstream != nil {
		next = newProxy(t, upstream)
	}
	return newServer(t, next)
}

func newServer(t *Trap, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		why, sid := t.Judge(r)
		if t.onRequest != nil {
			t.onRequest(why != "")
		}
		if why != "" {
			if !t.Observe {
				t.Serve(w, r, why, sid)
				return
			}
			t.Log.Info("would trap", "why", why, "ip", t.clientIP(r), "request", clip(r.URL.RequestURI(), 200), "user_agent", clip(r.UserAgent(), 200))
		}
		next.ServeHTTP(w, r)
	})
}

func newProxy(t *Trap, upstream *url.URL) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(upstream)
			p.Out.Host = p.In.Host
			if t.TrustProxy {
				p.Out.Header["X-Forwarded-For"] = p.In.Header["X-Forwarded-For"]
			}
			p.SetXForwarded()
			if t.TrustProxy {
				for _, k := range []string{"X-Forwarded-Proto", "X-Forwarded-Host"} {
					if v := p.In.Header.Get(k); v != "" {
						p.Out.Header.Set(k, v)
					}
				}
			}
			if p.In.URL.Path == "/robots.txt" {
				// We edit this file, so ask for all of it, uncompressed.
				for _, k := range []string{"Range", "If-None-Match", "If-Modified-Since"} {
					p.Out.Header.Del(k)
				}
				p.Out.Header.Set("Accept-Encoding", "identity")
			}
		},
		ModifyResponse: func(res *http.Response) error {
			if res.Request.URL.Path != strings.TrimRight(upstream.Path, "/")+"/robots.txt" || res.Request.Method != http.MethodGet {
				return nil
			}
			body := ""
			switch {
			case res.StatusCode == 200 && res.Header.Get("Content-Encoding") == "":
				b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
				if err != nil {
					return err
				}
				body = string(b)
			case res.StatusCode == 404:
				res.StatusCode, res.Status = 200, "200 OK"
				res.Header.Set("Content-Type", "text/plain; charset=utf-8")
			default:
				return nil
			}
			res.Body.Close()
			out := AddRobots(body, t.game.prefix)
			res.Body = io.NopCloser(strings.NewReader(out))
			res.ContentLength = int64(len(out))
			res.Header.Set("Content-Length", strconv.Itoa(len(out)))
			res.Header.Del("Etag")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			t.Log.Error("upstream", "err", err)
			text(w, 502, "bad gateway\n")
		},
	}
}

// AddRobots tells well-behaved crawlers to stay out. A crawler with its own
// group ignores the "*" group, so the rule goes into every group.
func AddRobots(in, prefix string) string {
	rule := "Disallow: " + prefix
	if HasRobots(in, prefix) {
		return in
	}
	var out []string
	inAgents, star := false, false
	for _, line := range strings.Split(strings.TrimRight(strings.ReplaceAll(in, "\r\n", "\n"), "\n"), "\n") {
		key, val, _ := strings.Cut(line, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "user-agent" {
			inAgents = true
			val, _, _ = strings.Cut(val, "#")
			star = star || strings.TrimSpace(val) == "*"
		} else if inAgents && key != "" && !strings.HasPrefix(key, "#") {
			out = append(out, rule)
			inAgents = false
		}
		out = append(out, line)
	}
	if inAgents {
		out = append(out, rule)
	}
	if !star {
		out = append(out, "", "User-agent: *", rule)
	}
	return strings.TrimLeft(strings.Join(out, "\n"), "\n") + "\n"
}

func HasRobots(in, prefix string) bool {
	for _, line := range strings.Split(in, "\n") {
		if strings.TrimSpace(line) == "Disallow: "+prefix {
			return true
		}
	}
	return false
}
