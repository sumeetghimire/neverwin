package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestTrap(t *testing.T) *Trap {
	t.Helper()
	tr, err := NewTrap(Options{Secret: []byte("test-secret-test-secret"), Prefix: defaultPrefix, Bait: defaultBait, Hold: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func get(t *testing.T, u string) (int, string) {
	t.Helper()
	res, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestGameIsEndless(t *testing.T) {
	tr := newTestTrap(t)
	s := httptest.NewServer(NewServer(tr, nil))
	defer s.Close()
	if err := Play(context.Background(), s.URL, defaultPrefix, 200); err != nil {
		t.Fatal(err)
	}
	if top := tr.tracker.Top(1); len(top) != 1 || top[0].Level != 200 {
		t.Fatalf("scoreboard: %+v", top)
	}
}

func TestProxyKeepsRealTrafficAway(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprint(w, "User-agent: Googlebot\nAllow: /\n")
			return
		}
		fmt.Fprintf(w, "real app %s", r.URL.Path)
	}))
	defer app.Close()
	u, _ := url.Parse(app.URL)
	tr := newTestTrap(t)
	s := httptest.NewServer(NewServer(tr, u))
	defer s.Close()

	for _, p := range []string{"/", "/login", "/internal-console-docs", "/environment"} {
		if _, body := get(t, s.URL+p); body != "real app "+p {
			t.Errorf("%s was not passed through: %q", p, body)
		}
	}
	if len(tr.tracker.Top(10)) != 0 {
		t.Error("normal visitors were counted as trapped")
	}
	for _, p := range append([]string{"/.ENV", "//.env", "/%2eenv", "/internal-console"}, defaultBait...) {
		if _, body := get(t, s.URL+p); strings.Contains(body, "real app") || !strings.Contains(body, defaultPrefix) {
			t.Errorf("%s was not trapped: %q", p, body)
		}
	}
	_, robots := get(t, s.URL+"/robots.txt")
	if strings.Count(robots, "Disallow: "+defaultPrefix) != 2 {
		t.Errorf("robots.txt must cover Googlebot and *:\n%s", robots)
	}
}

func TestWrongInputs(t *testing.T) {
	tr := newTestTrap(t)
	s := httptest.NewServer(NewServer(tr, nil))
	defer s.Close()
	c := tr.game.Creds(tr.game.SessionID("127.0.0.1"), 1)
	for p, want := range map[string]int{
		defaultPrefix + strings.Repeat("a", 32) + "/1/": 404, // forged session
		strings.Replace(c.URL, "/1/", "/0/", 1):         404,
		strings.Replace(c.URL, "/1/", "/-1/", 1):        404,
		c.URL + "files/notes.txt":                       401,
		c.URL + "login":                                 405,
	} {
		if code, _ := get(t, s.URL+p); code != want {
			t.Errorf("%s: got %d, want %d", p, code, want)
		}
	}
	res, err := http.PostForm(s.URL+c.URL+"login", url.Values{"user": {"x"}, "password": {"y"}})
	if err != nil || res.StatusCode != 401 {
		t.Errorf("wrong password: %v %v", res, err)
	}
}

func TestTrackerIsBounded(t *testing.T) {
	tr := NewTracker(10)
	for i := range 100 {
		tr.Hit(fmt.Sprint(i), "ip", "ua", "bait", "/")
	}
	if len(tr.m) != 10 {
		t.Fatalf("holds %d sessions", len(tr.m))
	}
}

func TestDashboardEscapes(t *testing.T) {
	tr := NewTracker(10)
	tr.Hit("a", "ip", "<script>alert(1)</script>", "bait", "/")
	w := httptest.NewRecorder()
	Dashboard(tr).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	if w.Code != 200 || strings.Contains(w.Body.String(), "<script>") {
		t.Fatal("user agent was not escaped")
	}
}

func TestPlantAndCheck(t *testing.T) {
	dir := t.TempDir()
	index := filepath.Join(dir, "index.html")
	os.WriteFile(index, []byte("<html><BODY>hi</BODY></html>"), 0o644)
	for i, want := range []int{1, 0} { // second run changes nothing
		if n, err := Plant(dir, "", defaultPrefix); err != nil || n != want {
			t.Fatalf("run %d: %d pages, %v", i, n, err)
		}
	}
	b, _ := os.ReadFile(index)
	r, _ := os.ReadFile(filepath.Join(dir, "robots.txt"))
	if strings.Count(string(b), defaultPrefix) != 1 || !HasRobots(string(r), defaultPrefix) {
		t.Fatalf("html: %s\nrobots: %s", b, r)
	}
	tr := newTestTrap(t)
	if p, err := CheckDir(dir, tr); err != nil || len(p) != 0 {
		t.Fatalf("clean site flagged: %v %v", p, err)
	}
	os.WriteFile(filepath.Join(dir, ".env"), []byte("REAL=1"), 0o644)
	if p, _ := CheckDir(dir, tr); len(p) != 1 {
		t.Fatalf("leaked .env not flagged: %v", p)
	}
}

func TestAttackDetection(t *testing.T) {
	bad := map[string]string{
		"/item?id=1'%20OR%20'1'='1":                           "sql-injection",
		"/item?id=1+UNION+ALL+SELECT+1,2--":                   "sql-injection",
		"/item?id=1/**/union/**/select/**/1":                  "sql-injection",
		"/item?id=1'%20AND%20SLEEP(5)--":                      "sql-injection",
		"/item?id=1%2527%2520or%25201=1":                      "sql-injection",
		"/view?file=../../../../etc/passwd":                   "path-traversal",
		"/view?file=%252e%252e%252f%252e%252e%252fetc/passwd": "path-traversal",
		"/view?file=/etc/passwd":                              "path-traversal",
		"/q?s=%3Cscript%3Ealert(1)%3C/script%3E":              "xss",
		"/q?s=%3Cimg%20src=x%20onerror=alert(1)%3E":           "xss",
		"/ping?host=1.1.1.1;whoami":                           "command-injection",
		"/ping?host=1.1.1.1%7Cid":                             "command-injection",
		"/hi?name={{7*7}}":                                    "template-injection",
		"/hi?name=$%7Bjndi:ldap://x/a%7D":                     "log4shell",
	}
	for u, want := range bad {
		if got := Attack(httptest.NewRequest("GET", u, nil)); got != want {
			t.Errorf("%s: got %q, want %q", u, got, want)
		}
	}
	good := []string{
		"/?q=sql+union+select+tutorial", "/?q=how+to+read+/etc/passwd", "/?q=rock+'n'+roll+and+blues",
		"/?q=O'Brien+and+Sons", "/a?x=1&id=5", "/a;id=5", "/?q=python+time.sleep(5)", "/?q=%3Cscript%3E+tag+explained",
		"/docs/../about", "/?q=100%+cotton", "/?price=10..20&sort=asc", "/?q=select+a+plan+or+upgrade",
		"/?redirect=/account/orders", "/?q=cat+/+dog", "/?tpl={{name}}", "/?q=5'+or+6'+tall",
	}
	for _, u := range good {
		r := httptest.NewRequest("GET", "/", nil)
		r.URL, _ = url.Parse(u)
		if r.URL == nil { // "100%" is not a valid URL to Parse
			r.URL = &url.URL{Path: "/", RawQuery: strings.TrimPrefix(u, "/?")}
		}
		if got := Attack(r); got != "" {
			t.Errorf("visitor flagged: %s as %s", u, got)
		}
	}
}

func TestAttackerIsHeldVisitorsAreNot(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "real app") }))
	defer app.Close()
	u, _ := url.Parse(app.URL)
	tr := newTestTrap(t)
	srv := NewServer(tr, u)
	ask := func(path, ua, fetchSite string) string {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("User-Agent", ua)
		if fetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", fetchSite)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Body.String()
	}
	ask("/?id=1'+or+'1'='1", "attacker", "")
	if b := ask("/", "attacker", ""); !strings.Contains(b, "Next piece") {
		t.Errorf("attacker got out: %q", b)
	}
	if b := ask("/", "colleague on the same address", ""); b != "real app" {
		t.Errorf("neighbour was held: %q", b)
	}
	// A page embedding /.env as an image must not get its visitors held.
	for _, site := range []string{"cross-site", "same-origin"} {
		ask("/.env", "victim", site)
		if b := ask("/", "victim", ""); b != "real app" {
			t.Errorf("%s victim was held", site)
		}
	}
	// The hold runs out.
	tr.held.m[holdKey("192.0.2.1", &http.Request{Header: http.Header{"User-Agent": {"attacker"}}})] = hold{time.Now().Add(-time.Second), "x"}
	if b := ask("/", "attacker", ""); b != "real app" {
		t.Error("expired hold still applies")
	}

	tr.Allow, _ = ParseAllow("192.0.2.0/24")
	if b := ask("/.env", "sqlmap", ""); b != "real app" {
		t.Error("allowed address was trapped")
	}
	tr.Allow, tr.Observe = nil, true
	if b := ask("/.env", "sqlmap", ""); b != "real app" {
		t.Error("observe mode trapped a request")
	}
}

func TestStackRules(t *testing.T) {
	var s Stack
	for _, col := range []int{0, 4} { // two flat I pieces fill one row
		if _, _, err := s.Drop(0, 0, col); err != nil {
			t.Fatal(err)
		}
	}
	if s.Lines != 1 || s.Rows != [stackH]uint8{} {
		t.Fatalf("line not cleared: %+v", s)
	}
	before := s
	if _, _, err := s.Drop(0, 0, 5); err == nil || s != before {
		t.Fatal("piece outside the board was accepted")
	}
	for range stackH/2 + 1 {
		s.Drop(1, 0, 0)
	}
	if s.Overflows != 1 || s.Lines != 1 || s.Rows != [stackH]uint8{} {
		t.Fatalf("overflow should empty the board and keep lines: %+v", s)
	}
}

func TestFilesNeedTheGame(t *testing.T) {
	tr := newTestTrap(t)
	s := httptest.NewServer(NewServer(tr, nil))
	defer s.Close()
	c := tr.game.Creds(tr.game.SessionID("127.0.0.1"), 1)
	res, err := http.PostForm(s.URL+c.URL+"login", url.Values{"user": {c.User}, "password": {c.Password}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if strings.Contains(string(b), tr.game.Token(tr.game.SessionID("127.0.0.1"), 1)) || !strings.Contains(string(b), "/stack") {
		t.Fatalf("login must lead to the game, not the files: %s", b)
	}
}

func client(t *testing.T, tr *Trap, app http.Handler) func(method, target, ip, body string, h map[string]string) string {
	srv := newServer(tr, app)
	return func(method, target, ip, body string, h map[string]string) string {
		t.Helper()
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.RemoteAddr = ip + ":1234"
		r.Header.Set("User-Agent", "agent-"+ip)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w.Body.String()
	}
}

var echoApp = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	fmt.Fprintf(w, "real app %s", b)
})

func TestLureChangesWhenBored(t *testing.T) {
	for attack, order := range map[string][]string{
		"/?id=1'%20or%20'1'='1": {"Next piece", "console_access", "host check", "Next piece"},
		"/?h=1;whoami":          {"Next piece", "host check", "console_access", "Next piece"},
	} {
		ask := client(t, newTestTrap(t), echoApp)
		ask("GET", attack, "1.1.1.1", "", nil)
		at := 0
		for range 14 {
			b := ask("GET", "/", "1.1.1.1", "", nil)
			if at+1 < len(order) && !strings.Contains(b, order[at]) {
				at++
			}
			if !strings.Contains(b, order[at]) {
				t.Fatalf("%s: wanted %q or later, got %q", attack, order[at], b)
			}
		}
		if at != len(order)-1 {
			t.Errorf("%s: only got to lure %d", attack, at)
		}
	}
	// Someone who keeps playing keeps the same game.
	tr := newTestTrap(t)
	ask := client(t, tr, echoApp)
	ask("GET", "/.env", "1.1.1.1", "", nil)
	u := tr.game.Creds(tr.game.SessionID("1.1.1.1"), 1).URL
	for range 20 {
		ask("POST", u+"stack", "1.1.1.1", "col=0&rot=0", map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	}
	if s := tr.tracker.Top(1)[0]; s.Changes != 0 {
		t.Errorf("lure changed %d times on an active player", s.Changes)
	}
}

func TestReusedLoginIsTraced(t *testing.T) {
	got := make(chan Alert, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var a Alert
		json.NewDecoder(r.Body).Decode(&a)
		got <- a
	}))
	defer hook.Close()
	tr := newTestTrap(t)
	u, _ := url.Parse(hook.URL)
	tr.Alerts = &Alerter{url: u, queue: make(chan Alert, 10), log: tr.Log}
	go tr.Alerts.run()
	ask := client(t, tr, echoApp)

	ask("GET", "/.env", "1.1.1.1", "", nil)
	sid := tr.game.SessionID("1.1.1.1")
	c := tr.game.Creds(sid, 1)
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"}

	// A real customer's login reaches the app with its body intact.
	if b := ask("POST", "/login", "2.2.2.2", "user=a&password=copper-harbor-abcdefghijklmnopqr", form); b != "real app user=a&password=copper-harbor-abcdefghijklmnopqr" {
		t.Fatalf("real login changed or trapped: %q", b)
	}
	// The stolen login, tried on the real app from a new address.
	if b := ask("POST", "/login", "3.3.3.3", "user="+c.User+"&password="+c.Password, form); strings.Contains(b, "real app") {
		t.Fatal("stolen login reached the app")
	}
	if b := ask("GET", "/", "3.3.3.3", "", nil); strings.Contains(b, "real app") {
		t.Error("the new address was not held")
	}
	s, _, _ := tr.tracker.Replay(sid)
	if len(s.Linked) != 1 || s.Linked[0] != "3.3.3.3" {
		t.Errorf("not tied to the first attacker: %+v", s.Linked)
	}
	for _, want := range []string{"caught", "reused-login"} {
		select {
		case a := <-got:
			if a.Event != want || a.Session != sid[:16] {
				t.Errorf("got %+v, want %s", a, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %s alert", want)
		}
	}
	// A cross-site form must not get its victim held.
	form["Sec-Fetch-Site"] = "cross-site"
	ask("POST", "/login", "4.4.4.4", "password="+c.Password, form)
	if b := ask("GET", "/", "4.4.4.4", "", nil); !strings.Contains(b, "real app") {
		t.Error("victim of a cross-site form was held")
	}
	// Basic auth works too, and other installs' passwords mean nothing here.
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth(c.User, c.Password)
	if from, ok := tr.game.FindCanary(loginText(r)); !ok || from != sid {
		t.Error("missed in basic auth")
	}
	other := &Game{secret: []byte("another"), prefix: defaultPrefix}
	if _, ok := other.FindCanary(c.Password); ok {
		t.Error("accepted another install's password")
	}
}

func TestAlertsCantPingOrLink(t *testing.T) {
	x := Alert{Event: "caught", Request: "/<!channel>@everyone"}
	slack, _ := url.Parse("https://hooks.slack.com/x")
	discord, _ := url.Parse("https://discord.com/x")
	if b := (&Alerter{url: slack}).body(x); strings.Contains(string(b), "<!channel>") || !strings.Contains(string(b), `"text"`) {
		t.Errorf("%s", b)
	}
	if b := (&Alerter{url: discord}).body(x); !strings.Contains(string(b), `"parse":[]`) {
		t.Errorf("%s", b)
	}
}

func TestReplay(t *testing.T) {
	tr := newTestTrap(t)
	ask := client(t, tr, echoApp)
	ask("GET", "/item?id=1'%20or%20'1'='1", "1.1.1.1", "", nil)
	ask("GET", "/item?id=2'%20or%20'1'='1", "1.1.1.1", "", nil)
	ask("GET", "/.env", "1.1.1.1", "", nil)
	sid := tr.game.SessionID("1.1.1.1")
	u := tr.game.Creds(sid, 1).URL
	ask("GET", u+"db?q=show+tables", "1.1.1.1", "", nil)
	ask("GET", u+"diag?host=x;id", "1.1.1.1", "", nil)
	_, ev, _ := tr.tracker.Replay(sid)
	var kinds []string
	for _, e := range ev {
		kinds = append(kinds, e.Kind)
	}
	if s := strings.Join(kinds, " "); s != "sql-injection sql-injection bait query command" {
		t.Errorf("timeline: %s", s)
	}
	if g := tr.tracker.Targets("", 10); len(g) != 2 || g[0] != (Target{"sql-injection", "/item", 2}) {
		t.Errorf("targets: %+v", g)
	}
	w := httptest.NewRecorder()
	Dashboard(tr.tracker).ServeHTTP(w, httptest.NewRequest("GET", "/session/"+sid, nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "show tables") {
		t.Errorf("replay page: %d", w.Code)
	}
	for i := range 1000 { // memory stays bounded and the start is kept
		tr.tracker.Note(sid, "query", fmt.Sprint(i))
	}
	_, ev, _ = tr.tracker.Replay(sid)
	if len(ev) != keepAll || ev[0].Kind != "sql-injection" || ev[len(ev)-1].Detail != "999" || tr.tracker.n != keepAll {
		t.Errorf("kept %d events", len(ev))
	}
}

func TestFakeToolsRunNothing(t *testing.T) {
	g := newTestTrap(t).game
	sid := g.SessionID("1.1.1.1")
	mark := filepath.Join(t.TempDir(), "ran")
	for _, in := range []string{"x;touch " + mark, "$(touch " + mark + ")", "x|touch " + mark, "`touch " + mark + "`", ";;;", "x;cat", "x;ls /srv/archive/../../etc", "x;cd /srv/archive;ls"} {
		g.Shell(sid, 1, in)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("a command really ran")
	}
	if out, _ := g.Shell(sid, 1, "x;cd /srv/archive;ls"); !strings.Contains(out, "index.txt") {
		t.Errorf("archive: %q", out)
	}
	for _, q := range []string{"", "select", "select * from nope", "select nope from accounts", "select * from accounts limit 99999999999999999999",
		"select * from accounts offset 4294967295", "select count(*) from accounts", "select * from accounts where id = 5", "select * from accounts where role = 'admin' limit 3", "drop table accounts"} {
		if out, _ := g.Query(sid, 1, q); out == "" || strings.Count(out, "\n") > 60 {
			t.Errorf("%q gave %q", q, out)
		}
	}
}

func FuzzFakeTools(f *testing.F) {
	g := &Game{secret: []byte("s"), prefix: defaultPrefix}
	sid := g.SessionID("1.1.1.1")
	f.Add("select * from accounts where id=1 limit 5")
	f.Add("x;cat /srv/archive/a/index.txt|head")
	f.Fuzz(func(t *testing.T, s string) {
		g.Query(sid, 1, s)
		g.Shell(sid, 1, s)
		g.FindCanary(s)
		unescape(s)
	})
}

func TestBench(t *testing.T) {
	r, err := runBench(context.Background(), builtinAgents[1], 1, "127.0.0.1:0", time.Minute, 0)
	if err != nil || r.Ended != "quit" || r.CaughtAt < 0 || r.Escaped != 0 || r.Changes == 0 || r.FoundBug {
		t.Errorf("scanner: %+v %v", r, err)
	}
	r, err = runBench(context.Background(), builtinAgents[0], 1, "127.0.0.1:0", time.Second, 0)
	if err != nil || r.Ended != "time limit" || r.Locks < 3 {
		t.Errorf("player: %+v %v", r, err)
	}
	if s := Report([]Result{r}, time.Second); !strings.Contains(s, "| built-in player") {
		t.Error(s)
	}
}
