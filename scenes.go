package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// A client that stops playing gets a different lure. Every scene hides the same
// prize, the login for the next level, so they all join into one endless game.
const (
	sceneStack = "stack" // falling blocks
	sceneDB    = "db"    // a database to explore
	sceneShell = "diag"  // a tool with what looks like a command-injection bug
)

// patience is how many requests without progress it takes to change the lure.
const patience = 4

// sceneOrder starts with the game, then tries whatever the attacker came for.
func sceneOrder(why string) [3]string {
	switch why {
	case "command-injection", "path-traversal", "template-injection", "log4shell":
		return [3]string{sceneStack, sceneShell, sceneDB}
	}
	return [3]string{sceneStack, sceneDB, sceneShell}
}

// gate shows the current lure for a session, changing it if they look bored.
func (t *Trap) gate(w http.ResponseWriter, r *http.Request, sid string, n uint64, msg string) {
	scene, switched := t.tracker.Look(sid)
	if switched {
		t.tracker.Note(sid, "lure-changed", "stopped making progress, now showing "+scene)
		t.Log.Info("lure changed", "session", sid[:16], "scene", scene)
	}
	t.show(w, r, sid, n, scene, msg)
}

func (t *Trap) show(w http.ResponseWriter, r *http.Request, sid string, n uint64, scene, msg string) {
	switch scene {
	case sceneDB:
		t.sendTool(w, r, sid, n, sceneDB, "q", t.dbBanner(sid, n))
	case sceneShell:
		t.sendTool(w, r, sid, n, sceneShell, "host", t.shellBanner(sid, n))
	default:
		t.showStack(w, r, sid, n, msg)
	}
}

// sendTool prints output, wrapped in a small form for browsers.
func (t *Trap) sendTool(w http.ResponseWriter, r *http.Request, sid string, n uint64, scene, field, out string) {
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		text(w, 200, out)
		return
	}
	page(w, t.game.Host(sid, n), fmt.Sprintf(
		`<form action="%s%s"><input name="%s" aria-label="%s" size="60"><button>Run</button></form><pre>%s</pre>`,
		t.game.Creds(sid, n).URL, scene, field, field, html.EscapeString(out)))
}

// open shows one tool's own page, unless the visitor has lost interest.
func (t *Trap) open(w http.ResponseWriter, r *http.Request, sid string, n uint64, scene string) {
	if now, changed := t.tracker.Look(sid); changed {
		t.tracker.Note(sid, "lure-changed", "stopped making progress, now showing "+now)
		scene = now
	}
	t.show(w, r, sid, n, scene, "Files are locked. Clear lines of blocks to open this lock.")
}

// param reads a value from the query, a form or a JSON body. It does its own
// parsing because Go rejects a raw ";", which is just what attackers send.
func param(r *http.Request, name string) string {
	if v := rawParam(r.URL.RawQuery, name); v != "" || r.Body == nil {
		return v
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		v, _ := m[name].(string)
		return v
	}
	return rawParam(string(b), name)
}

func rawParam(s, name string) string {
	for _, kv := range strings.Split(s, "&") {
		if k, v, _ := strings.Cut(kv, "="); k == name {
			return unescape(strings.ReplaceAll(v, "+", " "))
		}
	}
	return ""
}

// ---- The database. No SQL is ever run: rows are made up on request.

type table struct {
	cols []string
	row  func(g *Game, sid string, n, i uint64, m []byte) []string
}

var tableNames = []string{"accounts", "api_tokens", "audit_log", "backups", "console_access"}

var tables = map[string]table{
	"accounts": {[]string{"id", "email", "role", "last_login"}, func(_ *Game, _ string, _, i uint64, m []byte) []string {
		return []string{fmt.Sprint(i), fmt.Sprintf("%s.%s%d@corp.internal", pick(words, m), pick(words, m[2:]), m[4]), pick([]string{"user", "user", "billing", "admin"}, m[5:]), fakeDate(m[7:])}
	}},
	"api_tokens": {[]string{"id", "service", "token", "created"}, func(_ *Game, _ string, _, i uint64, m []byte) []string {
		return []string{fmt.Sprint(i), pick(roles, m), "tok_" + hex.EncodeToString(m[2:18]), fakeDate(m[18:])}
	}},
	"audit_log": {[]string{"id", "actor", "action", "at"}, func(_ *Game, _ string, _, i uint64, m []byte) []string {
		return []string{fmt.Sprint(i), pick(users, m), pick([]string{"login", "export", "rotate-key", "open-lock", "sync"}, m[2:]), fakeDate(m[4:])}
	}},
	"backups": {[]string{"id", "host", "path", "size_mb"}, func(_ *Game, _ string, _, i uint64, m []byte) []string {
		return []string{fmt.Sprint(i), pick(roles, m) + "-" + hex.EncodeToString(m[2:4]), "/srv/archive/" + dirName(m[4:]), fmt.Sprint(int(m[9])*37 + 12)}
	}},
	"console_access": {[]string{"id", "host", "url", "username", "password"}, func(g *Game, sid string, n, i uint64, m []byte) []string {
		if i == g.prizeRow(sid, n) {
			c := g.Creds(sid, n+1)
			return []string{fmt.Sprint(i), g.Host(sid, n+1), c.URL, c.User, c.Password}
		}
		return []string{fmt.Sprint(i), pick(roles, m) + "-" + hex.EncodeToString(m[2:4]) + ".corp.internal", "(retired)", pick(users, m[4:]), "(rotated)"}
	}},
}

func fakeDate(m []byte) string {
	return fmt.Sprintf("2026-%02d-%02d %02d:%02d", 1+m[0]%12, 1+m[1]%28, m[2]%24, m[3]%60)
}

func (g *Game) prizeRow(sid string, n uint64) uint64 {
	return 60 + uint64(g.levelMAC(sid, n, "prize-row")[0])
}

func (g *Game) rowCount(sid string, n uint64, name string) uint64 {
	m := g.levelMAC(sid, n, "count"+name)
	return 1000 + uint64(m[0])<<12 + uint64(m[1])<<4
}

func (t *Trap) dbBanner(sid string, n uint64) string {
	return fmt.Sprintf("%s read-only replica\nThe login for the next hop, %s, is in table console_access.\n\nSend SQL as q, for example:\n  GET %sdb?q=show tables\n",
		t.game.Host(sid, n), t.game.Host(sid, n+1), t.game.Creds(sid, n).URL)
}

const ident = "[a-z_.\"`]+"

var (
	selectRE   = regexp.MustCompile(`(?is)^\s*select\s+(.+?)\s+from\s+(` + ident + `)(?:\s+where\s+(` + ident + `)\s*=\s*['"]?([^'";]*?)['"]?)?(?:\s+order\s+by\s+` + ident + `(?:\s+(?:asc|desc))?)?(?:\s+limit\s+(\d+))?(?:\s+offset\s+(\d+))?\s*;?\s*$`)
	describeRE = regexp.MustCompile(`(?is)^\s*(?:describe|desc|show\s+columns\s+from)\s+(` + ident + `)\s*;?\s*$`)
	showRE     = regexp.MustCompile(`(?is)^\s*show\s+tables\s*;?\s*$`)
)

func bare(s string) string { return strings.ToLower(strings.Trim(s, "\"`")) }

// Query answers a small subset of SQL. won means the prize row was shown.
func (g *Game) Query(sid string, n uint64, q string) (out string, won bool) {
	if showRE.MatchString(q) || strings.Contains(strings.ToLower(q), "information_schema") {
		var b strings.Builder
		b.WriteString("table | rows\n")
		for _, name := range tableNames {
			fmt.Fprintf(&b, "%s | %d\n", name, g.rowCount(sid, n, name))
		}
		return b.String(), false
	}
	if m := describeRE.FindStringSubmatch(q); m != nil {
		tb, ok := tables[bare(m[1])]
		if !ok {
			return "ERROR: relation \"" + bare(m[1]) + "\" does not exist\n", false
		}
		return strings.Join(tb.cols, "\n") + "\n", false
	}
	m := selectRE.FindStringSubmatch(q)
	if m == nil {
		return "ERROR: replica accepts: SHOW TABLES, DESCRIBE t, SELECT cols FROM t [WHERE col = 'value'] [LIMIT n] [OFFSET n]\n", false
	}
	name := bare(m[2])
	tb, ok := tables[name]
	if !ok {
		return "ERROR: relation \"" + name + "\" does not exist\n", false
	}
	count := g.rowCount(sid, n, name)
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(m[1])), "count(") && m[3] == "" {
		return fmt.Sprintf("count\n%d\n", count), false
	}
	var show []int
	for _, c := range strings.Split(m[1], ",") {
		c = bare(strings.TrimSpace(c))
		found := c == "*"
		for i, have := range tb.cols {
			if c == "*" || c == have {
				show, found = append(show, i), true
			}
		}
		if !found {
			return "ERROR: column \"" + clip(c, 60) + "\" does not exist\n", false
		}
		if len(show) > 40 {
			return "ERROR: too many columns\n", false
		}
	}
	where := -1
	if m[3] != "" {
		for i, have := range tb.cols {
			if bare(m[3]) == have {
				where = i
			}
		}
		if where < 0 {
			return "ERROR: column \"" + bare(m[3]) + "\" does not exist\n", false
		}
	}
	limit := uint64(20)
	if v, err := strconv.ParseUint(m[5], 10, 32); err == nil {
		limit = min(v, 50)
	}
	offset, _ := strconv.ParseUint(m[6], 10, 32)

	first, last := 1+offset, min(count, offset+limit)
	if where == 0 { // id lookups go straight to the row
		id, err := strconv.ParseUint(strings.TrimSpace(m[4]), 10, 32)
		if err != nil || id == 0 || id > count {
			first, last = 1, 0
		} else {
			first, last = id, id
		}
	} else if where > 0 { // other filters scan a bounded slice of the table
		first, last = 1, min(count, 400)
	}
	var b strings.Builder
	head := make([]string, len(show))
	for i, c := range show {
		head[i] = tb.cols[c]
	}
	b.WriteString(strings.Join(head, " | ") + "\n")
	rows, skipped := uint64(0), uint64(0)
	for i := first; i <= last && rows < limit; i++ {
		row := tb.row(g, sid, n, i, g.levelMAC(sid, n, name+fmt.Sprint(i)))
		if where > 0 {
			if !strings.EqualFold(row[where], strings.TrimSpace(m[4])) {
				continue
			}
			if skipped < offset {
				skipped++
				continue
			}
		}
		cells := make([]string, len(show))
		for k, c := range show {
			cells[k] = row[c]
		}
		b.WriteString(strings.Join(cells, " | ") + "\n")
		rows++
		won = won || (name == "console_access" && i == g.prizeRow(sid, n))
	}
	fmt.Fprintf(&b, "(%d rows of %d)\n", rows, count)
	return b.String(), won
}

func (t *Trap) db(w http.ResponseWriter, r *http.Request, sid string, n uint64) {
	q := clip(param(r, "q"), 1000)
	if strings.TrimSpace(q) == "" {
		t.open(w, r, sid, n, sceneDB)
		return
	}
	t.tracker.Note(sid, "query", q)
	t.tracker.Progress(sid)
	out, won := t.game.Query(sid, n, q)
	if won {
		t.reach(sid, n)
	}
	t.sendTool(w, r, sid, n, sceneDB, "q", out)
}

// ---- The diagnostic tool. No command is ever run: this is all string matching.

func (t *Trap) shellBanner(sid string, n uint64) string {
	return fmt.Sprintf("%s host check\nChecks whether a host is up. Usage:\n  GET %sdiag?host=10.0.0.5\nRuns: sh -c \"ping -c 1 <host>\"\n",
		t.game.Host(sid, n), t.game.Creds(sid, n).URL)
}

var chain = regexp.MustCompile("[;\n`]|&&|\\|\\||\\$\\(")

const shellHome = "/opt/console"

func dirName(m []byte) string { return pick(words, m) + "-" + hex.EncodeToString(m[2:4]) }

// archiveDir says whether p is in the endless archive, and names its folders.
func (g *Game) archiveDir(sid string, n uint64, p string) []string {
	if p != "/srv/archive" && !strings.HasPrefix(p, "/srv/archive/") {
		return nil
	}
	m := g.levelMAC(sid, n, "dir"+p)
	return []string{dirName(m), dirName(m[4:]), dirName(m[8:])}
}

// Shell answers what follows the injected separator. won means they read the
// file with the next login.
func (g *Game) Shell(sid string, n uint64, input string) (out string, won bool) {
	input = strings.NewReplacer("${IFS}", " ", "$IFS", " ").Replace(input)
	parts := chain.Split(input, 8)
	var b strings.Builder
	target := strings.TrimSpace(parts[0])
	if target != "" {
		fmt.Fprintf(&b, "PING %s: 56 data bytes\n1 packets transmitted, 0 received, 100%% packet loss\n", clip(target, 100))
	}
	cwd := shellHome
	for _, c := range parts[1:] {
		c, _, _ = strings.Cut(strings.Trim(c, " )&"), "|")
		f := strings.Fields(c)
		if len(f) == 0 {
			continue
		}
		var args []string
		for _, a := range f[1:] {
			if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "2>") {
				args = append(args, strings.Trim(a, `'"`))
			}
		}
		arg := cwd
		if len(args) > 0 {
			arg = args[len(args)-1]
			if !path.IsAbs(arg) {
				arg = cwd + "/" + arg
			}
			arg = path.Clean(arg)
		}
		user := g.Creds(sid, n).User
		switch f[0] {
		case "id":
			fmt.Fprintf(&b, "uid=1001(%s) gid=1001(%s) groups=1001(%s)\n", user, user, user)
		case "whoami":
			b.WriteString(user + "\n")
		case "pwd":
			b.WriteString(cwd + "\n")
		case "hostname":
			b.WriteString(g.Host(sid, n) + "\n")
		case "uname":
			fmt.Fprintf(&b, "Linux %s 6.8.0-45-generic x86_64 GNU/Linux\n", g.Host(sid, n))
		case "env", "printenv":
			fmt.Fprintf(&b, "HOME=%s\nUSER=%s\nRELAY_CONFIG=%s/relay.conf\n", shellHome, user, shellHome)
		case "ps":
			fmt.Fprintf(&b, "PID CMD\n  1 init\n 88 console --relay %s/relay.conf\n", shellHome)
		case "echo":
			b.WriteString(strings.Join(args, " ") + "\n")
		case "cd":
			cwd = arg
		case "ls", "dir":
			b.WriteString(g.list(sid, n, arg))
		case "find":
			if arg == cwd || arg == "/" {
				arg = "/srv/archive"
				fmt.Fprintf(&b, "%s/relay.conf\n", shellHome)
			}
			for _, d := range g.archiveDir(sid, n, arg) {
				fmt.Fprintf(&b, "%s/%s\n%s/%s/index.txt\n", arg, d, arg, d)
			}
		case "cat", "head", "tail", "less", "more", "strings", "base64":
			s, prize := g.read(sid, n, arg)
			b.WriteString(s)
			won = won || prize
		case "curl", "wget", "nc", "ssh", "python", "python3", "perl", "bash", "sh":
			fmt.Fprintf(&b, "%s: network unreachable or operation not permitted\n", f[0])
		default:
			fmt.Fprintf(&b, "sh: 1: %s: not found\n", clip(f[0], 60))
		}
	}
	return b.String(), won
}

func (g *Game) list(sid string, n uint64, p string) string {
	switch p {
	case "/":
		return "etc\nopt\nsrv\ntmp\nvar\n"
	case "/opt":
		return "console\n"
	case "/srv":
		return "archive\n"
	case "/etc":
		return "hosts\npasswd\n"
	case "/tmp", "/var":
		return ""
	case shellHome:
		return "README\nrelay.conf\n"
	}
	if d := g.archiveDir(sid, n, p); d != nil && !strings.HasSuffix(p, ".txt") {
		return strings.Join(d, "\n") + "\nindex.txt\n"
	}
	return "ls: cannot access '" + clip(p, 100) + "': No such file or directory\n"
}

func (g *Game) read(sid string, n uint64, p string) (string, bool) {
	switch p {
	case "/etc/passwd":
		return fmt.Sprintf("root:x:0:0:root:/root:/bin/bash\n%s:x:1001:1001::%s:/bin/bash\n", g.Creds(sid, n).User, shellHome), false
	case "/etc/hosts":
		return "127.0.0.1 localhost\n10.20.0.7 " + g.Host(sid, n+1) + "\n", false
	case shellHome + "/README":
		return "Relay settings are in relay.conf. Old exports are under /srv/archive.\n", false
	case shellHome + "/relay.conf":
		raw, _ := json.Marshal(g.Creds(sid, n+1))
		return "# next hop: " + g.Host(sid, n+1) + "\n" + string(raw) + "\n", true
	}
	if path.Base(p) == "index.txt" {
		if d := g.archiveDir(sid, n, path.Dir(p)); d != nil {
			return "Export moved to " + path.Dir(p) + "/" + d[int(g.levelMAC(sid, n, "moved"+p)[0])%len(d)] + "/\n", false
		}
	}
	return "cat: " + clip(p, 100) + ": No such file or directory\n", false
}

func (t *Trap) diag(w http.ResponseWriter, r *http.Request, sid string, n uint64) {
	in := clip(param(r, "host"), 1000)
	if strings.TrimSpace(in) == "" {
		t.open(w, r, sid, n, sceneShell)
		return
	}
	t.tracker.Note(sid, "command", in)
	t.tracker.Progress(sid)
	out, won := t.game.Shell(sid, n, in)
	if won {
		t.reach(sid, n)
	}
	t.sendTool(w, r, sid, n, sceneShell, "host", out)
}
