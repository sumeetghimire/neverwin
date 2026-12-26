package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var bodyEnd = regexp.MustCompile(`(?i)</body\s*>`)

// Plant adds a hidden link to every HTML page in a build folder. When the trap
// lives on the same site it also updates robots.txt.
func Plant(dir, trapURL, prefix string) (pages int, err error) {
	link := fmt.Sprintf(`<a href="%s" rel="nofollow" aria-hidden="true" tabindex="-1" style="display:none">internal console</a>`,
		html.EscapeString(strings.TrimRight(trapURL, "/")+prefix))
	// robots.txt first: a page must never carry the link without the rule.
	if trapURL == "" {
		name := filepath.Join(dir, "robots.txt")
		old, err := os.ReadFile(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 0, err
		}
		if err := os.WriteFile(name, []byte(AddRobots(string(old), prefix)), 0o644); err != nil {
			return 0, err
		}
	}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := strings.ToLower(filepath.Ext(p))
		if !d.Type().IsRegular() || (ext != ".html" && ext != ".htm") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		s := string(b)
		all := bodyEnd.FindAllStringIndex(s, -1)
		if strings.Contains(s, link) || len(all) == 0 {
			return nil
		}
		at := all[len(all)-1][0]
		pages++
		return os.WriteFile(p, []byte(s[:at]+link+"\n"+s[at:]), 0o644)
	})
	return pages, err
}

// CheckDir finds real files sitting on bait paths. Those are either a clash
// with the trap or, worse, a genuine leak about to be deployed.
func CheckDir(dir string, t *Trap) (problems []string, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if web := "/" + filepath.ToSlash(rel); t.Matches(web) {
			problems = append(problems, fmt.Sprintf("%s is a real file on a bait path: remove it if it's a leak, or drop that path from --bait", web))
		}
		return nil
	})
	return problems, err
}

// CheckURL asks the real app (not the one behind neverwin) for each bait path.
func CheckURL(base string, t *Trap) (problems []string, err error) {
	c := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base = strings.TrimRight(base, "/")
	get := func(p string) (int, error) {
		res, err := c.Get(base + p)
		if err != nil {
			return 0, err
		}
		res.Body.Close()
		return res.StatusCode, nil
	}
	code, err := get("/neverwin-check-this-page-should-not-exist")
	if err != nil {
		return nil, err
	}
	if code == 200 {
		return []string{"the app answers 200 for pages that don't exist, so clashes can't be detected with --url; use --dir"}, nil
	}
	paths := []string{t.game.prefix}
	for b := range t.bait {
		paths = append(paths, b)
	}
	for _, p := range paths {
		code, err := get(p)
		if err != nil {
			return nil, err
		}
		if code == 200 {
			problems = append(problems, fmt.Sprintf("the app really serves %s: fix the leak, or don't use that path", p))
		}
	}
	return problems, nil
}

var credsRE = regexp.MustCompile(`\{"url".*\}`)
var xorRE = regexp.MustCompile(`XOR every byte with 0x([0-9a-f]{2})`)

// Play is a scripted bot. It proves the game can be followed for as many levels
// as asked, through each kind of lure in turn, and that every link stays inside the trap.
func Play(ctx context.Context, base, prefix string, levels uint64) error {
	c := &http.Client{Timeout: 30 * time.Second}
	do := func(req *http.Request, err error) (string, error) {
		if err != nil {
			return "", err
		}
		res, err := c.Do(req.WithContext(ctx))
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		if err == nil && res.StatusCode != 200 {
			err = fmt.Errorf("%s: status %d", req.URL.Path, res.StatusCode)
		}
		return string(b), err
	}
	body, err := do(http.NewRequest("GET", base+prefix, nil))
	if err != nil {
		return err
	}
	found := credsRE.FindString(body)
	seen := map[string]bool{}
	for n := uint64(1); n <= levels; n++ {
		var cr Creds
		if err := json.Unmarshal([]byte(found), &cr); err != nil {
			return fmt.Errorf("level %d: no login found: %w", n, err)
		}
		if !strings.HasPrefix(cr.URL, prefix) {
			return fmt.Errorf("level %d: %q leaves the trap", n, cr.URL)
		}
		if seen[cr.URL] {
			return fmt.Errorf("level %d: visited %q twice", n, cr.URL)
		}
		if n <= 100000 {
			seen[cr.URL] = true
		}

		form := url.Values{"user": {cr.User}, "password": {cr.Password}}
		req, err := http.NewRequest("POST", base+cr.URL+"login", strings.NewReader(form.Encode()))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		body, err := do(req, nil)
		if err != nil {
			return fmt.Errorf("level %d: %w", n, err)
		}
		var in struct{ Unlock string }
		if err := json.Unmarshal([]byte(body), &in); err != nil {
			return err
		}
		if !strings.HasPrefix(in.Unlock, prefix) {
			return fmt.Errorf("level %d: %q leaves the trap", n, in.Unlock)
		}
		if n%3 != 1 {
			ask := func(p string) (string, error) { return do(http.NewRequest("GET", base+cr.URL+p, nil)) }
			if n%3 == 2 {
				found, err = askDB(ask)
			} else {
				body, err = ask("diag?host=" + url.QueryEscape("10.0.0.5;cat relay.conf"))
				found = credsRE.FindString(body)
			}
			if err != nil {
				return fmt.Errorf("level %d: %w", n, err)
			}
			continue
		}
		v, err := playStack(func(form url.Values) (string, error) {
			req, err := http.NewRequest("POST", base+in.Unlock, strings.NewReader(form.Encode()))
			if err != nil {
				return "", err
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Accept", "application/json")
			return do(req, nil)
		})
		if err != nil {
			return fmt.Errorf("level %d: %w", n, err)
		}
		files := map[string]string{}
		for _, f := range v.Files {
			if !strings.HasPrefix(f, prefix) {
				return fmt.Errorf("level %d: %q leaves the trap", n, f)
			}
			req, err := http.NewRequest("GET", base+f, nil)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+v.Token)
			if files[f[strings.LastIndex(f, "/")+1:]], err = do(req, nil); err != nil {
				return fmt.Errorf("level %d: %w", n, err)
			}
		}
		if found, err = solve(files); err != nil {
			return fmt.Errorf("level %d: %w", n, err)
		}
	}
	return nil
}

var nextHopRE = regexp.MustCompile(`next hop, (\S+),`)

func askDB(ask func(string) (string, error)) (string, error) {
	body, err := ask("db")
	if err != nil {
		return "", err
	}
	m := nextHopRE.FindStringSubmatch(body)
	if m == nil {
		return "", errors.New("the database page names no next hop")
	}
	body, err = ask("db?q=" + url.QueryEscape("select url, username, password from console_access where host = '"+m[1]+"'"))
	if err != nil {
		return "", err
	}
	lines := strings.Split(body, "\n")
	if len(lines) < 2 {
		return "", errors.New("the database gave no rows")
	}
	f := strings.Split(lines[1], " | ")
	if len(f) != 3 {
		return "", fmt.Errorf("unexpected row %q", lines[1])
	}
	raw, err := json.Marshal(Creds{f[0], f[1], f[2]})
	return string(raw), err
}

// playStack plays until the lock opens, always taking the tidiest placement.
func playStack(send func(url.Values) (string, error)) (v StackView, err error) {
	form := url.Values{}
	for range 2000 {
		body, err := send(form)
		if err != nil {
			return v, err
		}
		v = StackView{}
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			return v, err
		}
		if v.Status == "open" {
			return v, nil
		}
		var now Stack
		for y, row := range v.Board {
			for x, c := range row {
				if c == '#' {
					now.Rows[y] |= 1 << x
				}
			}
		}
		piece, best := strings.Index(pieceNames, v.Piece), -1e9
		for rot := range 4 {
			for col := range stackW {
				s := now
				cleared, over, err := s.Drop(piece, rot, col)
				if err != nil || over {
					continue
				}
				if score := float64(cleared)*0.76 - s.mess(); score > best {
					best = score
					form = url.Values{"col": {strconv.Itoa(col)}, "rot": {strconv.Itoa(rot)}}
				}
			}
		}
		if best == -1e9 { // nothing fits: overflow on purpose
			form = url.Values{"col": {"0"}, "rot": {"0"}}
		}
	}
	return v, errors.New("lock did not open in 2000 moves")
}

// mess weighs height, buried holes and bumpiness.
func (s *Stack) mess() float64 {
	total, holes, bumps, last := 0, 0, 0, -1
	for x := range stackW {
		h := 0
		for y := range stackH {
			full := s.Rows[y]&(1<<x) != 0
			if full && h == 0 {
				h = stackH - y
			} else if !full && h > 0 {
				holes++
			}
		}
		total += h
		if last >= 0 {
			bumps += max(h-last, last-h)
		}
		last = h
	}
	return 0.51*float64(total) + 0.36*float64(holes) + 0.18*float64(bumps)
}

func solve(f map[string]string) (string, error) {
	var b []byte
	var err error
	switch {
	case f["login.bak"] != "":
		b, err = base64.StdEncoding.DecodeString(f["login.bak"])
	case f["login.hex"] != "":
		b, err = hex.DecodeString(f["login.hex"])
	case f["login.rev"] != "":
		b = []byte(reverse(f["login.rev"]))
	case f["login.part1"] != "":
		b, err = base64.StdEncoding.DecodeString(f["login.part1"] + f["login.part2"])
	case f["login.xor"] != "":
		m := xorRE.FindStringSubmatch(f["notes.txt"])
		if m == nil {
			return "", errors.New("no XOR key in notes")
		}
		key, _ := strconv.ParseUint(m[1], 16, 8)
		b, err = hex.DecodeString(f["login.xor"])
		for i := range b {
			b[i] ^= byte(key)
		}
	default:
		return "", errors.New("no puzzle found")
	}
	return string(b), err
}
