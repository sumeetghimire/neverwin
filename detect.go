package main

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Signatures are deliberately narrow. Someone searching a site for "union
// select tutorial" is a visitor; someone sending "1' union select" is not.
var attacks = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"sql-injection", regexp.MustCompile(`['"\d)]\s*union\s+(all\s+)?select\s` +
		`|['"]\s*\)*\s*(or|and)\s+['"(]*\w+['"]*\s*(=|<|>|like\s)\s*['"]*\w` +
		`|['"\d)]\s*(;|and|or|\|\|)\s*(select\s+)?(pg_)?(sleep|benchmark)\s*\(` +
		`|['"\d)]\s*;?\s*waitfor\s+delay\s`)},
	{"path-traversal", regexp.MustCompile(`(\.\.[/\\]+){3,}` +
		`|\.\.[/\\].*(etc/(passwd|shadow|hosts)|win\.ini|proc/self)` +
		`|[?&](file|path|page|include|template|doc|dir|load|read)=(file://)?/(etc/(passwd|shadow|hosts)|proc/self)` +
		`|php://(filter|input)`)},
	{"xss", regexp.MustCompile(`<script[^>]*>[^&]*(alert|confirm|prompt|fetch|eval)\s*\(` +
		`|<script[^>]*>[^&]*document\.|<script[^>]+src\s*=` +
		`|<(img|svg|body|iframe|video|details)\b[^>]*\bon\w+\s*=`)},
	{"command-injection", regexp.MustCompile("[;|`]\\s*(cat\\s+/|whoami\\b|(wget|curl)\\s+http|nc\\s+-|(ba)?sh\\s+-|id\\s*($|[;|&`]))" +
		`|\$\((id|whoami|cat\s)`)},
	{"template-injection", regexp.MustCompile(`\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}`)},
	{"log4shell", jndi},
}

var jndi = regexp.MustCompile(`\$\{(jndi:|(lower|upper):|::-|env:)`)

var scanners = regexp.MustCompile(`sqlmap|nikto|nuclei|nessus|openvas|acunetix|wpscan|dirbuster|gobuster|feroxbuster|\bffuf|fuzz faster|wfuzz|masscan|zgrab|nmap scripting|whatweb|arachni|w3af`)

// Attack names the kind of attack a request carries, or returns "".
func Attack(r *http.Request) string {
	raw := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		raw += "?" + strings.ReplaceAll(r.URL.RawQuery, "+", " ")
	}
	if len(raw) > 8192 {
		raw = raw[:8192]
	}
	once := unescape(raw)
	// Twice, because double encoding is a common way to slip past filters.
	for _, s := range []string{once, unescape(once)} {
		s = strings.ReplaceAll(strings.ToLower(s), "/**/", " ")
		for _, a := range attacks {
			if a.re.MatchString(s) {
				return a.kind
			}
		}
	}
	for _, h := range []string{"User-Agent", "Referer", "X-Api-Version"} {
		if jndi.MatchString(strings.ToLower(clip(r.Header.Get(h), 2048))) {
			return "log4shell"
		}
	}
	if scanners.MatchString(strings.ToLower(clip(r.UserAgent(), 512))) {
		return "scanner"
	}
	return ""
}

// unescape decodes what it can and leaves malformed escapes alone.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if d, err := url.PathUnescape(s[i : i+3]); err == nil {
				b.WriteString(d)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// holdable is false when a browser says another page caused this request.
// Otherwise anyone could post an image pointing at /.env and get real visitors
// held.
func holdable(r *http.Request) bool {
	s := r.Header.Get("Sec-Fetch-Site")
	return s == "" || s == "none"
}

type hold struct {
	until time.Time
	sid   string
}

// Holder remembers attackers, so every page they open next is the game.
type Holder struct {
	mu  sync.Mutex
	ttl time.Duration
	max int
	m   map[string]hold
}

// holdKey includes the user agent so people sharing an office address with an
// attacker aren't held along with them.
func holdKey(ip string, r *http.Request) string { return ip + "\x00" + clip(r.UserAgent(), 200) }

func (h *Holder) Add(key, sid string) {
	if h.ttl <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	if _, ok := h.m[key]; !ok && len(h.m) >= h.max {
		for k, v := range h.m {
			if now.After(v.until) {
				delete(h.m, k)
			}
		}
		for k := range h.m { // still full: drop any one
			if len(h.m) < h.max {
				break
			}
			delete(h.m, k)
		}
	}
	h.m[key] = hold{now.Add(h.ttl), sid}
}

// Get returns the session a held client belongs to, or "".
func (h *Holder) Get(key string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.m[key]
	if ok && time.Now().After(v.until) {
		delete(h.m, key)
		return ""
	}
	return v.sid
}

// ParseAllow reads a comma-separated list of addresses and CIDR ranges.
func ParseAllow(s string) (out []netip.Prefix, err error) {
	for _, a := range strings.Split(s, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		p, err := netip.ParsePrefix(a)
		if err != nil {
			ip, err2 := netip.ParseAddr(a)
			if err2 != nil {
				return nil, fmt.Errorf("--allow: %q is not an IP address or range", a)
			}
			p = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
		}
		out = append(out, p)
	}
	return out, nil
}

func allowed(list []netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range list {
		if p.Contains(a.Unmap().WithZone("")) {
			return true
		}
	}
	return false
}
