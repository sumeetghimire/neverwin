package main

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"regexp"
	"strings"
)

// Every fake password carries the ID of the attacker it was given to, signed.
// Wherever it turns up later, it says who leaked it, with nothing stored.

var tagEnc = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

var canaryRE = regexp.MustCompile(`([a-z]{3,10})-([a-z]{3,10})-([a-z2-7]{18})`)

func (g *Game) canary(sid, w1, w2 string) string {
	id, _ := hex.DecodeString(sid[:16])
	return w1 + "-" + w2 + "-" + tagEnc.EncodeToString(append(id, g.mac("canary", sid[:16], w1, w2)[:3]...))
}

// FindCanary returns the session that a fake password in s was issued to.
func (g *Game) FindCanary(s string) (sid string, ok bool) {
	for _, m := range canaryRE.FindAllStringSubmatch(s, 5) {
		b, err := tagEnc.DecodeString(m[3])
		if err != nil || len(b) != 11 {
			continue
		}
		id := hex.EncodeToString(b[:8])
		if g.canary(id, m[1], m[2]) == m[0] {
			return id + hex.EncodeToString(g.mac("sig", id)[:8]), true
		}
	}
	return "", false
}

const maxPeek = 8192

// loginText gathers the places a password is sent: query, Authorization header,
// and small form or JSON bodies.
func loginText(r *http.Request) string {
	s := unescape(clip(r.URL.RawQuery, maxPeek))
	if a := clip(r.Header.Get("Authorization"), 2048); a != "" {
		s += "\n" + a
		if kind, v, _ := strings.Cut(a, " "); strings.EqualFold(kind, "basic") {
			if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v)); err == nil {
				s += "\n" + string(b)
			}
		}
	}
	return s + "\n" + peekBody(r)
}

// peekBody reads a small body and puts it back, so the app still gets it all.
func peekBody(r *http.Request) string {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if r.ContentLength <= 0 || r.ContentLength > maxPeek ||
		!(strings.HasPrefix(ct, "application/x-www-form-urlencoded") || strings.HasPrefix(ct, "multipart/form-data") || strings.Contains(ct, "json")) {
		return ""
	}
	orig := r.Body
	b, err := io.ReadAll(io.LimitReader(orig, maxPeek))
	var rest io.Reader = bytes.NewReader(b)
	if err != nil {
		rest = io.MultiReader(rest, failing{err})
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{rest, orig}
	return string(b)
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }
