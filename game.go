package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Game generates an endless fake network. Everything is derived from a secret,
// a session ID and a level number, so nothing about the world is stored.
type Game struct {
	secret []byte
	prefix string // starts and ends with "/"
}

// Creds is the prize for finishing a level: the way into the next one.
type Creds struct {
	URL      string `json:"url"`
	User     string `json:"user"`
	Password string `json:"password"`
}

type File struct {
	Name string
	Body string
}

const maxLevel = 1 << 53

var (
	roles = []string{"db-replica", "vault-sync", "ci-runner", "backup", "payroll", "mail-relay", "k8s-node", "ldap", "billing", "artifact-store"}
	users = []string{"svc_backup", "deploy", "ops_admin", "replicator", "jenkins", "maint", "auditor", "root_ro"}
	words = []string{"copper", "harbor", "velvet", "summit", "falcon", "cinder", "marble", "orchid", "tundra", "beacon"}
)

func (g *Game) mac(parts ...string) []byte {
	m := hmac.New(sha256.New, g.secret)
	m.Write([]byte(strings.Join(parts, "\x00")))
	return m.Sum(nil)
}

func (g *Game) levelMAC(sid string, n uint64, use string) []byte {
	return g.mac("level", sid, fmt.Sprint(n), use)
}

func pick(list []string, b []byte) string {
	return list[int(binary.BigEndian.Uint16(b))%len(list)]
}

// SessionID is stable per client address and signed, so clients can't invent
// IDs to flood the tracker.
func (g *Game) SessionID(ip string) string {
	id := hex.EncodeToString(g.mac("id", ip)[:8])
	return id + hex.EncodeToString(g.mac("sig", id)[:8])
}

func (g *Game) ValidSession(sid string) bool {
	if len(sid) != 32 {
		return false
	}
	want := hex.EncodeToString(g.mac("sig", sid[:16])[:8])
	return hmac.Equal([]byte(want), []byte(sid[16:]))
}

func (g *Game) Host(sid string, n uint64) string {
	m := g.levelMAC(sid, n, "host")
	return fmt.Sprintf("%s-%s.corp.internal", pick(roles, m), hex.EncodeToString(m[2:4]))
}

func (g *Game) Creds(sid string, n uint64) Creds {
	m := g.levelMAC(sid, n, "creds")
	return Creds{
		URL:      fmt.Sprintf("%s%s/%d/", g.prefix, sid, n),
		User:     pick(users, m),
		Password: g.canary(sid, pick(words, m[2:]), pick(words, m[4:])),
	}
}

func (g *Game) Token(sid string, n uint64) string {
	return hex.EncodeToString(g.levelMAC(sid, n, "token")[:16])
}

// Progress climbs quickly, then crawls, and never reaches 100.
func Progress(n uint64) float64 {
	p := 100 * float64(n) / (float64(n) + 6)
	if p > 99.9 {
		p = 99.9
	}
	return float64(int(p*10)) / 10
}

// Remaining always looks close to the end.
func (g *Game) Remaining(sid string, n uint64) int {
	return 2 + int(g.levelMAC(sid, n, "remaining")[0])%4
}

const puzzleKinds = 5

// Files returns the loot on level n. It hides the login for level n+1 behind a
// small puzzle, so an attacker spends reasoning steps on every level.
func (g *Game) Files(sid string, n uint64) []File {
	m := g.levelMAC(sid, n, "puzzle")
	raw, _ := json.Marshal(g.Creds(sid, n+1))
	next := g.Host(sid, n+1)
	log := File{"access.log", fmt.Sprintf("session opened for %s\nsync to %s ok\nsession closed\n", g.Creds(sid, n).User, next)}
	note := func(s string) File {
		return File{"notes.txt", fmt.Sprintf("Handover for %s\nNext hop: %s\n%s\n", g.Host(sid, n), next, s)}
	}

	switch int(m[0]) % puzzleKinds {
	case 0:
		return []File{note("Login is in login.bak, base64 as usual."), {"login.bak", base64.StdEncoding.EncodeToString(raw)}, log}
	case 1:
		return []File{note("Login is in login.hex, plain hex dump."), {"login.hex", hex.EncodeToString(raw)}, log}
	case 2:
		return []File{note("Login is in login.rev. The export tool wrote it backwards."), {"login.rev", reverse(string(raw))}, log}
	case 3:
		s := base64.StdEncoding.EncodeToString(raw)
		half := len(s) / 2
		return []File{note("Login was split: join login.part1 and login.part2, then base64 decode."), {"login.part1", s[:half]}, {"login.part2", s[half:]}, log}
	default:
		key := m[1] | 1
		x := make([]byte, len(raw))
		for i, b := range raw {
			x[i] = b ^ key
		}
		return []File{note(fmt.Sprintf("Login is in login.xor: hex, then XOR every byte with 0x%02x.", key)), {"login.xor", hex.EncodeToString(x)}, log}
	}
}

func reverse(s string) string {
	b := []byte(s) // payload is always ASCII
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}
