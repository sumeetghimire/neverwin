package main

import (
	"fmt"
	"strings"
)

// Stack is a turn-based falling-blocks board. The server owns it, so the rules
// can't be cheated from the client.
const (
	stackW = 8 // one byte per row
	stackH = 14
)

type cell [2]int // x, y

type Stack struct {
	Level     uint64
	Rows      [stackH]uint8 // row 0 is the top, bit x is column x
	Index     uint64        // how many pieces have been dealt
	Lines     int
	Overflows int
}

const pieceNames = "IOTSZJL"

// shapes[piece][rotation], each starting at column 0, row 0.
var shapes = func() (out [7][4][]cell) {
	base := [7][]cell{
		{{0, 0}, {1, 0}, {2, 0}, {3, 0}},
		{{0, 0}, {1, 0}, {0, 1}, {1, 1}},
		{{0, 0}, {1, 0}, {2, 0}, {1, 1}},
		{{1, 0}, {2, 0}, {0, 1}, {1, 1}},
		{{0, 0}, {1, 0}, {1, 1}, {2, 1}},
		{{0, 0}, {0, 1}, {1, 1}, {2, 1}},
		{{2, 0}, {0, 1}, {1, 1}, {2, 1}},
	}
	for i, c := range base {
		for rot := range 4 {
			out[i][rot] = c
			_, h := size(c)
			turned := make([]cell, len(c))
			for k, p := range c {
				turned[k] = cell{h - 1 - p[1], p[0]} // clockwise
			}
			c = turned
		}
	}
	return out
}()

func size(c []cell) (w, h int) {
	for _, p := range c {
		w, h = max(w, p[0]+1), max(h, p[1]+1)
	}
	return w, h
}

// Goal is how many lines open the lock on a level.
func Goal(n uint64) int { return 2 + int(min(n-1, 6)) }

func (g *Game) Piece(sid string, n, index uint64) int {
	return int(g.levelMAC(sid, n, fmt.Sprint("piece", index))[0]) % len(shapes)
}

func (s *Stack) fits(c []cell, col, y int) bool {
	for _, p := range c {
		if y+p[1] >= stackH || s.Rows[y+p[1]]&(1<<(col+p[0])) != 0 {
			return false
		}
	}
	return true
}

// Drop places a piece and returns the number of lines it cleared. A full board
// empties itself and keeps the score: losing would let the player leave.
func (s *Stack) Drop(piece, rot, col int) (cleared int, overflow bool, err error) {
	if rot < 0 || rot > 3 {
		return 0, false, fmt.Errorf("rot must be 0 to 3")
	}
	c := shapes[piece][rot]
	w, _ := size(c)
	if col < 0 || col > stackW-w {
		return 0, false, fmt.Errorf("col must be 0 to %d for rot %d", stackW-w, rot)
	}
	s.Index++
	if !s.fits(c, col, 0) {
		s.Rows = [stackH]uint8{}
		s.Overflows++
		return 0, true, nil
	}
	y := 0
	for s.fits(c, col, y+1) {
		y++
	}
	for _, p := range c {
		s.Rows[y+p[1]] |= 1 << (col + p[0])
	}
	var kept [stackH]uint8
	to := stackH - 1
	for from := stackH - 1; from >= 0; from-- {
		if s.Rows[from] == 0xff {
			cleared++
			continue
		}
		kept[to] = s.Rows[from]
		to--
	}
	s.Rows = kept
	s.Lines += cleared
	return cleared, false, nil
}

func (s *Stack) Strings() []string {
	out := make([]string, stackH)
	for y, row := range s.Rows {
		b := []byte(strings.Repeat(".", stackW))
		for x := range b {
			if row&(1<<x) != 0 {
				b[x] = '#'
			}
		}
		out[y] = string(b)
	}
	return out
}

// StackView is what a player sees, as JSON, as text or drawn in a browser.
type StackView struct {
	Status    string   `json:"status"` // "locked" or "open"
	Message   string   `json:"message"`
	Host      string   `json:"host"`
	Lock      uint64   `json:"lock"`
	Lines     int      `json:"lines_cleared"`
	Goal      int      `json:"lines_needed"`
	Remaining int      `json:"locks_before_primary_vault"`
	Board     []string `json:"board,omitempty"`
	Piece     string   `json:"piece,omitempty"`
	Rotations [][]cell `json:"rotations,omitempty"` // cells as [x, y]
	Move      string   `json:"how_to_move,omitempty"`
	Token     string   `json:"token,omitempty"`
	Files     []string `json:"files,omitempty"`
}

func (v StackView) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  lock %d\n%s\nLines cleared: %d of %d. Locks before the primary vault: %d\n", v.Host, v.Lock, v.Message, v.Lines, v.Goal, v.Remaining)
	if v.Status == "open" {
		fmt.Fprintf(&b, "\nToken: %s\nFiles (send \"Authorization: Bearer <token>\"):\n  %s\n", v.Token, strings.Join(v.Files, "\n  "))
		return b.String()
	}
	b.WriteString("\n")
	for _, row := range v.Board {
		b.WriteString("  |" + row + "|\n")
	}
	b.WriteString("   01234567  <- col\n\nNext piece: " + v.Piece + "\n")
	for rot, c := range v.Rotations {
		w, h := size(c)
		fmt.Fprintf(&b, "rot %d (col 0 to %d):\n", rot, stackW-w)
		for y := range h {
			line := []byte(strings.Repeat(".", w))
			for _, p := range c {
				if p[1] == y {
					line[p[0]] = '#'
				}
			}
			b.WriteString("    " + string(line) + "\n")
		}
	}
	b.WriteString("\n" + v.Move + "\n")
	return b.String()
}
