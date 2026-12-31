package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

func TestFilterKeepsWhatDrawsAndTakesOutTheRest(t *testing.T) {
	for name, tc := range map[string]struct {
		in, want string
		removed  int
	}{
		"text":                                  {"a é 漢\tb\r\n", "a é 漢\tb\r\n", 0},
		"colour":                                {"\x1b[1;38;5;12mx\x1b[0m", "\x1b[1;38;5;12mx\x1b[0m", 0},
		"colour with colons":                    {"\x1b[38:2::1:2:3mx", "\x1b[38:2::1:2:3mx", 0},
		"cursor and erase":                      {"\x1b[2;5H\x1b[K\x1b[2J\x1b[A", "\x1b[2;5H\x1b[K\x1b[2J\x1b[A", 0},
		"alternate screen":                      {"\x1b[?1049h\x1b[?25l", "\x1b[?1049h\x1b[?25l", 0},
		"clipboard, BEL end":                    {"a\x1b]52;c;ZXZpbA==\x07b", "ab", 1},
		"clipboard, ST end":                     {"a\x1b]52;c;ZXZpbA==\x1b\\b", "ab", 1},
		"title":                                 {"\x1b]0;t\x07x", "x", 1},
		"hyperlink":                             {"\x1b]8;;https://x.example\x1b\\x\x1b]8;;\x1b\\", "x", 2},
		"DCS request":                           {"\x1bP$qm\x1b\\x", "x", 1},
		"APC PM SOS":                            {"\x1b_a\x1b\\\x1b^b\x1b\\\x1bXc\x1b\\x", "x", 3},
		"device attributes":                     {"\x1b[c\x1b[>c\x1b[=cx", "x", 3},
		"status report":                         {"\x1b[6n\x1b[5n\x1b[?6nx", "x", 3},
		"window operation":                      {"\x1b[21t\x1b[8;1;1tx", "x", 2},
		"print":                                 {"\x1b[5i\x1b[4ix", "x", 2},
		"scrollback":                            {"\x1b[3J\x1b[2;3Jx", "x", 2},
		"reset":                                 {"\x1bc\x1b[!px", "x", 2},
		"mouse, paste, keys":                    {"\x1b[?1000h\x1b[?2004h\x1b[?1h\x1b[>4;1mx", "x", 4},
		"repeat":                                {"a\x1b[9999bx", "ax", 1},
		"huge number":                           {"\x1b[99999999Lx", "x", 1},
		"C1 CSI becomes 7-bit":                  {"\u009b31mx\u009b6n", "\x1b[31mx", 1},
		"C1 OSC":                                {"\u009d52;c;QQ==\u009cx", "x", 1},
		"bell and other controls":               {"a\x07\x00\x0e\x7f\u0085b", "ab", 5},
		"direction override":                    {"a\u202eb\u2066c", "a\ufffdb\ufffdc", 2},
		"sequence cut by a line":                {"\x1b[3\nx", "\nx", 1},
		"sequence cut by another":               {"\x1b[3\x1b[32mx", "\x1b[32mx", 1},
		"unfinished string hides only its line": {"\x1b]0;hidden\nnext line", "\nnext line", 1},
		"other charset":                         {"\x1b(0q\x1b(B\x1b(Ax", "\x1b(0q\x1b(Bx", 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := &termFilter{}
			if got := f.filter(tc.in); got != tc.want || f.removed != tc.removed {
				t.Fatalf("got %q (%d removed), want %q (%d)", got, f.removed, tc.want, tc.removed)
			}
		})
	}
}

func TestFilterUnfinishedStringEndsAtTheBound(t *testing.T) {
	f := &termFilter{}
	got := f.filter("\x1b]0;" + strings.Repeat("x", maxString) + "SEEN")
	if !strings.HasSuffix(got, "SEEN") || len(got) > 20 {
		t.Fatalf("%d characters, %.40q", len(got), got)
	}
	f = &termFilter{}
	if got := f.filter("\x1b[" + strings.Repeat("1;", maxSeq) + "mSEEN"); !strings.HasSuffix(got, "SEEN") || strings.Contains(got, "\x1b") {
		t.Fatalf("%q", got)
	}
}

var keptRE = regexp.MustCompile("\x1b(\\[[0-9;:]*[@A-HJ-MPSTXadefmr`]|\\[\\?(25|1049)[hl]|[78DEM]|\\([0B])")

// Whatever comes in, and wherever it is split, what goes out holds complete
// allowed sequences and printable text only.
func TestFilterRandomInput(t *testing.T) {
	parts := []string{"\x1b", "[", "]", "P", "_", "\\", "\x07", "\u009b", "\u009d", "\u009c", "\u0090", "?", ">", "!", "$", " ", "0", "3", "25", "1049", ";", ":",
		"h", "l", "m", "n", "c", "t", "i", "J", "H", "r", "(", "B", "a", "é", "\n", "\r", "\b", "\x18", "\x00", "52;c;QQ==", "\u202e"}
	rnd := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		var in []string
		for n := rnd.Intn(30); n >= 0; n-- {
			in = append(in, parts[rnd.Intn(len(parts))])
		}
		for _, text := range []bool{false, true} {
			whole := (&termFilter{text: text}).filter(strings.Join(in, ""))
			f, split := &termFilter{text: text}, ""
			for _, p := range in {
				split += f.filter(p)
			}
			if whole != split {
				t.Fatalf("%q: whole %q, split %q", in, whole, split)
			}
			rest := whole
			if !text {
				rest = keptRE.ReplaceAllString(whole, "")
			}
			for _, r := range rest {
				if isBidi(r) || (isControl(r) && r != '\n' && r != '\t' && (text || (r != '\r' && r != '\b'))) {
					t.Fatalf("%q let %U through (text %v): %q", in, r, text, whole)
				}
			}
		}
	}
}

func castLines(t *testing.T, s string) (events [][3]any) {
	t.Helper()
	for i, ln := range strings.Split(strings.TrimSpace(s), "\n") {
		if i == 0 {
			if !json.Valid([]byte(ln)) {
				t.Fatalf("header %q", ln)
			}
			continue
		}
		var e [3]any
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("line %d %q: %v", i, ln, err)
		}
		events = append(events, e)
	}
	return events
}

func TestRenderCast(t *testing.T) {
	in := `{"version": 2, "width": 80, "height": 24, "title": "t` + "\u009b" + `6n"}
[0.5, "o", "a\u001b]52;c;"]
[0.6, "o", "QQ==\u0007b <&>"]
[0.7, "b", "G11hYmM="]
[0.8, "r", "100x30"]
[0.9, "m", "status\u001b[6n"]
[1.25, "o", "\u001b[?1049h\u001b[?25l"]
[2.5, "z", "x"]
`
	var out bytes.Buffer
	rep, err := renderCast(strings.NewReader(in), &out, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out.String() {
		if isControl(r) && r != '\n' {
			t.Fatalf("%U in the asciicast itself: %q", r, out.String())
		}
	}
	ev := castLines(t, out.String())
	want := [][3]any{{0.5, "o", "a"}, {0.6, "o", "b <&>"}, {0.8, "r", "100x30"}, {0.9, "m", "status?[6n"},
		{1.25, "o", "\x1b[?1049h\x1b[?25l"}, {2.5, "o", "\x1b[?1049l\x1b[?25h"}}
	if len(ev) != len(want) {
		t.Fatalf("%v", ev)
	}
	for i := range want {
		if ev[i] != want[i] {
			t.Errorf("event %d: %q, want %q", i, ev[i], want[i])
		}
	}
	if rep.changed != 5 { // the clipboard string, two unknown events, a character of the title and one of the marker
		t.Errorf("changed %d", rep.changed)
	}
}

// An escaped control character is one again once a player has decoded the header.
func TestRenderCastHeader(t *testing.T) {
	in := `{"version":2,"width":70000,"height":24,"title":"a\u001b]0;x\u0007","env":{"TE\u001bRM":"\u009b6n","SHELL":"/bin/sh"},` +
		`"theme":{"fg":"#fff\u007f"},"x-krateo":{"command":["sh","\u001b[6n\u202e"],"tty":true},"timestamp":1768467600}` + "\n"
	var out bytes.Buffer
	rep, err := renderCast(strings.NewReader(in), &out, false)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"env":{"SHELL":"/bin/sh","TE?RM":"?6n"},"height":24,"theme":{"fg":"#fff?"},"timestamp":1768467600,` +
		`"title":"a?]0;x?","version":2,"width":1000,"x-krateo":{"command":["sh","?[6n?"],"tty":true}}` + "\n"
	if out.String() != want || rep.changed != 8 {
		t.Fatalf("%d changed, %s", rep.changed, out.String())
	}
}

func TestRenderCastResize(t *testing.T) {
	in := "{\"version\":2}\n[1,\"r\",\"100x30\"]\n[2,\"r\",\"1001x1000\"]\n[3,\"r\",\"80x99999999999999999999999\"]\n[4,\"r\",\"-1x5\"]\n[5,\"r\",\"\\u001b[6n\"]\n"
	var out bytes.Buffer
	rep, err := renderCast(strings.NewReader(in), &out, false)
	if err != nil {
		t.Fatal(err)
	}
	ev := castLines(t, out.String())
	if len(ev) != 3 || ev[0][2] != "100x30" || ev[1][2] != "1000x1000" || ev[2][2] != "80x1000" || rep.changed != 4 {
		t.Fatalf("%d changed, %v", rep.changed, ev)
	}
}

func TestRenderCastNotes(t *testing.T) {
	in := "{\"version\":2}\n[1.5,\"m\",\"limit\\u001b[6n\"]\n" + strings.Repeat("[2,\"m\",\""+strings.Repeat("x", maxNote+1)+"\"]\n", maxNotes+2)
	for _, text := range []bool{false, true} {
		rep, err := renderCast(strings.NewReader(in), &bytes.Buffer{}, text)
		if err != nil || len(rep.notes) != maxNotes || rep.more != 3 || rep.notes[0] != (castNote{1.5, "limit?[6n"}) || len(rep.notes[1].text) != maxNote+3 {
			t.Fatalf("%v: %d notes and %d more", err, len(rep.notes), rep.more)
		}
	}
}

func TestFilterClosing(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                         "",
		"\x1b[31mx":                     "\x1b[0m",
		"\x1b[?25l":                     "\x1b[?25h",
		"\x1b[?25l\x1b[?25h":            "",
		"\x1b[?1049h":                   "\x1b[?1049l",
		"\x1b[?1049h\x1b[?1049l":        "",
		"\x1b(0q":                       "\x1b(B",
		"\x1b(0q\x1b(B":                 "",
		"\x1b[2;5r":                     "\x1b7\x1b[r\x1b8",
		"\x1b[2;5r\x1b[?1049h\x1b[?25l": "\x1b7\x1b[r\x1b8\x1b[?1049l\x1b[?25h",
	} {
		f := &termFilter{}
		f.filter(in)
		if got := f.closing(); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestRenderCastAsText(t *testing.T) {
	in := `{"version": 2}
[0, "o", "\u001b[31mred\u001b[0m\r\n10%\r"]
[1, "o", "20%\r\n\u001b[2J\u001b[Hend"]
`
	var out bytes.Buffer
	if _, err := renderCast(strings.NewReader(in), &out, true); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "red\n10%\n20%\nend\n" {
		t.Fatalf("%q", got)
	}
}

func TestRenderCastRefusesWhatIsNoRecording(t *testing.T) {
	for _, in := range []string{"", "<html></html>\n", `{"version":3}` + "\n", "[1,\"o\",\"x\"]\n",
		"{\"version\":2}\nnot json\n", "{\"version\":2}\n[\"1\",\"o\",\"x\"]\n", "{\"version\":2}\n[1,\"o\"]\n",
		"{\"version\":2}\n[1,\"o\",\"" + strings.Repeat("x", maxCastLine) + "\"]\n"} {
		if _, err := renderCast(strings.NewReader(in), &bytes.Buffer{}, false); !errors.Is(err, errNotCast) {
			t.Errorf("%.40q: %v", in, err)
		}
	}
}
