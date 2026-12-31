package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A recording holds whatever a terminal showed, so it can hold sequences that
// act on the terminal of the person who plays it: write the clipboard, make
// the terminal type an answer, print, change the title, clear the scrollback.
// termFilter lets through printable text and the few sequences that only draw
// on the screen (an allow-list), and takes out everything else.

const (
	// maxSeq is the longest ESC or CSI sequence held; a longer one is taken out.
	maxSeq = 128
	// maxString is how much of an unfinished OSC, DCS, APC, PM or SOS string is
	// taken out. What follows is shown as text: an unfinished string must not be
	// able to hide the rest of a recording.
	maxString = 4096
	// maxCastLine is the longest line of a recording that is read.
	maxCastLine = 16 << 20
)

type filterState int

const (
	ground filterState = iota
	inEsc
	inCSI
	inString
)

// termFilter keeps its state between calls, because a sequence may be split
// between two events.
type termFilter struct {
	// text lets no sequence through at all, and turns a carriage return into a
	// line end, so that text written over is still seen.
	text bool

	state   filterState
	seq     []rune
	str     int
	cr      bool
	removed int
	out     strings.Builder

	// what the kept sequences left changed, for closing
	alt, hidden, margins, sgr, lines bool
}

func (f *termFilter) filter(s string) string {
	f.out.Reset()
	for _, r := range s {
		f.next(r)
	}
	return f.out.String()
}

func (f *termFilter) next(r rune) {
	switch f.state {
	case inEsc:
		switch {
		case r >= 0x20 && r <= 0x2f:
			f.hold(r)
		case len(f.seq) == 1 && r == '[':
			f.hold(r)
			f.state = inCSI
		case len(f.seq) == 1 && strings.ContainsRune("]PX^_", r):
			f.startString()
		case r >= 0x30 && r <= 0x7e:
			f.hold(r)
			f.finish()
		default: // a control or a character that ends the sequence unfinished
			f.drop()
			f.ground(r)
		}
	case inCSI:
		switch {
		case r >= 0x20 && r <= 0x3f:
			f.hold(r)
		case r >= 0x40 && r <= 0x7e:
			f.hold(r)
			f.finish()
		default:
			f.drop()
			f.ground(r)
		}
	case inString:
		switch {
		case r == 0x07 || r == 0x18 || r == 0x1a || r == 0x9c: // BEL, CAN, SUB, ST
			f.state = ground
		case isControl(r): // also ESC, of which ESC \ is the usual end
			f.state = ground
			f.ground(r)
		default:
			if f.str++; f.str >= maxString {
				f.state = ground
			}
		}
	default:
		f.ground(r)
	}
}

func isControl(r rune) bool { return r < 0x20 || (r >= 0x7f && r <= 0x9f) }

// isBidi reports characters that change the order in which text is shown.
func isBidi(r rune) bool {
	return r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

func (f *termFilter) ground(r rune) {
	switch {
	case r == 0x1b:
		f.state, f.seq = inEsc, append(f.seq[:0], r)
	case r == 0x9b:
		f.state, f.seq = inCSI, append(f.seq[:0], 0x1b, '[')
	case r == 0x90 || r == 0x98 || r == 0x9d || r == 0x9e || r == 0x9f:
		f.startString()
	case r == '\n':
		f.cr = false
		f.out.WriteRune(r)
	case r == '\r' && f.text:
		f.cr = true
	case r == '\b' && f.text:
	case r == '\r' || r == '\b':
		f.out.WriteRune(r)
	case isControl(r) && r != '\t':
		f.removed++
	default:
		if f.cr {
			f.cr = false
			f.out.WriteByte('\n')
		}
		if isBidi(r) {
			f.removed++
			r = utf8.RuneError
		}
		f.out.WriteRune(r)
	}
}

func (f *termFilter) hold(r rune) {
	if f.seq = append(f.seq, r); len(f.seq) > maxSeq {
		f.drop()
	}
}

func (f *termFilter) drop() {
	f.state = ground
	f.removed++
}

func (f *termFilter) startString() {
	f.state, f.str = inString, 0
	f.removed++
}

// finish decides about a complete sequence. Only a complete one is ever
// written, and always in its 7-bit form.
func (f *termFilter) finish() {
	if f.state == ground { // hold took it out: it was too long
		return
	}
	s := string(f.seq)
	if s == "\x1b\\" { // the end of a string that was counted when it began
		f.state = ground
		return
	}
	if f.text || !f.draws(s) {
		f.drop()
		return
	}
	f.state = ground
	f.out.WriteString(s)
}

var csiParams = regexp.MustCompile(`^[0-9]{0,4}([;:][0-9]{0,4})*$`)

// draws reports whether a complete sequence only draws on the screen, and
// notes what it leaves changed.
func (f *termFilter) draws(s string) bool {
	switch s {
	case "\x1b7", "\x1b8", "\x1bD", "\x1bE", "\x1bM":
		return true
	case "\x1b(0", "\x1b(B": // line drawing on and off
		f.lines = s == "\x1b(0"
		return true
	case "\x1b[?25h", "\x1b[?25l": // cursor
		f.hidden = s == "\x1b[?25l"
		return true
	case "\x1b[?1049h", "\x1b[?1049l": // alternate screen
		f.alt = s == "\x1b[?1049h"
		return true
	}
	if !strings.HasPrefix(s, "\x1b[") {
		return false
	}
	params, final := s[2:len(s)-1], s[len(s)-1]
	if !csiParams.MatchString(params) || (final != 'm' && strings.Contains(params, ":")) {
		return false
	}
	switch final {
	case 'm':
		f.sgr = true
		return true
	case 'H', 'f': // position
		return strings.Count(params, ";") <= 1
	case 'r': // scrolling region
		f.margins = true
		return strings.Count(params, ";") <= 1
	case 'J': // not 3, which clears the scrollback
		return params == "" || params == "0" || params == "1" || params == "2"
	case '@', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'K', 'L', 'M', 'P', 'S', 'T', 'X', '`', 'a', 'd', 'e':
		return !strings.Contains(params, ";")
	}
	return false
}

// closing is what puts the terminal back when a recording ends in the middle
// of a full-screen program, "" when nothing was left changed.
func (f *termFilter) closing() string {
	var s string
	if f.margins {
		s += "\x1b7\x1b[r\x1b8"
	}
	if f.alt {
		s += "\x1b[?1049l"
	}
	if f.hidden {
		s += "\x1b[?25h"
	}
	if f.lines {
		s += "\x1b(B"
	}
	if f.sgr {
		s += "\x1b[0m"
	}
	return s
}

var errNotCast = errors.New("the answer is not an asciicast v2 recording")

const (
	// maxSide bounds the size a recording may ask of a terminal; more is cut to it.
	maxSide = 1000
	// maxNotes and maxNote bound the markers kept for a message.
	maxNotes = 100
	maxNote  = 500
)

// castNote is a marker of a recording, fit for a message.
type castNote struct {
	at   float64
	text string
}

// castReport is what renderCast says about a recording.
type castReport struct {
	// changed counts what was taken out or changed.
	changed int
	// notes are the first markers, and more says how many follow them.
	notes []castNote
	more  int
}

var resizeRE = regexp.MustCompile(`^([0-9]+)x([0-9]+)$`)

// side is one side of a size, cut to maxSide.
func side(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n > maxSide { // digits only, so an error is a number too large
		return maxSide
	}
	return n
}

// cleanHeader makes every key and every string of a decoded header printable:
// a player may show them, and an escaped control character is one again once
// it is decoded. It counts the characters it changed.
func cleanHeader(v any, changed *int) any {
	switch x := v.(type) {
	case string:
		return clean(x, changed)
	case []any:
		for i := range x {
			x[i] = cleanHeader(x[i], changed)
		}
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[clean(k, changed)] = cleanHeader(e, changed)
		}
		return out
	}
	return v
}

// encodeJSON is v on one line, without the escapes meant for HTML.
func encodeJSON(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // strings, numbers, lists and maps of them only
	return bytes.TrimSpace(b.Bytes())
}

// renderCast reads an asciicast v2 recording and writes it filtered: as an
// asciicast again, or, with text, only the text that was shown. Events of a
// kind it does not know are left out and counted.
func renderCast(r io.Reader, w io.Writer, text bool) (castReport, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxCastLine)
	bw := bufio.NewWriterSize(w, 64<<10)
	f := &termFilter{text: text}
	var rep castReport
	header, line := false, 0
	last := json.RawMessage("0")
	event := func(at json.RawMessage, kind, data string) {
		if !text {
			_, _ = fmt.Fprintf(bw, "[%s, %q, %s]\n", at, kind, encodeJSON(data))
		}
	}
	ends := byte('\n')
	for sc.Scan() {
		line++
		ln := bytes.TrimSpace(sc.Bytes())
		if len(ln) == 0 {
			continue
		}
		if !header {
			var h map[string]any
			dec := json.NewDecoder(bytes.NewReader(ln))
			dec.UseNumber()
			if !json.Valid(ln) || dec.Decode(&h) != nil || h["version"] != json.Number("2") {
				return castReport{}, errNotCast
			}
			header = true
			for _, k := range []string{"width", "height"} {
				if n, ok := h[k].(json.Number); ok {
					if v, err := n.Float64(); err != nil || v > maxSide {
						h[k] = maxSide
						rep.changed++
					}
				}
			}
			out := encodeJSON(cleanHeader(h, &rep.changed))
			if !text {
				_, _ = bw.Write(append(out, '\n'))
			}
			continue
		}
		var e []json.RawMessage
		var at float64
		var kind, data string
		if json.Unmarshal(ln, &e) != nil || len(e) != 3 || json.Unmarshal(e[0], &at) != nil ||
			json.Unmarshal(e[1], &kind) != nil || json.Unmarshal(e[2], &data) != nil {
			return castReport{}, fmt.Errorf("%w: line %d is not an event", errNotCast, line)
		}
		last = append(last[:0:0], e[0]...)
		switch kind {
		case "o":
			out := f.filter(data)
			if out == "" {
				continue
			}
			if text {
				_, _ = bw.WriteString(out)
				ends = out[len(out)-1]
			}
			event(e[0], kind, out)
		case "m":
			data = clean(data, &rep.changed)
			event(e[0], kind, data)
			if len(rep.notes) == maxNotes {
				rep.more++
				continue
			}
			if rs := []rune(data); len(rs) > maxNote {
				data = string(rs[:maxNote]) + "..."
			}
			rep.notes = append(rep.notes, castNote{at, data})
		case "r":
			m := resizeRE.FindStringSubmatch(data)
			if m == nil {
				rep.changed++
				continue
			}
			size := fmt.Sprintf("%dx%d", side(m[1]), side(m[2]))
			if size != data {
				rep.changed++
			}
			event(e[0], kind, size)
		default:
			rep.changed++
		}
		if _, err := bw.Write(nil); err != nil { // bufio keeps the first error
			return castReport{}, err
		}
	}
	if err := sc.Err(); err != nil {
		return castReport{}, fmt.Errorf("%w: %v", errNotCast, err)
	}
	if !header {
		return castReport{}, errNotCast
	}
	if f.state == inEsc || f.state == inCSI {
		f.drop()
	}
	if text && ends != '\n' {
		_ = bw.WriteByte('\n')
	}
	if c := f.closing(); c != "" {
		event(last, "o", c)
	}
	rep.changed += f.removed
	return rep, bw.Flush()
}

// printable is s with every character a terminal could act on replaced.
func printable(s string) string {
	var n int
	return clean(s, &n)
}

// clean is printable, and adds how many characters it replaced to changed.
func clean(s string, changed *int) string {
	return strings.Map(func(r rune) rune {
		if isControl(r) || isBidi(r) || r == 0x2028 || r == 0x2029 {
			*changed++
			return '?'
		}
		return r
	}, s)
}
