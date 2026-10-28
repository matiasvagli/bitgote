package tty

import (
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	keyInterrupt = 0x03 // ^C
	keyEOF       = 0x04 // ^D
	keyBackspace = 0x08 // ^H
	keyKill      = 0x15 // ^U
	keyDelete    = 0x7f
)

// readLine reads a line typed on a terminal in raw mode, doing the editing
// the terminal does in cooked mode: delete, backspace and ^U. It reads up to
// Enter and nothing past it.
//
// The line is kept in a buffer of capacity limit that never grows, so no
// copy of it is left behind, and the buffer is wiped on error. A line longer
// than limit fails with ErrTooLong; one with control characters, escape
// sequences (arrow keys) or invalid UTF-8 fails with ErrInvalidInput. Both
// are reported on Enter, so the rest of the line isn't left for the next
// reader, and ^U starts the line over. ^C fails with ErrInterrupted and ^D
// on an empty line with ErrCanceled.
//
// If echo is not nil, what goes into the buffer is shown on it.
func readLine(r io.ByteReader, echo io.Writer, limit int) ([]byte, error) {
	var (
		buf              = make([]byte, 0, limit)
		pend             [utf8.UTFMax]byte // a rune not fully read yet
		npend            int
		invalid, tooLong bool
	)
	defer clear(pend[:])
	erase := []byte("\b \b")
	show := func(b []byte) {
		if echo != nil {
			echo.Write(b)
		}
	}
	add := func(b []byte) {
		switch {
		case tooLong:
		case len(buf)+len(b) > limit:
			tooLong = true
		default:
			buf = append(buf, b...)
			show(buf[len(buf)-len(b):])
		}
	}
	fail := func(err error) ([]byte, error) {
		clear(buf[:cap(buf)])
		return nil, err
	}

	for {
		c, err := r.ReadByte()
		if err != nil {
			return fail(err)
		}
		if npend > 0 && utf8.RuneStart(c) {
			invalid = true // the pending rune was cut short
			npend = 0
		}
		if npend > 0 || c >= utf8.RuneSelf {
			pend[npend] = c
			npend++
			if !utf8.FullRune(pend[:npend]) {
				continue
			}
			ru, size := utf8.DecodeRune(pend[:npend])
			if (ru == utf8.RuneError && size == 1) || unicode.IsControl(ru) {
				invalid = true
			} else {
				add(pend[:size])
			}
			npend = 0
			continue
		}

		switch c {
		case '\r', '\n':
			switch {
			case invalid:
				return fail(ErrInvalidInput)
			case tooLong:
				return fail(ErrTooLong)
			}
			return buf, nil
		case keyInterrupt:
			return fail(ErrInterrupted)
		case keyEOF:
			if len(buf) == 0 && !invalid && !tooLong {
				return fail(ErrCanceled)
			}
			invalid = true
		case keyBackspace, keyDelete:
			if len(buf) > 0 {
				_, size := utf8.DecodeLastRune(buf)
				clear(buf[len(buf)-size:])
				buf = buf[:len(buf)-size]
				show(erase)
			}
		case keyKill:
			for range utf8.RuneCount(buf) {
				show(erase)
			}
			clear(buf)
			buf = buf[:0]
			invalid, tooLong = false, false
		default:
			if c < ' ' {
				invalid = true
			} else {
				add([]byte{c})
			}
		}
	}
}

// isYes reports whether answer is "s", "si" or "sí", in any case.
func isYes(answer []byte) bool {
	switch strings.ToLower(strings.TrimSpace(string(answer))) {
	case "s", "si", "sí":
		return true
	}
	return false
}

// parseChoice reads an answer to Approve.
func parseChoice(answer []byte) Choice {
	if isYes(answer) {
		return ChoiceOnce
	}
	switch strings.ToLower(strings.TrimSpace(string(answer))) {
	case "t", "toda":
		return ChoiceSession
	}
	return ChoiceNo
}

// maxMask is how many stars mask shows: a long paste doesn't fill the screen
// or wrap the line.
const maxMask = 32

// mask is the echo for what the human must not see: it turns what readLine
// shows into one star per character, and lets its erasures through. What it
// is given never reaches w.
type mask struct {
	w io.Writer
	n int // characters in the line
}

func (m *mask) Write(b []byte) (int, error) {
	if string(b) == "\b \b" {
		if m.n > 0 {
			if m.n <= maxMask {
				m.w.Write(b)
			}
			m.n--
		}
		return len(b), nil
	}
	if m.n < maxMask {
		m.w.Write([]byte{'*'})
	}
	m.n++
	return len(b), nil
}
