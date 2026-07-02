package commandlog

import (
	"strings"
	"unicode/utf8"
)

type Command struct {
	Text    string
	Ordinal int
}

func ExtractCommands(raw []byte) []Command {
	var commands []Command
	var line []rune
	flush := func() {
		text := strings.TrimSpace(string(line))
		line = line[:0]
		if text == "" {
			return
		}
		commands = append(commands, Command{Ordinal: len(commands) + 1, Text: text})
	}

	for i := 0; i < len(raw); {
		switch raw[i] {
		case '\r', '\n':
			flush()
			i++
		case '\b', '\x7f':
			if len(line) > 0 {
				line = line[:len(line)-1]
			}
			i++
		case '\x03':
			line = line[:0]
			i++
		case '\x15':
			line = line[:0]
			i++
		case '\x1b':
			i = skipEscapeSequence(raw, i)
		default:
			r, size := utf8.DecodeRune(raw[i:])
			if r >= ' ' || r == '\t' {
				line = append(line, r)
			}
			i += size
		}
	}
	flush()
	return commands
}

func skipEscapeSequence(raw []byte, start int) int {
	if start+1 >= len(raw) {
		return start + 1
	}

	// A line boundary always ends escape parsing. Real CSI/OSC sequences never
	// span a newline, so stopping here bounds the damage of a malformed or
	// unterminated sequence: an attacker cannot hide the rest of the session
	// behind a bare `ESC [` or `ESC ]` that never terminates.
	switch raw[start+1] {
	case '[':
		for i := start + 2; i < len(raw); i++ {
			if raw[i] == '\n' || raw[i] == '\r' {
				return i
			}
			if raw[i] >= 0x40 && raw[i] <= 0x7e {
				return i + 1
			}
		}
		return len(raw)
	case ']':
		for i := start + 2; i < len(raw); i++ {
			if raw[i] == '\n' || raw[i] == '\r' {
				return i
			}
			if raw[i] == '\a' {
				return i + 1
			}
			if raw[i] == '\x1b' && i+1 < len(raw) && raw[i+1] == '\\' {
				return i + 2
			}
		}
		return len(raw)
	default:
		return start + 2
	}
}
