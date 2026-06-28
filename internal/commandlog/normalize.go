package commandlog

import "strings"

type Command struct {
	Ordinal int
	Text    string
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

	for _, r := range string(raw) {
		switch r {
		case '\r', '\n':
			flush()
		case '\b', '\x7f':
			if len(line) > 0 {
				line = line[:len(line)-1]
			}
		case '\x03':
			line = line[:0]
		case '\x15':
			line = line[:0]
		default:
			if r >= ' ' || r == '\t' {
				line = append(line, r)
			}
		}
	}
	flush()
	return commands
}
