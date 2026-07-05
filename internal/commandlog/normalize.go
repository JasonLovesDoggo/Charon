package commandlog

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

type Command struct {
	Text      string
	Ordinal   int
	Truncated bool
}

// Limits bound the work ExtractCommands does. Every field is a safety valve
// against a hostile client that streams a giant or pathological transcript; a
// zero value means "no limit" for that dimension. When any limit trips, the
// affected command (and Result) is marked Truncated rather than dropped silently.
type Limits struct {
	MaxCommandBytes int64 // cap on one reconstructed command; a bigger paste is truncated
	MaxTotalBytes   int64 // cap on total emitted command bytes across the session
	MaxRawBytes     int64 // cap on bytes read from r, so control-byte floods can't spin forever
	MaxCommands     int   // cap on number of commands emitted
}

type Result struct {
	Commands  []Command
	Truncated bool
}

// ExtractCommands reconstructs the commands a user typed from the raw stdin byte
// stream of an interactive SSH session. It is not a simple line split: the raw
// stream is what the client's terminal sent keystroke by keystroke, so it is full
// of in-band editing (backspace, Ctrl-C, Ctrl-U) and ANSI escape sequences that a
// human never "typed" as text. To recover the actual command we replay that
// editing against a line buffer, exactly as a terminal would, and only the
// settled line at each newline becomes a command.
//
// It streams through a bufio.Reader instead of reading the whole log into memory,
// and enforces limits as it goes, because this runs at connection teardown on
// attacker-controlled input: a naive []byte + regexp approach let a client pin CPU
// and memory by pasting megabytes. See Limits for the specific bounds.
//
// The flush and appendRune closures return true to mean "stop reading" (a hard
// limit was hit); an io error other than EOF is returned to the caller.
func ExtractCommands(r io.Reader, limits Limits) (Result, error) {
	var result Result
	var line []byte        // the command being reconstructed, as edited so far
	var lineTruncated bool // this line hit MaxCommandBytes/MaxTotalBytes; stop growing it
	var emittedBytes int64 // running total of bytes across finished commands

	clearLine := func() {
		line = line[:0]
		lineTruncated = false
	}
	flush := func() bool {
		text := strings.TrimSpace(string(line))
		truncated := lineTruncated
		clearLine()
		if text == "" {
			return false
		}
		result.Commands = append(result.Commands, Command{
			Ordinal:   len(result.Commands) + 1,
			Text:      text,
			Truncated: truncated,
		})
		emittedBytes += int64(len(text))
		if limits.MaxCommands > 0 && len(result.Commands) >= limits.MaxCommands {
			result.Truncated = true
			return true
		}
		return false
	}
	appendRune := func(r rune) bool {
		if lineTruncated {
			return false
		}
		if r < ' ' && r != '\t' {
			return false
		}
		size := runeBytes(r)
		lineBytes := int64(len(line))
		if limits.MaxCommandBytes > 0 && lineBytes+size > limits.MaxCommandBytes {
			lineTruncated = true
			result.Truncated = true
			return false
		}
		if limits.MaxTotalBytes > 0 && emittedBytes+lineBytes+size > limits.MaxTotalBytes {
			lineTruncated = true
			result.Truncated = true
			return true
		}
		line = utf8.AppendRune(line, r)
		return false
	}

	if limits.MaxRawBytes > 0 {
		r = &io.LimitedReader{R: r, N: limits.MaxRawBytes}
	}
	reader := bufio.NewReader(r)
	stop := false
	for !stop {
		b, err := reader.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return result, err
		}
		switch b {
		case '\r', '\n':
			// Enter: the current line is a finished command.
			stop = flush()
		case '\b', '\x7f':
			// Backspace / delete: drop the last rune. Skipped once the line is
			// truncated so we never edit a prefix we already stopped trusting.
			if !lineTruncated && len(line) > 0 {
				_, size := utf8.DecodeLastRune(line)
				line = line[:len(line)-size]
			}
		case '\x03':
			// Ctrl-C: the user abandoned the line without running it.
			clearLine()
		case '\x15':
			// Ctrl-U: kill the whole line back to the start.
			clearLine()
		case '\x1b':
			// ESC begins an ANSI escape sequence (arrow keys, colors, etc.), which
			// is terminal control, not typed text. Skip it; a sequence that runs to
			// a newline still ends the command (see skipEscapeSequence).
			endsLine, err := skipEscapeSequence(reader)
			if err != nil {
				return result, err
			}
			if endsLine {
				stop = flush()
			}
		default:
			// Printable input. ASCII is the overwhelmingly common case, so take it
			// directly; only fall back to multi-byte UTF-8 decoding when the byte
			// is not self-contained, which needs the reader to re-read the rune.
			if b < utf8.RuneSelf {
				stop = appendRune(rune(b))
				continue
			}
			if err := reader.UnreadByte(); err != nil {
				return result, err
			}
			r, _, err := reader.ReadRune()
			if err != nil {
				if errors.Is(err, io.EOF) {
					stop = true
					continue
				}
				return result, err
			}
			stop = appendRune(r)
		}
	}
	flush() // emit whatever was typed after the last newline (no trailing Enter)
	// If the raw-byte cap was the reason we stopped, the transcript is incomplete
	// even if no single command tripped a limit, so mark the whole result truncated.
	if limited, ok := r.(*io.LimitedReader); ok && limited.N == 0 {
		result.Truncated = true
	}
	return result, nil
}

func runeBytes(r rune) int64 {
	size := utf8.RuneLen(r)
	if size > 0 {
		return int64(size)
	}
	return int64(len(string(r)))
}

func skipEscapeSequence(r *bufio.Reader) (bool, error) {
	next, err := r.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}
	// A line boundary always ends escape parsing. Real CSI/OSC sequences never
	// span a newline, so stopping here bounds the damage of a malformed or
	// unterminated sequence: an attacker cannot hide the rest of the session
	// behind a bare `ESC [` or `ESC ]` that never terminates.
	switch next {
	case '[':
		for {
			b, err := r.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return false, nil
				}
				return false, err
			}
			if b == '\n' || b == '\r' {
				return true, nil
			}
			if b >= 0x40 && b <= 0x7e {
				return false, nil
			}
		}
	case ']':
		for {
			b, err := r.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return false, nil
				}
				return false, err
			}
			if b == '\n' || b == '\r' {
				return true, nil
			}
			if b == '\a' {
				return false, nil
			}
			if b != '\x1b' {
				continue
			}
			b, err = r.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return false, nil
				}
				return false, err
			}
			if b == '\n' || b == '\r' {
				return true, nil
			}
			if b == '\\' {
				return false, nil
			}
		}
	default:
		return false, nil
	}
}
