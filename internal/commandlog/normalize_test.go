package commandlog

import (
	"bytes"
	"strings"
	"testing"
)

func TestExtractCommandsHandlesLineEditing(t *testing.T) {
	raw := []byte("echp\x7fo hello\nbad command\x15pwd\r")
	got := extractCommands(t, raw, Limits{}).Commands
	want := []string{"echo hello", "pwd"}
	assertCommands(t, got, want)
}

func TestExtractCommandsDropsInterruptedLine(t *testing.T) {
	raw := []byte("cat /etc/shadow\x03\nls -la\n")
	got := extractCommands(t, raw, Limits{}).Commands
	want := []string{"ls -la"}
	assertCommands(t, got, want)
}

func TestExtractCommandsHandlesPastedScript(t *testing.T) {
	raw := []byte("whoami\nid\nprintf 'done'\n")
	got := extractCommands(t, raw, Limits{}).Commands
	want := []string{"whoami", "id", "printf 'done'"}
	assertCommands(t, got, want)
}

func TestExtractCommandsSkipsANSISequences(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want []string
	}{
		{
			name: "up arrow leaves no residue",
			raw:  []byte("history\x1b[A\n"),
			want: []string{"history"},
		},
		{
			name: "csi with parameters",
			raw:  []byte("echo\x1b[1;5C ok\n"),
			want: []string{"echo ok"},
		},
		{
			name: "osc title with bell",
			raw:  []byte("printf hi\x1b]0;title\a\n"),
			want: []string{"printf hi"},
		},
		{
			name: "osc title with string terminator",
			raw:  []byte("echo\x1b]0;title\x1b\\ done\n"),
			want: []string{"echo done"},
		},
		{
			name: "escape followed by single byte",
			raw:  []byte("ab\x1bcdef\n"),
			want: []string{"abdef"},
		},
		{
			name: "escape sequence between real input",
			raw:  []byte("ec\x1b[Aho\n"),
			want: []string{"echo"},
		},
		{
			name: "unterminated osc does not swallow later lines",
			raw:  []byte("\x1b]0;titlecat /etc/shadow\nwhoami\n"),
			want: []string{"whoami"},
		},
		{
			name: "unterminated csi does not swallow later lines",
			raw:  []byte("\x1b[1;2\nid\n"),
			want: []string{"id"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractCommands(t, tt.raw, Limits{}).Commands
			assertCommands(t, got, tt.want)
		})
	}
}

func TestExtractCommandsPerCommandTruncation(t *testing.T) {
	result := extractCommands(t, []byte("abcdef\nok\n"), Limits{MaxCommandBytes: 3})
	assertCommands(t, result.Commands, []string{"abc", "ok"})
	if !result.Truncated {
		t.Fatal("Result.Truncated = false")
	}
	if !result.Commands[0].Truncated {
		t.Fatal("first command Truncated = false")
	}
	if result.Commands[1].Truncated {
		t.Fatal("second command Truncated = true")
	}
}

func TestExtractCommandsDoesNotSpliceAfterOversizedRune(t *testing.T) {
	result := extractCommands(t, []byte("1234567\xf0\x9f\x98\x80x\n"), Limits{MaxCommandBytes: 8})
	assertCommands(t, result.Commands, []string{"1234567"})
	if !result.Truncated {
		t.Fatal("Result.Truncated = false")
	}
	if !result.Commands[0].Truncated {
		t.Fatal("command Truncated = false")
	}
}

func TestExtractCommandsTotalBudgetStops(t *testing.T) {
	result := extractCommands(t, []byte("abc\nabcdef\nnext\n"), Limits{MaxTotalBytes: 5})
	assertCommands(t, result.Commands, []string{"abc", "ab"})
	if !result.Truncated {
		t.Fatal("Result.Truncated = false")
	}
	if result.Commands[0].Truncated {
		t.Fatal("first command Truncated = true")
	}
	if !result.Commands[1].Truncated {
		t.Fatal("second command Truncated = false")
	}
}

func TestExtractCommandsTotalBudgetExactFitIsNotTruncated(t *testing.T) {
	result := extractCommands(t, []byte("abc\nxy"), Limits{MaxTotalBytes: 5})
	assertCommands(t, result.Commands, []string{"abc", "xy"})
	if result.Truncated {
		t.Fatal("Result.Truncated = true")
	}
	for i, command := range result.Commands {
		if command.Truncated {
			t.Fatalf("Commands[%d].Truncated = true", i)
		}
	}
}

func TestExtractCommandsMaxRawBytesStopsControlFlood(t *testing.T) {
	const maxRawBytes = 1024
	noise := strings.Repeat("\x1b[31m\n\x00\r\t", 10*1024*1024/8)
	reader := &countingReader{r: strings.NewReader(noise)}

	result, err := ExtractCommands(reader, Limits{MaxRawBytes: maxRawBytes})
	if err != nil {
		t.Fatalf("ExtractCommands() error = %v", err)
	}
	if !result.Truncated {
		t.Fatal("Result.Truncated = false")
	}
	if len(result.Commands) != 0 {
		t.Fatalf("len(Commands) = %d: %#v", len(result.Commands), result.Commands[:min(len(result.Commands), 3)])
	}
	if reader.n > maxRawBytes {
		t.Fatalf("read %d raw bytes, want <= %d", reader.n, maxRawBytes)
	}
}

func TestExtractCommandsMaxCommandsStops(t *testing.T) {
	result := extractCommands(t, []byte("a\nb\nc\n"), Limits{MaxCommands: 2})
	assertCommands(t, result.Commands, []string{"a", "b"})
	if !result.Truncated {
		t.Fatal("Result.Truncated = false")
	}
}

func TestExtractCommandsNonPositiveLimitsAreUnlimited(t *testing.T) {
	line := strings.Repeat("a", 2048)
	result := extractCommands(t, []byte(line+"\n"), Limits{MaxCommandBytes: 0, MaxTotalBytes: -1})
	assertCommands(t, result.Commands, []string{line})
	if result.Truncated {
		t.Fatal("Result.Truncated = true")
	}
	if result.Commands[0].Truncated {
		t.Fatal("command Truncated = true")
	}
}

func TestExtractCommandsHugeSingleLineIsBounded(t *testing.T) {
	result, err := ExtractCommands(strings.NewReader(strings.Repeat("a", 10*1024*1024)), Limits{MaxCommandBytes: 1024})
	if err != nil {
		t.Fatalf("ExtractCommands() error = %v", err)
	}
	assertCommands(t, result.Commands, []string{strings.Repeat("a", 1024)})
	if !result.Truncated {
		t.Fatal("Result.Truncated = false")
	}
	if !result.Commands[0].Truncated {
		t.Fatal("command Truncated = false")
	}
}

type countingReader struct {
	r *strings.Reader
	n int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.n += int64(n)
	return n, err
}

func extractCommands(t *testing.T, raw []byte, limits Limits) Result {
	t.Helper()
	result, err := ExtractCommands(bytes.NewReader(raw), limits)
	if err != nil {
		t.Fatalf("ExtractCommands() error = %v", err)
	}
	return result
}

func assertCommands(t *testing.T, got []Command, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Ordinal != i+1 {
			t.Fatalf("got[%d].Ordinal = %d", i, got[i].Ordinal)
		}
		if got[i].Text != want[i] {
			t.Fatalf("got[%d].Text = %q, want %q", i, got[i].Text, want[i])
		}
	}
}
