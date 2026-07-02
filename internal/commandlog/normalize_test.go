package commandlog

import "testing"

func TestExtractCommandsHandlesLineEditing(t *testing.T) {
	raw := []byte("echp\x7fo hello\nbad command\x15pwd\r")
	got := ExtractCommands(raw)
	want := []string{"echo hello", "pwd"}
	assertCommands(t, got, want)
}

func TestExtractCommandsDropsInterruptedLine(t *testing.T) {
	raw := []byte("cat /etc/shadow\x03\nls -la\n")
	got := ExtractCommands(raw)
	want := []string{"ls -la"}
	assertCommands(t, got, want)
}

func TestExtractCommandsHandlesPastedScript(t *testing.T) {
	raw := []byte("whoami\nid\nprintf 'done'\n")
	got := ExtractCommands(raw)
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
			got := ExtractCommands(tt.raw)
			assertCommands(t, got, tt.want)
		})
	}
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
