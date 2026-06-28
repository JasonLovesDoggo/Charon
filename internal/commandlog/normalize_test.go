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
