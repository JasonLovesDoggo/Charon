package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"charon/internal/analyzer"
	"charon/internal/commandlog"
)

func TestLimitStringsBytes(t *testing.T) {
	got := limitStringsBytes([]string{"abc", "def", "ghi"}, 5)
	want := []string{"abc", "de"}
	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if got := limitStringsBytes([]string{"abc"}, 0); got != nil {
		t.Fatalf("limitStringsBytes() = %#v", got)
	}
}

func TestWriteCommandSidecarRedactsFindingCommands(t *testing.T) {
	rawPath := filepath.Join(t.TempDir(), "session.stdin.raw")
	if err := os.WriteFile(rawPath, []byte("export TOKEN=rule-secret\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	commands := []commandlog.Command{
		{Ordinal: 1, Text: "export TOKEN=rule-secret"},
	}
	findings := []analyzer.Finding{
		{
			RuleName:  "secret",
			Command:   "export TOKEN=rule-secret",
			RiskLevel: analyzer.RiskHigh,
			Evidence:  "token=rule-secret",
		},
	}
	facts, _, _ := prepareCommandFacts(commands, findings)
	path, err := writeCommandSidecar(rawPath, facts)
	if err != nil {
		t.Fatalf("writeCommandSidecar() error = %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if strings.Contains(string(body), "rule-secret") {
		t.Fatalf("sidecar leaked secret: %s", body)
	}
}

func TestPrepareCommandFactsRedactsFindingSecrets(t *testing.T) {
	commands := []commandlog.Command{
		{Ordinal: 1, Text: "curl -H 'Authorization: Bearer deadbeef' https://example.test"},
	}
	findings := []analyzer.Finding{
		{
			RuleName:  "secret",
			Command:   "curl -H 'Authorization: Bearer deadbeef' https://example.test",
			RiskLevel: analyzer.RiskHigh,
			Evidence:  "token=abc123",
			Categories: []string{
				"credential_access",
			},
		},
	}
	_, _, redactedFindings := prepareCommandFacts(commands, findings)
	if len(redactedFindings) != 1 {
		t.Fatalf("len(redactedFindings) = %d", len(redactedFindings))
	}
	for _, secret := range []string{"deadbeef", "abc123"} {
		if strings.Contains(redactedFindings[0].Command, secret) || strings.Contains(redactedFindings[0].Evidence, secret) {
			t.Fatalf("prepareCommandFacts() leaked %q in %#v", secret, redactedFindings[0])
		}
	}
	if redactedFindings[0].Categories[0] != "credential_access" {
		t.Fatalf("Categories = %#v", redactedFindings[0].Categories)
	}
}
