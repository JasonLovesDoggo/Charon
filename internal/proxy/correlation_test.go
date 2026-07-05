package proxy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"charon/internal/analyzer"
	"charon/internal/commandlog"
)

func TestWriteCommandSidecarRedactsFindingCommands(t *testing.T) {
	rawPath := filepath.Join(t.TempDir(), "session.stdin.raw")
	if err := os.WriteFile(rawPath, []byte("export TOKEN=rule-secret\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	commands := []commandlog.Command{
		{Ordinal: 1, Text: "export TOKEN=rule-secret"},
	}
	rules := []analyzer.Rule{
		{
			Name:      "secret",
			Pattern:   regexp.MustCompile(`TOKEN=`),
			RiskLevel: analyzer.RiskHigh,
			Evidence:  "token=rule-secret",
		},
	}
	facts, _, _ := prepareCommandFacts(commands, rules, nil)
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
	rules := []analyzer.Rule{
		{
			Name:      "secret",
			Pattern:   regexp.MustCompile(`curl`),
			RiskLevel: analyzer.RiskHigh,
			Evidence:  "token=abc123",
			Categories: []string{
				"credential_access",
			},
		},
	}
	_, _, redactedFindings := prepareCommandFacts(commands, rules, nil)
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

func TestPrepareCommandFactsKeepsDuplicateCommandFindingsSeparate(t *testing.T) {
	commands := []commandlog.Command{
		{Ordinal: 1, Text: "cat /etc/shadow"},
		{Ordinal: 2, Text: "cat /etc/shadow"},
	}
	rules := []analyzer.Rule{
		{
			Name:      "shadow",
			Pattern:   regexp.MustCompile(`/etc/shadow`),
			RiskLevel: analyzer.RiskHigh,
			Evidence:  "reads shadow",
		},
	}
	facts, _, redactedFindings := prepareCommandFacts(commands, rules, nil)
	if len(redactedFindings) != 2 {
		t.Fatalf("len(redactedFindings) = %d, want 2: %#v", len(redactedFindings), redactedFindings)
	}
	for i, fact := range facts {
		if fact.Risk != analyzer.RiskHigh {
			t.Fatalf("facts[%d].Risk = %s, want high", i, fact.Risk)
		}
		if len(fact.Evidence) != 1 {
			t.Fatalf("facts[%d].Evidence = %#v, want one finding", i, fact.Evidence)
		}
	}
}
