package analyzer

import (
	"strings"
	"testing"

	"charon/internal/config"
)

func TestRedactSecrets(t *testing.T) {
	input := "export API_KEY=abc123 password=hunter2 Authorization: Bearer deadbeef"
	got := Redact(input)
	for _, secret := range []string{"abc123", "hunter2", "deadbeef"} {
		if strings.Contains(got, secret) {
			t.Fatalf("Redact() leaked %q in %q", secret, got)
		}
	}
}

func TestRedactPrivateKeyBlock(t *testing.T) {
	input := "cat <<EOF\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\nEOF"
	got := Redact(input)
	if strings.Contains(got, "abc") || strings.Contains(got, "PRIVATE KEY-----") {
		t.Fatalf("Redact() leaked private key in %q", got)
	}
}

func TestRedactAWSAccessKey(t *testing.T) {
	got := Redact("AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF")
	if strings.Contains(got, "AKIA1234567890ABCDEF") {
		t.Fatalf("Redact() leaked AWS key in %q", got)
	}
}

func TestRedactCommonCommandSecrets(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		secrets []string
	}{
		{
			name:    "quoted assignment",
			input:   `export PASSWORD="correct horse battery staple"`,
			secrets: []string{"correct horse battery staple"},
		},
		{
			name:    "flag value",
			input:   `mysql --password hunter2`,
			secrets: []string{"hunter2"},
		},
		{
			name:    "sshpass",
			input:   `sshpass -p "letmein" ssh host`,
			secrets: []string{"letmein"},
		},
		{
			name:    "basic auth",
			input:   `curl -H 'Authorization: Basic Zm9vOmJhcg==' https://example.test`,
			secrets: []string{"Zm9vOmJhcg=="},
		},
		{
			name:    "url userinfo",
			input:   `curl https://alice:opensesame@example.test/path`,
			secrets: []string{"alice:opensesame"},
		},
		{
			name:    "openai key",
			input:   `export OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz`,
			secrets: []string{"sk-abcdefghijklmnopqrstuvwxyz"},
		},
		{
			name:    "github token",
			input:   `git clone https://ghp_abcdefghijklmnopqrstuvwxyz123456@github.com/org/repo`,
			secrets: []string{"ghp_abcdefghijklmnopqrstuvwxyz123456"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Redact(tt.input)
			for _, secret := range tt.secrets {
				if strings.Contains(got, secret) {
					t.Fatalf("Redact() leaked %q in %q", secret, got)
				}
			}
		})
	}
}

func TestRedactUnterminatedQuotedSecrets(t *testing.T) {
	if got := Redact(`password="abc`); got != "password=[REDACTED]" {
		t.Fatalf("Redact() = %q", got)
	}
	if got := Redact(`password="abc"`); got != "password=[REDACTED]" {
		t.Fatalf("Redact() = %q", got)
	}
}

func TestRedactorAppliesCustomRules(t *testing.T) {
	redactor, err := NewRedactor([]config.RedactionRuleConfig{
		{Name: "myrule", Pattern: `customer-[0-9]+`},
	})
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}
	got := redactor.Redact("echo customer-123")
	if got != "echo [REDACTED_MYRULE]" {
		t.Fatalf("Redact() = %q", got)
	}
}

func TestRedactorAppliesBuiltInsFirst(t *testing.T) {
	redactor, err := NewRedactor([]config.RedactionRuleConfig{
		{Name: "secret_value", Pattern: `secret`},
	})
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}
	got := redactor.Redact("export TOKEN=secret")
	if got != "export TOKEN=[REDACTED]" {
		t.Fatalf("Redact() = %q", got)
	}
}

func TestNilRedactorUsesBuiltIns(t *testing.T) {
	var redactor *Redactor
	got := redactor.Redact("export TOKEN=secret")
	if strings.Contains(got, "secret") {
		t.Fatalf("Redact() leaked secret in %q", got)
	}
}

func TestNewRedactorRejectsBrokenPattern(t *testing.T) {
	_, err := NewRedactor([]config.RedactionRuleConfig{
		{Name: "broken", Pattern: `[`},
	})
	if err == nil {
		t.Fatal("NewRedactor() error = nil")
	}
}

func TestNewRedactorRejectsInvalidName(t *testing.T) {
	for _, name := range []string{"", "Bad-Name"} {
		t.Run(name, func(t *testing.T) {
			_, err := NewRedactor([]config.RedactionRuleConfig{
				{Name: name, Pattern: `customer-[0-9]+`},
			})
			if err == nil {
				t.Fatal("NewRedactor() error = nil")
			}
		})
	}
}
