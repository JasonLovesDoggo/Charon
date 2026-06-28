package analyzer

import (
	"strings"
	"testing"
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

func TestRedactFindingsRemovesCommandSecrets(t *testing.T) {
	got := RedactFindings([]Finding{
		{
			RuleName:  "secret",
			Command:   "curl -H 'Authorization: Bearer deadbeef' https://example.test",
			RiskLevel: RiskHigh,
			Evidence:  "token=abc123",
			Categories: []string{
				"credential_access",
			},
		},
	})
	if len(got) != 1 {
		t.Fatalf("len(got) = %d", len(got))
	}
	for _, secret := range []string{"deadbeef", "abc123"} {
		if strings.Contains(got[0].Command, secret) || strings.Contains(got[0].Evidence, secret) {
			t.Fatalf("RedactFindings() leaked %q in %#v", secret, got[0])
		}
	}
	if got[0].Categories[0] != "credential_access" {
		t.Fatalf("Categories = %#v", got[0].Categories)
	}
}
