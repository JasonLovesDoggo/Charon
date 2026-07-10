package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"charon/internal/testutil"
)

func TestLoadValidConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "charon.toml")
	writeConfig(t, path, `
[listen]
address = "127.0.0.1:2022"
host_key_path = "/keys/proxy"

[logs]
directory = "/logs"

[database]
path = "/data/charon.db"

[upstream]
host = "upstream"
port = 2222
username = "demo"
password = "demo"
host_key_fingerprint = "SHA256:abc"

[[users]]
username = "alice"
password_hash = "`+testutil.PasswordHash(t, "secret")+`"
`)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if cfg.Listen.Address != "127.0.0.1:2022" {
		t.Fatalf("Listen.Address = %q", cfg.Listen.Address)
	}
	if cfg.LogStyle != "json" {
		t.Fatalf("LogStyle = %q", cfg.LogStyle)
	}
	if cfg.Analysis.Workers != 1 {
		t.Fatalf("Analysis.Workers = %d", cfg.Analysis.Workers)
	}
	if cfg.Upstream.Address() != "upstream:2222" {
		t.Fatalf("Upstream.Address() = %q", cfg.Upstream.Address())
	}
	timeout, err := cfg.Upstream.TimeoutDuration()
	if err != nil {
		t.Fatalf("Upstream.TimeoutDuration() error = %v", err)
	}
	if timeout != 30*time.Second {
		t.Fatalf("Upstream.TimeoutDuration() = %v", timeout)
	}
	lookback, err := cfg.Correlation.LookbackDuration()
	if err != nil {
		t.Fatalf("Correlation.LookbackDuration() error = %v", err)
	}
	if lookback.Hours() != 168 {
		t.Fatalf("Correlation.LookbackDuration() = %v", lookback)
	}
}

func TestLoadShippedExamples(t *testing.T) {
	for _, path := range []string{
		"../../examples/charon.toml",
	} {
		t.Run(path, func(t *testing.T) {
			if _, err := Load(path); err != nil {
				t.Fatalf("Load(%q) error = %v", path, err)
			}
		})
	}
}

func TestDefaultsSetsMaxCommandBytes(t *testing.T) {
	cfg := Defaults()
	if cfg.Analysis.MaxCommandBytes != 65536 {
		t.Fatalf("Analysis.MaxCommandBytes = %d", cfg.Analysis.MaxCommandBytes)
	}
	if cfg.Analysis.MaxCommands != 10000 {
		t.Fatalf("Analysis.MaxCommands = %d", cfg.Analysis.MaxCommands)
	}
	if cfg.Analysis.MaxRawLogBytes != 64<<20 {
		t.Fatalf("Analysis.MaxRawLogBytes = %d", cfg.Analysis.MaxRawLogBytes)
	}
}

func TestLoadAnalyzerConfigDoesNotRequireProxyConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "charon.toml")
	writeConfig(t, path, `
log_style = "text"

[database]
path = "/data/charon.db"

[analysis]
enabled = true
provider = "openai_compatible"
base_url = "https://openrouter.ai/api/v1"
timeout = "30s"
workers = 1
backpressure_log_interval = "30s"
max_transcript_bytes = 200000
redact = true

[analysis.screener]
model = "qwen/qwen3.6-flash"
reasoning_effort = "low"

[analysis.investigator]
model = "openai/gpt-5.5-20260423"
reasoning_effort = "high"

[correlation]
enabled = true
lookback = "7d"
max_sessions_per_requester = 50
min_risk_for_investigation = "medium"
`)

	if _, err := LoadAnalyzer(path); err != nil {
		t.Fatalf("LoadAnalyzer() error = %v", err)
	}
	if _, err := LoadProxy(path); err == nil {
		t.Fatal("LoadProxy() error = nil")
	}
}

func TestAnalysisConfigResolveAPIKeyAndActive(t *testing.T) {
	t.Run("api key set wins over env fallback", func(t *testing.T) {
		t.Setenv(AnalyzerAPIKeyEnv, "from-env")
		cfg := Defaults().Analysis
		cfg.Enabled = true
		cfg.APIKey = "from-config"

		if got := cfg.ResolveAPIKey(); got != "from-config" {
			t.Fatalf("ResolveAPIKey() = %q", got)
		}
		if !cfg.Active() {
			t.Fatal("Active() = false")
		}
	})

	t.Run("empty api key falls back to env", func(t *testing.T) {
		t.Setenv(AnalyzerAPIKeyEnv, "from-env")
		cfg := Defaults().Analysis
		cfg.Enabled = true

		if got := cfg.ResolveAPIKey(); got != "from-env" {
			t.Fatalf("ResolveAPIKey() = %q", got)
		}
		if !cfg.Active() {
			t.Fatal("Active() = false")
		}
	})

	t.Run("enabled without key is inactive", func(t *testing.T) {
		t.Setenv(AnalyzerAPIKeyEnv, "")
		cfg := Defaults().Analysis
		cfg.Enabled = true

		if got := cfg.ResolveAPIKey(); got != "" {
			t.Fatalf("ResolveAPIKey() = %q", got)
		}
		if cfg.Active() {
			t.Fatal("Active() = true")
		}
	})

	t.Run("key with disabled flag is inactive", func(t *testing.T) {
		cfg := Defaults().Analysis
		cfg.Enabled = false
		cfg.APIKey = "from-config"

		if got := cfg.ResolveAPIKey(); got != "from-config" {
			t.Fatalf("ResolveAPIKey() = %q", got)
		}
		if cfg.Active() {
			t.Fatal("Active() = true")
		}
	})
}

func TestLoadRejectsMissingUpstreamAuth(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "charon.toml")
	writeConfig(t, path, `
[listen]
host_key_path = "/keys/proxy"

[upstream]
host = "upstream"
username = "demo"
host_key_fingerprint = "SHA256:abc"

[[users]]
username = "alice"
password_hash = "`+testutil.PasswordHash(t, "secret")+`"
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil")
	}
	if !strings.Contains(err.Error(), "upstream.password or upstream.private_key_path") {
		t.Fatalf("Load() error = %v", err)
	}
}

func TestLoadRejectsUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "charon.toml")
	writeConfig(t, path, `
[listen]
address = "127.0.0.1:2022"
host_key_path = "/keys/proxy"

[logs]
directory = "/logs"

[database]
path = "/data/charon.db"

[upstream]
host = "upstream"
port = 2222
username = "demo"
password = "demo"
host_key_fingerprint = "SHA256:abc"

[analysis]
unknown_option = "nope"

[analysis.screener]
run_on = "every_session"

[[users]]
username = "alice"
password_hash = "`+testutil.PasswordHash(t, "secret")+`"
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil")
	}
	for _, want := range []string{
		"unknown config keys",
		"analysis.unknown_option",
		"analysis.screener.run_on",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("Load() error = %v, missing %q", err, want)
		}
	}
}

func TestLoadRejectsUserPlaintextPassword(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "charon.toml")
	writeConfig(t, path, `
[listen]
address = "127.0.0.1:2022"
host_key_path = "/keys/proxy"

[logs]
directory = "/logs"

[database]
path = "/data/charon.db"

[upstream]
host = "upstream"
port = 2222
username = "demo"
password = "demo"
host_key_fingerprint = "SHA256:abc"

[[users]]
username = "alice"
password = "secret"
`)

	_, err := Load(path)
	if err == nil {
		t.Fatal("Load() error = nil")
	}
	for _, want := range []string{
		"unknown config keys",
		"users.password",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("Load() error = %v, missing %q", err, want)
		}
	}
}

func TestValidateRejectsBrokenDurations(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.HostKeyPath = "/keys/proxy"
	cfg.Upstream.Host = "upstream"
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = "SHA256:abc"
	cfg.Users = []UserConfig{{Username: "alice", PasswordHash: testutil.PasswordHash(t, "secret")}}
	cfg.Upstream.Timeout = "eventually"
	cfg.Analysis.Timeout = "eventually"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil")
	}
	for _, want := range []string{
		"upstream.timeout",
		"analysis.timeout",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate() error = %v, missing %q", err, want)
		}
	}
}

func TestValidateRejectsBrokenCorrelationLookback(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.HostKeyPath = "/keys/proxy"
	cfg.Upstream.Host = "upstream"
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = "SHA256:abc"
	cfg.Users = []UserConfig{{Username: "alice", PasswordHash: testutil.PasswordHash(t, "secret")}}
	cfg.Correlation.Lookback = "last week"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil")
	}
	if !strings.Contains(err.Error(), "correlation.lookback") {
		t.Fatalf("Validate() error = %v", err)
	}
}

func TestValidateRejectsNonPositiveDurations(t *testing.T) {
	cfg := Defaults()
	cfg.Listen.HostKeyPath = "/keys/proxy"
	cfg.Upstream.Host = "upstream"
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = "SHA256:abc"
	cfg.Users = []UserConfig{{Username: "alice", PasswordHash: testutil.PasswordHash(t, "secret")}}
	cfg.Upstream.Timeout = "0s"
	cfg.Analysis.Timeout = "0s"
	cfg.Analysis.BackpressureLogInterval = "-1s"
	cfg.Correlation.Lookback = "0d"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil")
	}
	for _, want := range []string{
		"upstream.timeout must be positive",
		"analysis.timeout must be positive",
		"analysis.backpressure_log_interval must be positive",
		"correlation.lookback must be positive",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate() error = %v, missing %q", err, want)
		}
	}
}

func TestValidateRejectsUnknownRiskLevels(t *testing.T) {
	cfg := validTestConfig(t)
	cfg.Correlation.MinRiskForInvestigation = "spicy"
	cfg.Analysis.StaticRules = []StaticRuleConfig{
		{Name: "bad", Pattern: ".*", RiskLevel: "yikes"},
	}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil")
	}
	for _, want := range []string{
		"correlation.min_risk_for_investigation",
		"analysis.static_rules[0].risk_level",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate() error = %v, missing %q", err, want)
		}
	}
}

func TestValidateRejectsBrokenAnalysisLimits(t *testing.T) {
	cfg := validTestConfig(t)
	cfg.Analysis.MaxTranscriptBytes = 0
	cfg.Analysis.MaxCommandBytes = 0
	cfg.Analysis.MaxRawLogBytes = 0
	cfg.Analysis.MaxCommands = 0
	cfg.Analysis.Provider = "native"
	cfg.Analysis.Redact = false

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil")
	}
	for _, want := range []string{
		"analysis.max_transcript_bytes",
		"analysis.max_command_bytes",
		"analysis.max_raw_log_bytes",
		"analysis.max_commands",
		"analysis.provider",
		"analysis.redact=false",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate() error = %v, missing %q", err, want)
		}
	}
}

func TestValidateRejectsBrokenRedactionRules(t *testing.T) {
	cfg := validTestConfig(t)
	cfg.Analysis.RedactionRules = []RedactionRuleConfig{
		{Name: "", Pattern: "[a-z]+"},
		{Name: "Bad-Name", Pattern: "("},
	}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil")
	}
	for _, want := range []string{
		"analysis.redaction_rules[0].name",
		"analysis.redaction_rules[1].name",
		"analysis.redaction_rules[1].pattern",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("Validate() error = %v, missing %q", err, want)
		}
	}
}

func TestValidateRejectsUnknownLogStyle(t *testing.T) {
	cfg := validTestConfig(t)
	cfg.LogStyle = "xml"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil")
	}
	if !strings.Contains(err.Error(), "log_style") {
		t.Fatalf("Validate() error = %v", err)
	}
}

func writeConfig(t *testing.T, path string, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
}

func validTestConfig(t testing.TB) Config {
	t.Helper()
	cfg := Defaults()
	cfg.Listen.HostKeyPath = "/keys/proxy"
	cfg.Upstream.Host = "upstream"
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = "SHA256:abc"
	cfg.Users = []UserConfig{{Username: "alice", PasswordHash: testutil.PasswordHash(t, "secret")}}
	return cfg
}
