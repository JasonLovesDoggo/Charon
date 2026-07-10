package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/bcrypt"
)

type Config struct {
	Listen      ListenConfig      `toml:"listen"`
	LogStyle    string            `toml:"log_style"`
	Logs        LogsConfig        `toml:"logs"`
	Database    DatabaseConfig    `toml:"database"`
	Upstream    UpstreamConfig    `toml:"upstream"`
	Users       []UserConfig      `toml:"users"`
	Correlation CorrelationConfig `toml:"correlation"`
	Analysis    AnalysisConfig    `toml:"analysis"`
	Forwarding  ForwardingConfig  `toml:"forwarding"`
}

type ListenConfig struct {
	Address     string `toml:"address"`
	HostKeyPath string `toml:"host_key_path"`
}

type LogsConfig struct {
	Directory string `toml:"directory"`
}

type DatabaseConfig struct {
	Path string `toml:"path"`
}

type UpstreamConfig struct {
	Host               string `toml:"host"`
	Username           string `toml:"username"`
	Password           string `toml:"password"`
	PrivateKeyPath     string `toml:"private_key_path"`
	PrivateKeyPass     string `toml:"private_key_passphrase"`
	KnownHostsPath     string `toml:"known_hosts_path"`
	HostKeyFingerprint string `toml:"host_key_fingerprint"`
	Timeout            string `toml:"timeout"`
	Port               int    `toml:"port"`
}

type ForwardingConfig struct {
	TCP   bool `toml:"tcp"`
	Agent bool `toml:"agent"`
	X11   bool `toml:"x11"`
}

type AnalysisConfig struct {
	Screener                AnalysisModelConfig   `toml:"screener"`
	Investigator            AnalysisModelConfig   `toml:"investigator"`
	Provider                string                `toml:"provider"`
	BaseURL                 string                `toml:"base_url"`
	APIKey                  string                `toml:"api_key"`
	Timeout                 string                `toml:"timeout"`
	BackpressureLogInterval string                `toml:"backpressure_log_interval"`
	StaticRules             []StaticRuleConfig    `toml:"static_rules"`
	RedactionRules          []RedactionRuleConfig `toml:"redaction_rules"`
	MaxTranscriptBytes      int64                 `toml:"max_transcript_bytes"`
	MaxCommandBytes         int64                 `toml:"max_command_bytes"`
	MaxRawLogBytes          int64                 `toml:"max_raw_log_bytes"`
	MaxCommands             int                   `toml:"max_commands"`
	Workers                 int                   `toml:"workers"`
	Redact                  bool                  `toml:"redact"`
	Enabled                 bool                  `toml:"enabled"`
}

type AnalysisModelConfig struct {
	Model           string `toml:"model"`
	ReasoningEffort string `toml:"reasoning_effort"`
}

type StaticRuleConfig struct {
	Name             string   `toml:"name"`
	Pattern          string   `toml:"pattern"`
	RiskLevel        string   `toml:"risk_level"`
	Evidence         string   `toml:"evidence"`
	Categories       []string `toml:"categories"`
	AttackTechniques []string `toml:"attack_techniques"`
}

type RedactionRuleConfig struct {
	Name    string `toml:"name"`
	Pattern string `toml:"pattern"`
}

type CorrelationConfig struct {
	Lookback                string `toml:"lookback"`
	MinRiskForInvestigation string `toml:"min_risk_for_investigation"`
	MaxSessionsPerRequester int    `toml:"max_sessions_per_requester"`
	Enabled                 bool   `toml:"enabled"`
}

type UserConfig struct {
	Username           string   `toml:"username"`
	PasswordHash       string   `toml:"password_hash"`
	AuthorizedKeys     []string `toml:"authorized_keys"`
	AuthorizedKeyFiles []string `toml:"authorized_key_files"`
}

func Load(path string) (Config, error) {
	return LoadProxy(path)
}

func LoadProxy(path string) (Config, error) {
	cfg, err := load(path)
	if err != nil {
		return Config{}, err
	}
	return cfg, cfg.ValidateProxy()
}

func LoadAnalyzer(path string) (Config, error) {
	cfg, err := load(path)
	if err != nil {
		return Config{}, err
	}
	return cfg, cfg.ValidateAnalyzer()
}

func load(path string) (Config, error) {
	cfg := Defaults()
	if _, err := os.Stat(path); err != nil {
		return Config{}, err
	}
	meta, err := toml.DecodeFile(path, &cfg)
	if err != nil {
		return Config{}, err
	}
	if keys := meta.Undecoded(); len(keys) > 0 {
		return Config{}, fmt.Errorf("unknown config keys: %s", formatTOMLKeys(keys))
	}
	return cfg, nil
}

func formatTOMLKeys(keys []toml.Key) string {
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		names = append(names, key.String())
	}
	return strings.Join(names, ", ")
}

func Defaults() Config {
	return Config{
		LogStyle: "json",
		Listen: ListenConfig{
			Address: "0.0.0.0:2022",
		},
		Logs: LogsConfig{
			Directory: "/var/log/charon/sessions",
		},
		Database: DatabaseConfig{
			Path: "/var/lib/charon/charon.db",
		},
		Upstream: UpstreamConfig{
			Port:    22,
			Timeout: "30s",
		},
		Analysis: AnalysisConfig{
			Provider:                "openai_compatible",
			BaseURL:                 "https://openrouter.ai/api/v1",
			Timeout:                 "30s",
			Workers:                 1,
			BackpressureLogInterval: "30s",
			MaxTranscriptBytes:      200000,
			MaxCommandBytes:         65536,
			MaxRawLogBytes:          64 << 20,
			MaxCommands:             10000,
			Redact:                  true,
			Screener: AnalysisModelConfig{
				Model:           "qwen/qwen3.6-flash",
				ReasoningEffort: "low",
			},
			Investigator: AnalysisModelConfig{
				Model:           "openai/gpt-5.5-20260423",
				ReasoningEffort: "high",
			},
		},
		Correlation: CorrelationConfig{
			Enabled:                 true,
			Lookback:                "7d",
			MaxSessionsPerRequester: 50,
			MinRiskForInvestigation: "medium",
		},
	}
}

func (c Config) Validate() error {
	return c.ValidateProxy()
}

func (c Config) ValidateProxy() error {
	var errs []error
	errs = append(errs, c.validateShared()...)
	if _, _, err := net.SplitHostPort(c.Listen.Address); err != nil {
		errs = append(errs, fmt.Errorf("listen.address: %w", err))
	}
	if c.Listen.HostKeyPath == "" {
		errs = append(errs, errors.New("listen.host_key_path is required"))
	}
	if c.Logs.Directory == "" {
		errs = append(errs, errors.New("logs.directory is required"))
	}
	if c.Upstream.Host == "" {
		errs = append(errs, errors.New("upstream.host is required"))
	}
	if c.Upstream.Port <= 0 || c.Upstream.Port > 65535 {
		errs = append(errs, errors.New("upstream.port must be 1-65535"))
	}
	if duration, err := c.Upstream.TimeoutDuration(); err != nil {
		errs = append(errs, fmt.Errorf("upstream.timeout: %w", err))
	} else if duration <= 0 {
		errs = append(errs, errors.New("upstream.timeout must be positive"))
	}
	if c.Upstream.Username == "" {
		errs = append(errs, errors.New("upstream.username is required"))
	}
	if c.Upstream.Password == "" && c.Upstream.PrivateKeyPath == "" {
		errs = append(errs, errors.New("upstream.password or upstream.private_key_path is required"))
	}
	if c.Upstream.KnownHostsPath == "" && c.Upstream.HostKeyFingerprint == "" {
		errs = append(errs, errors.New("upstream.known_hosts_path or upstream.host_key_fingerprint is required"))
	}
	if len(c.Users) == 0 {
		errs = append(errs, errors.New("at least one user is required"))
	}
	for i, user := range c.Users {
		if user.Username == "" {
			errs = append(errs, fmt.Errorf("users[%d].username is required", i))
		}
		if user.PasswordHash == "" && len(user.AuthorizedKeys) == 0 && len(user.AuthorizedKeyFiles) == 0 {
			errs = append(errs, fmt.Errorf("users[%d] needs password_hash, authorized_keys, or authorized_key_files", i))
		}
		if user.PasswordHash != "" {
			if _, err := bcrypt.Cost([]byte(user.PasswordHash)); err != nil {
				errs = append(errs, fmt.Errorf("users[%d].password_hash must be a bcrypt hash: %w", i, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (c Config) ValidateAnalyzer() error {
	return errors.Join(c.validateShared()...)
}

func (c Config) validateShared() []error {
	var errs []error
	if c.LogStyle != "json" && c.LogStyle != "text" {
		errs = append(errs, fmt.Errorf("log_style %q is invalid", c.LogStyle))
	}
	if c.Database.Path == "" {
		errs = append(errs, errors.New("database.path is required"))
	}
	if duration, err := c.Analysis.TimeoutDuration(); err != nil {
		errs = append(errs, fmt.Errorf("analysis.timeout: %w", err))
	} else if duration <= 0 {
		errs = append(errs, errors.New("analysis.timeout must be positive"))
	}
	if duration, err := c.Analysis.BackpressureInterval(); err != nil {
		errs = append(errs, fmt.Errorf("analysis.backpressure_log_interval: %w", err))
	} else if duration <= 0 {
		errs = append(errs, errors.New("analysis.backpressure_log_interval must be positive"))
	}
	if c.Analysis.Workers < 1 {
		errs = append(errs, errors.New("analysis.workers must be at least 1"))
	}
	if c.Analysis.Provider != "openai_compatible" {
		errs = append(errs, fmt.Errorf("analysis.provider %q is invalid", c.Analysis.Provider))
	}
	if !c.Analysis.Redact {
		errs = append(errs, errors.New("analysis.redact=false is not supported"))
	}
	if c.Analysis.MaxTranscriptBytes < 1 {
		errs = append(errs, errors.New("analysis.max_transcript_bytes must be at least 1"))
	}
	if c.Analysis.MaxCommandBytes < 1 {
		errs = append(errs, errors.New("analysis.max_command_bytes must be at least 1"))
	}
	if c.Analysis.MaxRawLogBytes < 1 {
		errs = append(errs, errors.New("analysis.max_raw_log_bytes must be at least 1"))
	}
	if c.Analysis.MaxCommands < 1 {
		errs = append(errs, errors.New("analysis.max_commands must be at least 1"))
	}
	if c.Correlation.MaxSessionsPerRequester < 1 {
		errs = append(errs, errors.New("correlation.max_sessions_per_requester must be at least 1"))
	}
	if !validRiskLevel(c.Correlation.MinRiskForInvestigation) {
		errs = append(errs, fmt.Errorf("correlation.min_risk_for_investigation %q is invalid", c.Correlation.MinRiskForInvestigation))
	}
	if duration, err := c.Correlation.LookbackDuration(); err != nil {
		errs = append(errs, fmt.Errorf("correlation.lookback: %w", err))
	} else if duration <= 0 {
		errs = append(errs, errors.New("correlation.lookback must be positive"))
	}
	for i, rule := range c.Analysis.StaticRules {
		if !validRiskLevel(rule.RiskLevel) {
			errs = append(errs, fmt.Errorf("analysis.static_rules[%d].risk_level %q is invalid", i, rule.RiskLevel))
		}
	}
	for i, rule := range c.Analysis.RedactionRules {
		if rule.Name == "" {
			errs = append(errs, fmt.Errorf("analysis.redaction_rules[%d].name is required", i))
		} else if !validRedactionRuleName.MatchString(rule.Name) {
			errs = append(errs, fmt.Errorf("analysis.redaction_rules[%d].name %q must match ^[a-z0-9_]+$", i, rule.Name))
		}
		if _, err := regexp.Compile(rule.Pattern); err != nil {
			errs = append(errs, fmt.Errorf("analysis.redaction_rules[%d].pattern: %w", i, err))
		}
	}
	return errs
}

var validRedactionRuleName = regexp.MustCompile(`^[a-z0-9_]+$`)

func validRiskLevel(level string) bool {
	switch level {
	case "none", "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}

func (u UpstreamConfig) Address() string {
	return net.JoinHostPort(u.Host, fmt.Sprintf("%d", u.Port))
}

func (u UpstreamConfig) TimeoutDuration() (time.Duration, error) {
	return time.ParseDuration(u.Timeout)
}

func (a AnalysisConfig) TimeoutDuration() (time.Duration, error) {
	return time.ParseDuration(a.Timeout)
}

// AnalyzerAPIKeyEnv is the environment variable the analyzer reads its API key
// from when analysis.api_key is not set in the config file.
const AnalyzerAPIKeyEnv = "CHARON_ANALYZER_API_KEY"

// ResolveAPIKey returns the analyzer API key, preferring an explicit
// analysis.api_key in the config and otherwise falling back to the
// CHARON_ANALYZER_API_KEY environment variable.
func (a AnalysisConfig) ResolveAPIKey() string {
	if a.APIKey != "" {
		return a.APIKey
	}
	return os.Getenv(AnalyzerAPIKeyEnv)
}

func (a AnalysisConfig) Active() bool {
	return a.Enabled && a.ResolveAPIKey() != ""
}

func (a AnalysisConfig) BackpressureInterval() (time.Duration, error) {
	return time.ParseDuration(a.BackpressureLogInterval)
}

func (c CorrelationConfig) LookbackDuration() (time.Duration, error) {
	if before, ok := strings.CutSuffix(c.Lookback, "d"); ok {
		days, err := strconv.ParseFloat(before, 64)
		if err != nil {
			return 0, err
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(c.Lookback)
}
