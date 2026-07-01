package analyzer

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"charon/internal/config"
)

type RiskLevel int

const (
	RiskUnknown RiskLevel = iota
	RiskNone
	RiskLow
	RiskMedium
	RiskHigh
	RiskCritical
)

var riskLevelNames = [...]string{"", "none", "low", "medium", "high", "critical"}

func ParseRiskLevel(s string) (RiskLevel, error) {
	for level, name := range riskLevelNames {
		if level == 0 {
			continue
		}
		if s == name {
			return RiskLevel(level), nil
		}
	}
	return RiskNone, fmt.Errorf("unknown risk level %q", s)
}

func (r RiskLevel) String() string {
	if r.Valid() {
		return riskLevelNames[r]
	}
	return fmt.Sprintf("RiskLevel(%d)", int(r))
}

func (r RiskLevel) Valid() bool {
	return r >= RiskNone && r <= RiskCritical
}

func (r RiskLevel) MarshalJSON() ([]byte, error) {
	if !r.Valid() {
		return nil, fmt.Errorf("unknown risk level %d", int(r))
	}
	return json.Marshal(r.String())
}

func (r *RiskLevel) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	level, err := ParseRiskLevel(s)
	if err != nil {
		return fmt.Errorf("risk_level %q is invalid", s)
	}
	*r = level
	return nil
}

type Rule struct {
	Pattern          *regexp.Regexp
	Name             string
	RiskLevel        RiskLevel
	Evidence         string
	Categories       []string
	AttackTechniques []string
}

type Finding struct {
	RuleName         string    `json:"rule_name"`
	Command          string    `json:"command"`
	RiskLevel        RiskLevel `json:"risk_level"`
	Evidence         string    `json:"evidence"`
	Categories       []string  `json:"categories"`
	AttackTechniques []string  `json:"attack_techniques"`
}

func (f *Finding) UnmarshalJSON(data []byte) error {
	var raw struct {
		RuleName         string          `json:"rule_name"`
		Command          string          `json:"command"`
		RiskLevel        RiskLevel       `json:"risk_level"`
		Evidence         string          `json:"evidence"`
		Categories       json.RawMessage `json:"categories"`
		AttackTechniques json.RawMessage `json:"attack_techniques"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	categories, err := stringListFromJSON(raw.Categories)
	if err != nil {
		return fmt.Errorf("decode finding categories: %w", err)
	}
	techniques, err := stringListFromJSON(raw.AttackTechniques)
	if err != nil {
		return fmt.Errorf("decode finding attack_techniques: %w", err)
	}
	*f = Finding{
		RuleName:         raw.RuleName,
		Command:          raw.Command,
		RiskLevel:        raw.RiskLevel,
		Evidence:         raw.Evidence,
		Categories:       categories,
		AttackTechniques: techniques,
	}
	return nil
}

func CompileRules(cfg []config.StaticRuleConfig) ([]Rule, error) {
	if len(cfg) == 0 {
		cfg = defaultRuleConfig()
	}
	rules := make([]Rule, 0, len(cfg))
	for _, item := range cfg {
		risk, err := ParseRiskLevel(item.RiskLevel)
		if err != nil {
			return nil, err
		}
		re, err := regexp.Compile(item.Pattern)
		if err != nil {
			return nil, err
		}
		rules = append(rules, Rule{
			Name:             item.Name,
			Pattern:          re,
			RiskLevel:        risk,
			Categories:       item.Categories,
			AttackTechniques: item.AttackTechniques,
			Evidence:         item.Evidence,
		})
	}
	return rules, nil
}

func ApplyRules(rules []Rule, commands []string) []Finding {
	var findings []Finding
	for _, command := range commands {
		for _, rule := range rules {
			if !rule.Pattern.MatchString(command) {
				continue
			}
			findings = append(findings, Finding{
				RuleName:         rule.Name,
				Command:          command,
				RiskLevel:        rule.RiskLevel,
				Categories:       append([]string(nil), rule.Categories...),
				AttackTechniques: append([]string(nil), rule.AttackTechniques...),
				Evidence:         rule.Evidence,
			})
		}
	}
	return findings
}

func RedactFindings(findings []Finding) []Finding {
	out := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		finding.Command = Redact(finding.Command)
		finding.Categories = append([]string(nil), finding.Categories...)
		finding.AttackTechniques = append([]string(nil), finding.AttackTechniques...)
		finding.Evidence = Redact(finding.Evidence)
		out = append(out, finding)
	}
	return out
}

func stringListFromJSON(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var items []string
	if err := json.Unmarshal(raw, &items); err == nil {
		return items, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		text = strings.TrimSpace(text)
		if text == "" {
			return nil, nil
		}
		return []string{text}, nil
	}
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err == nil {
		items = make([]string, 0, len(values))
		for _, value := range values {
			item := strings.TrimSpace(string(value))
			if item != "" {
				items = append(items, item)
			}
		}
		return items, nil
	}
	return nil, fmt.Errorf("unsupported JSON type: %s", raw)
}

func MaxRisk(findings []Finding) RiskLevel {
	maxrisk := RiskNone
	for _, finding := range findings {
		if finding.RiskLevel > maxrisk {
			maxrisk = finding.RiskLevel
		}
	}
	return maxrisk
}

func defaultRuleConfig() []config.StaticRuleConfig {
	return []config.StaticRuleConfig{
		{
			Name:             "credential_file_access",
			Pattern:          `(^|\s)(cat|less|more|grep|awk|sed)\s+.*(/etc/shadow|\.ssh/id_[a-zA-Z0-9_]+|\.aws/credentials|\.env)(\s|$)`,
			RiskLevel:        RiskHigh.String(),
			Categories:       []string{"credential_access"},
			AttackTechniques: []string{"T1003", "T1552"},
			Evidence:         "Reads files commonly containing credentials or secrets.",
		},
		{
			Name:             "curl_to_shell",
			Pattern:          `(curl|wget).*(bash|sh)|(?:bash|sh)\s+<\s*\((curl|wget)`,
			RiskLevel:        RiskHigh.String(),
			Categories:       []string{"execution", "defense_evasion"},
			AttackTechniques: []string{"T1059.004"},
			Evidence:         "Downloads remote content and executes it through a shell.",
		},
		{
			Name:             "persistence_authorized_keys",
			Pattern:          `authorized_keys`,
			RiskLevel:        RiskMedium.String(),
			Categories:       []string{"persistence"},
			AttackTechniques: []string{"T1098.004"},
			Evidence:         "Touches SSH authorized_keys, which can establish persistence.",
		},
		{
			Name:             "destructive_delete",
			Pattern:          `(^|\s)rm\s+(-[^\s]*r[^\s]*f|-f[^\s]*r)\s+/`,
			RiskLevel:        RiskCritical.String(),
			Categories:       []string{"impact"},
			AttackTechniques: []string{"T1485"},
			Evidence:         "Runs recursive forced deletion from an absolute path.",
		},
	}
}
