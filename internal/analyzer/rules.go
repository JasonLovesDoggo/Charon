package analyzer

import (
	"regexp"

	"charon/internal/config"
)

type RiskLevel string

const (
	RiskNone     RiskLevel = "none"
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

type Rule struct {
	Name             string
	Pattern          *regexp.Regexp
	RiskLevel        RiskLevel
	Categories       []string
	AttackTechniques []string
	Evidence         string
}

type Finding struct {
	RuleName         string    `json:"rule_name"`
	Command          string    `json:"command"`
	RiskLevel        RiskLevel `json:"risk_level"`
	Categories       []string  `json:"categories"`
	AttackTechniques []string  `json:"attack_techniques"`
	Evidence         string    `json:"evidence"`
}

func CompileRules(cfg []config.StaticRuleConfig) ([]Rule, error) {
	if len(cfg) == 0 {
		cfg = defaultRuleConfig()
	}
	rules := make([]Rule, 0, len(cfg))
	for _, item := range cfg {
		re, err := regexp.Compile(item.Pattern)
		if err != nil {
			return nil, err
		}
		rules = append(rules, Rule{
			Name:             item.Name,
			Pattern:          re,
			RiskLevel:        RiskLevel(item.RiskLevel),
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

func MaxRisk(findings []Finding) RiskLevel {
	max := RiskNone
	for _, finding := range findings {
		if riskRank(finding.RiskLevel) > riskRank(max) {
			max = finding.RiskLevel
		}
	}
	return max
}

func riskRank(level RiskLevel) int {
	switch level {
	case RiskCritical:
		return 5
	case RiskHigh:
		return 4
	case RiskMedium:
		return 3
	case RiskLow:
		return 2
	default:
		return 1
	}
}

func defaultRuleConfig() []config.StaticRuleConfig {
	return []config.StaticRuleConfig{
		{
			Name:             "credential_file_access",
			Pattern:          `(^|\s)(cat|less|more|grep|awk|sed)\s+.*(/etc/shadow|\.ssh/id_[a-zA-Z0-9_]+|\.aws/credentials|\.env)(\s|$)`,
			RiskLevel:        string(RiskHigh),
			Categories:       []string{"credential_access"},
			AttackTechniques: []string{"T1003", "T1552"},
			Evidence:         "Reads files commonly containing credentials or secrets.",
		},
		{
			Name:             "curl_to_shell",
			Pattern:          `(curl|wget).*(bash|sh)|(?:bash|sh)\s+<\s*\((curl|wget)`,
			RiskLevel:        string(RiskHigh),
			Categories:       []string{"execution", "defense_evasion"},
			AttackTechniques: []string{"T1059.004"},
			Evidence:         "Downloads remote content and executes it through a shell.",
		},
		{
			Name:             "persistence_authorized_keys",
			Pattern:          `authorized_keys`,
			RiskLevel:        string(RiskMedium),
			Categories:       []string{"persistence"},
			AttackTechniques: []string{"T1098.004"},
			Evidence:         "Touches SSH authorized_keys, which can establish persistence.",
		},
		{
			Name:             "destructive_delete",
			Pattern:          `(^|\s)rm\s+(-[^\s]*r[^\s]*f|-f[^\s]*r)\s+/`,
			RiskLevel:        string(RiskCritical),
			Categories:       []string{"impact"},
			AttackTechniques: []string{"T1485"},
			Evidence:         "Runs recursive forced deletion from an absolute path.",
		},
	}
}
