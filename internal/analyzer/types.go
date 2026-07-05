package analyzer

type AnalysisRequest struct {
	SessionID            string    `json:"session_id"`
	Username             string    `json:"username"`
	PublicKeyFingerprint string    `json:"public_key_fingerprint,omitempty"`
	Scope                string    `json:"scope,omitempty"`
	EndedAt              string    `json:"ended_at,omitempty"`
	Model                string    `json:"model"`
	ReasoningEffort      string    `json:"reasoning_effort,omitempty"`
	SummaryPath          string    `json:"summary_path,omitempty"`
	RequesterSummaryPath string    `json:"requester_summary_path,omitempty"`
	Commands             []string  `json:"commands"`
	RuleFindings         []Finding `json:"rule_findings"`
	SessionSummaries     []Summary `json:"session_summaries,omitempty"`
	Truncated            bool      `json:"truncated,omitempty"`
}

type Summary struct {
	SessionID            string    `json:"session_id"`
	Username             string    `json:"username"`
	PublicKeyFingerprint string    `json:"public_key_fingerprint,omitempty"`
	StartedAt            string    `json:"started_at"`
	SummaryJSON          string    `json:"summary_json"`
	FactsJSON            string    `json:"facts_json"`
	RiskLevel            RiskLevel `json:"risk_level,omitempty"`
}

type AnalysisResult struct {
	Summary               string           `json:"summary"`
	Confidence            string           `json:"confidence"`
	SensitiveDataObserved string           `json:"sensitive_data_observed"`
	Narrative             string           `json:"narrative"`
	NotableCommands       []NotableCommand `json:"notable_commands"`
	Categories            []string         `json:"categories"`
	AttackTechniques      []string         `json:"attack_techniques"`
	RecommendedActions    []string         `json:"recommended_actions"`
	Findings              []Finding        `json:"findings"`
	RiskLevel             RiskLevel        `json:"risk_level"`
}

type NotableCommand struct {
	Command      string `json:"command"`
	CommandIndex int    `json:"command_index"`
	Reason       string `json:"reason"`
}
