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
}

type Summary struct {
	SessionID            string    `json:"session_id"`
	Username             string    `json:"username"`
	PublicKeyFingerprint string    `json:"public_key_fingerprint,omitempty"`
	StartedAt            string    `json:"started_at"`
	RiskLevel            RiskLevel `json:"risk_level,omitempty"`
	SummaryJSON          string    `json:"summary_json"`
	FactsJSON            string    `json:"facts_json"`
}

type AnalysisResult struct {
	Summary               string    `json:"summary"`
	RiskLevel             RiskLevel `json:"risk_level"`
	Confidence            string    `json:"confidence"`
	SensitiveDataObserved string    `json:"sensitive_data_observed"`
	Findings              []Finding `json:"findings"`
}
