package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

type Client interface {
	Analyze(ctx context.Context, req AnalysisRequest) (AnalysisResult, error)
}

type AnalysisRequest struct {
	SessionID            string    `json:"session_id"`
	Username             string    `json:"username"`
	PublicKeyFingerprint string    `json:"public_key_fingerprint,omitempty"`
	Scope                string    `json:"scope,omitempty"`
	Model                string    `json:"model"`
	ReasoningEffort      string    `json:"reasoning_effort,omitempty"`
	SummaryPath          string    `json:"summary_path,omitempty"`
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

type OpenAICompatible struct {
	HTTPClient *http.Client
	BaseURL    string
	APIKey     string
}

func (c OpenAICompatible) Analyze(ctx context.Context, req AnalysisRequest) (AnalysisResult, error) {
	if req.Model == "" {
		return AnalysisResult{}, errors.New("analysis model is required")
	}
	body, err := json.Marshal(chatRequest{
		Model:           req.Model,
		ReasoningEffort: req.ReasoningEffort,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userPrompt(req)},
		},
		ResponseFormat: map[string]string{"type": "json_object"},
	})
	if err != nil {
		return AnalysisResult{}, err
	}
	baseURL := strings.TrimRight(c.BaseURL, "/")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return AnalysisResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	client := c.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return AnalysisResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return AnalysisResult{}, fmt.Errorf("analysis request failed: %s", resp.Status)
	}
	var out chatResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return AnalysisResult{}, err
	}
	if len(out.Choices) == 0 {
		return AnalysisResult{}, errors.New("analysis response has no choices")
	}
	var result AnalysisResult
	if err := json.Unmarshal([]byte(out.Choices[0].Message.Content), &result); err != nil {
		return AnalysisResult{}, err
	}
	if err := validateAnalysisResult(result); err != nil {
		return AnalysisResult{}, err
	}
	return result, nil
}

type chatRequest struct {
	ResponseFormat  map[string]string `json:"response_format"`
	Model           string            `json:"model"`
	ReasoningEffort string            `json:"reasoning_effort,omitempty"`
	Messages        []chatMessage     `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
}

const systemPrompt = `You assess SSH session command risk. Return only valid JSON with exactly these top-level keys: summary, risk_level, confidence, sensitive_data_observed, findings. risk_level must be one of none, low, medium, high, critical. confidence must be one of low, medium, high. findings must be an array of objects with rule_name, command, risk_level, categories, attack_techniques, and evidence. Preserve security-relevant facts for cross-session correlation.`

func userPrompt(req AnalysisRequest) string {
	redactedCommands := make([]string, 0, len(req.Commands))
	for _, command := range req.Commands {
		redactedCommands = append(redactedCommands, Redact(command))
	}
	payload := struct {
		SessionID            string    `json:"session_id"`
		Username             string    `json:"username"`
		PublicKeyFingerprint string    `json:"public_key_fingerprint,omitempty"`
		Scope                string    `json:"scope,omitempty"`
		Instructions         string    `json:"instructions"`
		Commands             []string  `json:"commands"`
		RuleFindings         []Finding `json:"rule_findings"`
		SessionSummaries     []Summary `json:"session_summaries,omitempty"`
	}{
		SessionID:            req.SessionID,
		Username:             req.Username,
		PublicKeyFingerprint: req.PublicKeyFingerprint,
		Scope:                req.Scope,
		Commands:             redactedCommands,
		RuleFindings:         RedactFindings(req.RuleFindings),
		SessionSummaries:     req.SessionSummaries,
		Instructions:         "For session scope, summarize commands, touched files, remote hosts, accounts, privilege changes, data movement, and evidence. For requester_investigation scope, include source session IDs, shared username/key evidence, a timeline, escalation links across sessions, and aggregate risk. Preserve concrete facts needed for later correlation. Do not invent facts.",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(body)
}

func validateAnalysisResult(result AnalysisResult) error {
	if result.Summary == "" {
		return errors.New("analysis response summary is required")
	}
	if !validAnalysisRisk(result.RiskLevel) {
		return fmt.Errorf("analysis response risk_level %q is invalid", result.RiskLevel)
	}
	switch result.Confidence {
	case "low", "medium", "high":
		return nil
	default:
		return fmt.Errorf("analysis response confidence %q is invalid", result.Confidence)
	}
}

func validAnalysisRisk(level RiskLevel) bool {
	switch level {
	case RiskNone, RiskLow, RiskMedium, RiskHigh, RiskCritical:
		return true
	default:
		return false
	}
}
