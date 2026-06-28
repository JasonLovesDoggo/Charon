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
	Commands             []string  `json:"commands"`
	RuleFindings         []Finding `json:"rule_findings"`
	SessionSummaries     []Summary `json:"session_summaries,omitempty"`
	Model                string    `json:"model"`
	ReasoningEffort      string    `json:"reasoning_effort,omitempty"`
	SummaryPath          string    `json:"summary_path,omitempty"`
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
	BaseURL    string
	APIKey     string
	HTTPClient *http.Client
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
	return result, nil
}

type chatRequest struct {
	Model           string            `json:"model"`
	ReasoningEffort string            `json:"reasoning_effort,omitempty"`
	Messages        []chatMessage     `json:"messages"`
	ResponseFormat  map[string]string `json:"response_format"`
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

const systemPrompt = `You assess SSH session command risk. Return only valid JSON with keys summary, risk_level, confidence, sensitive_data_observed, and findings. Preserve security-relevant facts for cross-session correlation.`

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
		Commands             []string  `json:"commands"`
		RuleFindings         []Finding `json:"rule_findings"`
		SessionSummaries     []Summary `json:"session_summaries,omitempty"`
		Instructions         string    `json:"instructions"`
	}{
		SessionID:            req.SessionID,
		Username:             req.Username,
		PublicKeyFingerprint: req.PublicKeyFingerprint,
		Scope:                req.Scope,
		Commands:             redactedCommands,
		RuleFindings:         RedactFindings(req.RuleFindings),
		SessionSummaries:     req.SessionSummaries,
		Instructions:         "Summarize actions, risk, evidence, touched files, remote hosts, accounts, privilege changes, data movement, and cross-session escalation patterns. Preserve concrete facts needed for later correlation. Do not invent facts.",
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(body)
}
