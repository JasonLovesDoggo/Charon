package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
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

type OpenRouter struct {
	BaseURL string
	APIKey  string
	Timeout time.Duration
}

func (c OpenRouter) Analyze(ctx context.Context, req AnalysisRequest) (AnalysisResult, error) {
	if req.Model == "" {
		return AnalysisResult{}, errors.New("analysis model is required")
	}
	chatReq := chatRequest(req)
	resp, err := c.send(ctx, chatReq)
	if err != nil {
		return AnalysisResult{}, fmt.Errorf("openai-compatible chat completion: %w", err)
	}
	content, err := chatContent(resp)
	if err != nil {
		return AnalysisResult{}, err
	}
	result, err := decodeAnalysisResult(content)
	if err != nil {
		return AnalysisResult{}, err
	}
	return result, nil
}

func (c OpenRouter) send(ctx context.Context, chatReq chatCompletionRequest) (chatCompletionResponse, error) {
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(chatReq); err != nil {
		return chatCompletionResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.chatCompletionsURL(), &body)
	if err != nil {
		return chatCompletionResponse{}, err
	}
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Content-Type", "application/json")
	if c.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.APIKey)
	}
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		return chatCompletionResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return chatCompletionResponse{}, fmt.Errorf("status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var chatResp chatCompletionResponse
	if err := json.NewDecoder(resp.Body).Decode(&chatResp); err != nil {
		return chatCompletionResponse{}, err
	}
	return chatResp, nil
}

func (c OpenRouter) chatCompletionsURL() string {
	baseURL := strings.TrimRight(c.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultOpenAICompatibleBaseURL
	}
	return baseURL + "/chat/completions"
}

func chatRequest(req AnalysisRequest) chatCompletionRequest {
	chatReq := chatCompletionRequest{
		Model: req.Model,
		Messages: []chatMessage{
			{
				Role:    chatRoleSystem,
				Content: systemPrompt,
			},
			{
				Role:    chatRoleUser,
				Content: userPrompt(req),
			},
		},
		ResponseFormat: responseFormat{
			Type: responseFormatJSONObject,
		},
	}
	if req.ReasoningEffort != "" {
		chatReq.ReasoningEffort = req.ReasoningEffort
	}
	return chatReq
}

func chatContent(resp chatCompletionResponse) (string, error) {
	if len(resp.Choices) == 0 {
		return "", errors.New("analysis response has no choices")
	}
	content := resp.Choices[0].Message.Content
	if content == "" {
		return "", errors.New("analysis response choice has no content")
	}
	return content, nil
}

const defaultOpenAICompatibleBaseURL = "https://openrouter.ai/api/v1"

type chatCompletionRequest struct {
	ResponseFormat  responseFormat `json:"response_format"`
	Model           string         `json:"model"`
	ReasoningEffort string         `json:"reasoning_effort,omitempty"`
	Messages        []chatMessage  `json:"messages"`
}

type chatCompletionResponse struct {
	Choices []chatCompletionChoice `json:"choices"`
}

type chatCompletionChoice struct {
	Message chatMessage `json:"message"`
}

type chatMessage struct {
	Role    chatRole `json:"role"`
	Content string   `json:"content"`
}

type chatRole string

const (
	chatRoleSystem chatRole = "system"
	chatRoleUser   chatRole = "user"
)

type responseFormat struct {
	Type responseFormatType `json:"type"`
}

type responseFormatType string

const responseFormatJSONObject responseFormatType = "json_object"

const systemPrompt = `You assess SSH session command risk. Return only valid JSON with exactly these top-level keys: summary, risk_level, confidence, sensitive_data_observed, findings. risk_level must be one of none, low, medium, high, critical. confidence must be one of low, medium, high. sensitive_data_observed must be a string such as "none" or a concise description, never a boolean or array. findings must be an array of objects with rule_name, command, risk_level, categories, attack_techniques, and evidence. Preserve security-relevant facts for cross-session correlation.`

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
	if !result.RiskLevel.Valid() {
		return fmt.Errorf("analysis response risk_level %q is invalid", result.RiskLevel)
	}
	switch result.Confidence {
	case "low", "medium", "high":
		return nil
	default:
		return fmt.Errorf("analysis response confidence %q is invalid", result.Confidence)
	}
}

func decodeAnalysisResult(content string) (AnalysisResult, error) {
	var raw struct {
		Summary               string          `json:"summary"`
		RiskLevel             RiskLevel       `json:"risk_level"`
		Confidence            string          `json:"confidence"`
		SensitiveDataObserved json.RawMessage `json:"sensitive_data_observed"`
		Findings              []Finding       `json:"findings"`
	}
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return AnalysisResult{}, err
	}
	observed, err := normalizeSensitiveDataObserved(raw.SensitiveDataObserved)
	if err != nil {
		return AnalysisResult{}, err
	}
	result := AnalysisResult{
		Summary:               raw.Summary,
		RiskLevel:             raw.RiskLevel,
		Confidence:            raw.Confidence,
		SensitiveDataObserved: observed,
		Findings:              raw.Findings,
	}
	if err := validateAnalysisResult(result); err != nil {
		return AnalysisResult{}, err
	}
	return result, nil
}

func normalizeSensitiveDataObserved(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text, nil
	}
	var observed bool
	if err := json.Unmarshal(raw, &observed); err == nil {
		if observed {
			return "observed", nil
		}
		return "none", nil
	}
	var items []string
	if err := json.Unmarshal(raw, &items); err == nil {
		return strings.Join(items, ", "), nil
	}
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err == nil {
		parts := make([]string, 0, len(values))
		for _, value := range values {
			parts = append(parts, strings.TrimSpace(string(value)))
		}
		return strings.Join(parts, ", "), nil
	}
	return "", fmt.Errorf("analysis response sensitive_data_observed has unsupported JSON type: %s", raw)
}
