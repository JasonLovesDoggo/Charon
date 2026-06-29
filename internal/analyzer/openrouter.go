package analyzer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	openroutersdk "github.com/OpenRouterTeam/go-sdk"
	"github.com/OpenRouterTeam/go-sdk/models/components"
	"github.com/OpenRouterTeam/go-sdk/models/operations"
	"github.com/OpenRouterTeam/go-sdk/optionalnullable"
	"github.com/OpenRouterTeam/go-sdk/retry"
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
	client := c.client()
	chatReq := chatRequest(req)
	resp, err := client.Chat.Send(ctx, chatReq, nil)
	if err != nil {
		return AnalysisResult{}, fmt.Errorf("openrouter chat completion: %w", err)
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

func (c OpenRouter) client() *openroutersdk.OpenRouter {
	baseURL := strings.TrimRight(c.BaseURL, "/")
	opts := []openroutersdk.SDKOption{
		openroutersdk.WithRetryConfig(retry.Config{Strategy: "none"}),
	}
	if baseURL != "" {
		opts = append(opts, openroutersdk.WithServerURL(baseURL))
	}
	if c.APIKey != "" {
		opts = append(opts, openroutersdk.WithSecurity(c.APIKey))
	}
	if c.Timeout > 0 {
		opts = append(opts, openroutersdk.WithTimeout(c.Timeout))
	}
	return openroutersdk.New(opts...)
}

func chatRequest(req AnalysisRequest) components.ChatRequest {
	responseFormat := components.CreateResponseFormatJSONObject(components.FormatJSONObjectConfig{
		Type: components.FormatJSONObjectConfigTypeJSONObject,
	})
	chatReq := components.ChatRequest{
		Model: openroutersdk.String(req.Model),
		Messages: []components.ChatMessages{
			components.CreateChatMessagesSystem(components.ChatSystemMessage{
				Role:    components.ChatSystemMessageRoleSystem,
				Content: components.CreateChatSystemMessageContentStr(systemPrompt),
			}),
			components.CreateChatMessagesUser(components.ChatUserMessage{
				Role:    components.ChatUserMessageRoleUser,
				Content: components.CreateChatUserMessageContentStr(userPrompt(req)),
			}),
		},
		ResponseFormat: &responseFormat,
	}
	if req.ReasoningEffort != "" {
		effort := components.ChatRequestReasoningEffort(req.ReasoningEffort)
		chatReq.ReasoningEffort = optionalnullable.From(&effort)
	}
	return chatReq
}

func chatContent(resp *operations.SendChatCompletionRequestResponse) (string, error) {
	if resp == nil || resp.ChatResult == nil {
		return "", errors.New("analysis response has no chat result")
	}
	if len(resp.ChatResult.Choices) == 0 {
		return "", errors.New("analysis response has no choices")
	}
	content, ok := resp.ChatResult.Choices[0].Message.Content.Get()
	if !ok || content == nil {
		return "", errors.New("analysis response choice has no content")
	}
	if content.Str == nil {
		return "", errors.New("analysis response content is not text")
	}
	return *content.Str, nil
}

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

func validAnalysisRisk(level RiskLevel) bool {
	switch level {
	case RiskNone, RiskLow, RiskMedium, RiskHigh, RiskCritical:
		return true
	default:
		return false
	}
}
