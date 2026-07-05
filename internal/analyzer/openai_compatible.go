package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type OpenAICompatibleClient struct {
	BaseURL string
	APIKey  string
	Timeout time.Duration
}

func (c OpenAICompatibleClient) Analyze(ctx context.Context, req AnalysisRequest) (AnalysisResult, error) {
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

func (c OpenAICompatibleClient) send(ctx context.Context, chatReq chatCompletionRequest) (chatCompletionResponse, error) {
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
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&chatResp); err != nil {
		return chatCompletionResponse{}, err
	}
	return chatResp, nil
}

func (c OpenAICompatibleClient) chatCompletionsURL() string {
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
				Role:    "system",
				Content: systemPrompt,
			},
			{
				Role:    "user",
				Content: userPrompt(req),
			},
		},
		ResponseFormat: responseFormat{
			Type: "json_object",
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

const systemPrompt = `You assess SSH session command risk for a human operator. Return only strict JSON with exactly these top-level keys: summary, risk_level, confidence, sensitive_data_observed, narrative, notable_commands, categories, attack_techniques, recommended_actions, findings. risk_level must be one of none, low, medium, high, critical. confidence must be one of low, medium, high. sensitive_data_observed must be a string such as "none" or a concise description, never a boolean or array. summary must be a single short headline sentence. narrative must be 2-4 plain-English sentences explaining what happened, how bad it is, why, and what to do next, and must not restate the summary verbatim. summary and narrative must not duplicate each other. notable_commands must be an array of objects with command, command_index, and reason, using only specific redacted commands from the input that materially drove the verdict. Set command_index to the 1-based index of the specific input command it refers to; use 0 or omit it only when the claim refers to no single command. notable_commands and recommended_actions must not simply repeat the narrative. categories, attack_techniques, and recommended_actions must be arrays of strings. findings must be an array of objects with rule_name, command, risk_level, categories, attack_techniques, and evidence. Base conclusions ONLY on the provided commands, rule_findings, and session_summaries. If truncated is true, state explicitly in narrative that input was truncated at the analysis cap and treat unexplained bulk input as suspicious. A synthetic rule finding named oversized_input means the proxy saw more input than the configured analysis cap and only the retained/redacted portion is available. If there are zero findings and only mundane commands, say plainly that the session looks routine and set risk_level accordingly. Do not invent hosts, files, accounts, credentials, or actions that are not in the transcript. Preserve security-relevant facts for cross-session correlation.`

const userInstructions = `For session scope, summarize commands, touched files, remote hosts, accounts, privilege changes, data movement, and evidence. For requester_investigation scope, include source session IDs, shared username/key evidence, a timeline, escalation links across sessions, and aggregate risk. The commands array uses 1-based indexes that match the command ordinal in commands.jsonl and the DB commands table; set notable_commands.command_index to that index for the specific command being cited, or 0/omit it when no single command applies. Keep summary to a single short headline sentence, make narrative a 2-4 sentence detailed account that does not restate the summary verbatim, and do not make notable_commands or recommended_actions repeat the narrative. Base conclusions only on the supplied commands, rule_findings, and session_summaries. When truncated is true, say the input was truncated at the analysis cap and treat unexplained bulk input as suspicious. A synthetic oversized_input rule finding means the proxy saw more input than the configured analysis cap. If there are no findings and the commands are mundane, say it looks routine and do not inflate risk. Do not invent facts.`

func userPrompt(req AnalysisRequest) string {
	commands := make([]promptCommand, 0, len(req.Commands))
	for i, command := range req.Commands {
		commands = append(commands, promptCommand{
			Index:   i + 1,
			Command: command,
		})
	}
	payload := struct {
		SessionID            string          `json:"session_id"`
		Username             string          `json:"username"`
		PublicKeyFingerprint string          `json:"public_key_fingerprint,omitempty"`
		Scope                string          `json:"scope,omitempty"`
		Instructions         string          `json:"instructions"`
		Commands             []promptCommand `json:"commands"`
		RuleFindings         []Finding       `json:"rule_findings"`
		SessionSummaries     []Summary       `json:"session_summaries,omitempty"`
		Truncated            bool            `json:"truncated,omitempty"`
	}{
		SessionID:            req.SessionID,
		Username:             req.Username,
		PublicKeyFingerprint: req.PublicKeyFingerprint,
		Scope:                req.Scope,
		Commands:             commands,
		RuleFindings:         req.RuleFindings,
		SessionSummaries:     req.SessionSummaries,
		Truncated:            req.Truncated,
		Instructions:         userInstructions,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(body)
}

type promptCommand struct {
	Index   int    `json:"index"`
	Command string `json:"command"`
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
		Confidence            string          `json:"confidence"`
		Narrative             string          `json:"narrative"`
		SensitiveDataObserved json.RawMessage `json:"sensitive_data_observed"`
		NotableCommands       json.RawMessage `json:"notable_commands"`
		Categories            json.RawMessage `json:"categories"`
		AttackTechniques      json.RawMessage `json:"attack_techniques"`
		RecommendedActions    json.RawMessage `json:"recommended_actions"`
		Findings              []Finding       `json:"findings"`
		RiskLevel             RiskLevel       `json:"risk_level"`
	}
	if err := json.Unmarshal([]byte(content), &raw); err != nil {
		return AnalysisResult{}, err
	}
	observed, err := normalizeSensitiveDataObserved(raw.SensitiveDataObserved)
	if err != nil {
		return AnalysisResult{}, err
	}
	notableCommands, err := notableCommandsFromJSON(raw.NotableCommands)
	if err != nil {
		return AnalysisResult{}, fmt.Errorf("decode analysis notable_commands: %w", err)
	}
	categories, err := stringListFromJSON(raw.Categories)
	if err != nil {
		return AnalysisResult{}, fmt.Errorf("decode analysis categories: %w", err)
	}
	techniques, err := stringListFromJSON(raw.AttackTechniques)
	if err != nil {
		return AnalysisResult{}, fmt.Errorf("decode analysis attack_techniques: %w", err)
	}
	actions, err := stringListFromJSON(raw.RecommendedActions)
	if err != nil {
		return AnalysisResult{}, fmt.Errorf("decode analysis recommended_actions: %w", err)
	}
	if notableCommands == nil {
		notableCommands = []NotableCommand{}
	}
	if categories == nil {
		categories = []string{}
	}
	if techniques == nil {
		techniques = []string{}
	}
	if actions == nil {
		actions = []string{}
	}
	result := AnalysisResult{
		Summary:               raw.Summary,
		RiskLevel:             raw.RiskLevel,
		Confidence:            raw.Confidence,
		SensitiveDataObserved: observed,
		Narrative:             raw.Narrative,
		NotableCommands:       notableCommands,
		Categories:            categories,
		AttackTechniques:      techniques,
		RecommendedActions:    actions,
		Findings:              raw.Findings,
	}
	if err := validateAnalysisResult(result); err != nil {
		return AnalysisResult{}, err
	}
	return result, nil
}

func notableCommandsFromJSON(raw json.RawMessage) ([]NotableCommand, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var rawItems []struct {
		Command      string          `json:"command"`
		CommandIndex json.RawMessage `json:"command_index"`
		Reason       string          `json:"reason"`
	}
	if err := json.Unmarshal(raw, &rawItems); err == nil {
		items := make([]NotableCommand, 0, len(rawItems))
		for _, item := range rawItems {
			items = append(items, NotableCommand{
				Command:      item.Command,
				CommandIndex: commandIndexFromJSON(item.CommandIndex),
				Reason:       item.Reason,
			})
		}
		return items, nil
	}
	var commands []string
	if err := json.Unmarshal(raw, &commands); err == nil {
		items := make([]NotableCommand, 0, len(commands))
		for _, command := range commands {
			items = append(items, NotableCommand{Command: command})
		}
		return items, nil
	}
	return nil, fmt.Errorf("unsupported JSON type: %s", raw)
}

func commandIndexFromJSON(raw json.RawMessage) int {
	if len(raw) == 0 || string(raw) == "null" {
		return 0
	}
	var index int
	if err := json.Unmarshal(raw, &index); err == nil {
		return validCommandIndex(index)
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return 0
	}
	index, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil {
		return 0
	}
	return validCommandIndex(index)
}

func validCommandIndex(index int) int {
	if index < 0 {
		return 0
	}
	return index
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
