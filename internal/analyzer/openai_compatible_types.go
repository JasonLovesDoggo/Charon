package analyzer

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
