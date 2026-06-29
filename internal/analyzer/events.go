package analyzer

import (
	"context"
	"encoding/json"
	"os"
	"time"
)

type Event struct {
	SessionID   string `json:"session_id,omitempty"`
	Event       string `json:"event"`
	PayloadJSON string `json:"payload_json,omitempty"`
	CreatedAt   string `json:"created_at"`
	QueueDepth  int    `json:"queue_depth,omitempty"`
	QueueSize   int    `json:"queue_size,omitempty"`
	Workers     int    `json:"workers,omitempty"`
}

type EventLogger interface {
	LogAnalyzerEvent(ctx context.Context, event Event) error
}

type ResultSink interface {
	SaveAnalysisResult(ctx context.Context, req AnalysisRequest, result AnalysisResult) error
}

func jsonPayload(v any) string {
	body, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(body)
}

func writeAtomic(path string, body []byte) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

func utcNow(now func() time.Time) string {
	if now == nil {
		now = time.Now
	}
	return now().UTC().Format(time.RFC3339Nano)
}
